#!/usr/bin/env python3
"""End-to-end check for the Aegis WAF Operator with the Operator Lifecycle Manager.

Builds the Operator image, the OLM bundle image and a test catalog image from
deploy/operator, starts a throwaway kind cluster with a local registry, installs
the Operator Lifecycle Manager, installs the Operator from the test catalog,
creates an AegisWAF resource, signs in, protects an application and blocks an
attack, updates the resource, restarts the Operator, removes the resource
(checking that the Secret with the encryption key and the database volume are
kept), installs it again over the kept data and checks that the stored
application and its blocking still work. It removes the cluster, the registry
and the temporary files it creates.
"""
import base64
import contextlib
import http.client
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
OPERATOR_DIR = ROOT / "deploy" / "operator"
BUNDLE_DIR = OPERATOR_DIR / "bundle"
NAMESPACE = "aegis-waf-operator"
REGISTRY_PORT = 5001
CATALOG_NAME = "aegis-test-catalog"
PACKAGE = "aegis-waf-operator"
OPERATOR_IMAGE = "ghcr.io/nextgridit-team/aegis-waf-operator"
SITE_HOST = "operator.example.com"
SITE_NAME = "Operator verification"
UPSTREAM_BODY = b"operator verified upstream"
ATTACK_PATH = "/?q=%3Cscript%3Ealert(1)%3C/script%3E"
SECRET_NAME = "aegis-waf-secrets"
SECRET_KEYS = ["bootstrap_secret", "database_url", "encryption_key", "postgres_password"]
RESOURCE = "aegis-waf"


def log(message):
    print(f"[operator-olm-e2e] {message}", flush=True)


def run(command, timeout=300, input_text=None):
    return subprocess.run(
        command,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def checked(command, timeout=300, input_text=None):
    result = run(command, timeout=timeout, input_text=input_text)
    if result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {command}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def kubectl(*args, check=True, timeout=300, input_text=None):
    result = run(["kubectl", *args], timeout=timeout, input_text=input_text)
    if check and result.returncode != 0:
        raise AssertionError(
            f"kubectl {' '.join(args)} failed ({result.returncode})\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result.stdout.strip()


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_http(url, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=5) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(1)
    raise AssertionError(f"{url} did not answer 200 within {timeout}s")


def eventually(step, timeout=240):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            return step()
        except (AssertionError, OSError, urllib.error.URLError, http.client.HTTPException) as error:
            last = error
            time.sleep(2)
    raise AssertionError(f"timed out waiting for condition: {last}")


class PortForward:
    """One kubectl port-forward process, stopped on exit."""

    def __init__(self, target, local_port, remote_port):
        self.target = target
        self.local_port = local_port
        self.remote_port = remote_port
        self.process = None

    def __enter__(self):
        self.process = subprocess.Popen(
            ["kubectl", "--namespace", NAMESPACE, "port-forward", self.target,
             f"{self.local_port}:{self.remote_port}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1)
        return self

    def __exit__(self, *_args):
        if self.process is not None:
            self.process.terminate()
            try:
                self.process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                self.process.kill()
            self.process = None


class Management:
    """Cookie-aware management API client through port-forward."""

    def __init__(self, port):
        self.port = port
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
        self.csrf = ""

    def call(self, path, method="GET", body=None, expected=200):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=None if body is None else json.dumps(body).encode("utf-8"),
            method=method,
            headers={
                "Content-Type": "application/json",
                "X-Requested-With": "aegis-waf",
                "X-CSRF-Token": self.csrf,
            },
        )
        try:
            response = self.opener.open(req, timeout=60)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            raw = response.read().decode("utf-8", "replace")
            if response.status != expected:
                raise AssertionError(f"{method} {path}: HTTP {response.status}, expected {expected}: {raw[:400]}")
            try:
                return json.loads(raw) if raw else None
            except json.JSONDecodeError:
                return raw


def public_request(port, path="/"):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        connection.request("GET", path, headers={"Host": SITE_HOST, "User-Agent": "Aegis-operator-check"})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def bundle_version(bundle_dir=BUNDLE_DIR):
    """Return the Operator version named by the bundle CSV."""
    text = (bundle_dir / "manifests" / f"{PACKAGE}.clusterserviceversion.yaml").read_text(encoding="utf-8")
    match = re.search(r"containerImage:\s*\S+:(\S+)", text)
    if not match:
        raise AssertionError("the CSV names no Operator image version")
    return match.group(1)


def bundle_gvk(bundle_dir=BUNDLE_DIR):
    """Return the group, kind and version the bundle CRD serves."""
    text = (bundle_dir / "manifests" / "aegis.nextgridit.com_aegiswafs.yaml").read_text(encoding="utf-8")
    group = re.search(r"^\s+group:\s*(\S+)\s*$", text, re.M)
    kind = re.search(r"^\s+kind:\s*(\S+)\s*$", text, re.M)
    version = re.search(r"^\s+name:\s*(v[0-9a-z]+)\s*$", text, re.M)
    if not (group and kind and version):
        raise AssertionError("the bundle CRD does not name its group, kind and version")
    return group.group(1), kind.group(1), version.group(1)


def build_catalog(bundle_dir, bundle_image_ref):
    """Return the file-based catalog (as JSON) that serves one bundle.

    The catalog names the bundle image and the same package, channel and
    custom resource the bundle serves, which is what the OLM catalog index
    entries carry.
    """
    group, kind, version = bundle_gvk(bundle_dir)
    operator_version = bundle_version(bundle_dir).lstrip("v")
    bundle_name = f"{PACKAGE}.v{operator_version}"
    documents = [
        {
            "schema": "olm.package",
            "name": PACKAGE,
            "defaultChannel": "stable",
        },
        {
            "schema": "olm.channel",
            "name": "stable",
            "package": PACKAGE,
            "entries": [{"name": bundle_name}],
        },
        {
            "schema": "olm.bundle",
            "name": bundle_name,
            "package": PACKAGE,
            "image": bundle_image_ref,
            "properties": [
                {"type": "olm.gvk", "value": {"group": group, "kind": kind, "version": version}},
                {"type": "olm.package", "value": {"packageName": PACKAGE, "version": operator_version}},
            ],
        },
    ]
    return "\n".join(json.dumps(document) for document in documents) + "\n"


def read_secret():
    result = kubectl("--namespace", NAMESPACE, "get", "secret", SECRET_NAME, "-o", "json")
    secret = json.loads(result)
    data = secret.get("data", {})
    if sorted(data) != sorted(SECRET_KEYS):
        raise AssertionError(f"secret keys are {sorted(data)}, expected {sorted(SECRET_KEYS)}")
    decoded = {name: base64.b64decode(value).decode("utf-8") for name, value in data.items()}
    for name, value in decoded.items():
        if not value:
            raise AssertionError(f"secret {name} is empty")
    return data, decoded


def check_secret_values(decoded):
    if not re.fullmatch(r"[A-Za-z0-9_-]{64}", decoded["bootstrap_secret"]):
        raise AssertionError("bootstrap_secret is not 64 URL-safe characters")
    if len(base64.b64decode(decoded["encryption_key"])) != 32:
        raise AssertionError("encryption_key does not decode to 32 bytes")
    if decoded["database_url"] != f"postgres://aegis_waf:{decoded['postgres_password']}@db:5432/aegis_waf?sslmode=disable":
        raise AssertionError("database_url does not embed the generated postgres password")


def wait_workloads():
    kubectl("--namespace", NAMESPACE, "rollout", "status", "statefulset/aegis-waf-db", "--timeout=300s", timeout=360)
    kubectl("--namespace", NAMESPACE, "rollout", "status", "deployment/aegis-waf", "--timeout=300s", timeout=360)


def wait_resource_ready():
    def ready():
        conditions = json.loads(kubectl("--namespace", NAMESPACE, "get", "aegiswaf", RESOURCE, "-o", "json")).get("status", {})
        for condition in conditions.get("conditions", []):
            if condition.get("type") == "Ready" and condition.get("status") == "True":
                return condition.get("message", "")
        raise AssertionError(f"AegisWAF is not ready yet: {conditions}")

    return eventually(ready)


def wait_resource_gone():
    def gone():
        if run(["kubectl", "--namespace", NAMESPACE, "get", "aegiswaf", RESOURCE]).returncode == 0:
            raise AssertionError("the AegisWAF resource is still present")
        if run(["kubectl", "--namespace", NAMESPACE, "get", "deployment", RESOURCE]).returncode == 0:
            raise AssertionError("the Aegis WAF Deployment is still present")
        if run(["kubectl", "--namespace", NAMESPACE, "get", "statefulset", "aegis-waf-db"]).returncode == 0:
            raise AssertionError("the PostgreSQL StatefulSet is still present")
        return True

    return eventually(gone)


def apply_resource(service_type):
    manifest = f"""apiVersion: aegis.nextgridit.com/v1alpha1
kind: AegisWAF
metadata:
  name: {RESOURCE}
spec:
  image:
    tag: latest
  service:
    type: {service_type}
  postgres:
    enabled: true
    storage: 2Gi
"""
    kubectl("--namespace", NAMESPACE, "apply", "-f", "-", input_text=manifest)


def apply_upstream():
    manifest = f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: upstream
  labels:
    app.kubernetes.io/name: operator-upstream
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: operator-upstream
  template:
    metadata:
      labels:
        app.kubernetes.io/name: operator-upstream
    spec:
      automountServiceAccountToken: false
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        # The python image runs as root by default; the restricted Pod Security
        # Standard needs a non-root user, so the fixture picks one.
        runAsUser: 10001
        runAsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: upstream
          image: python:3.13-alpine
          imagePullPolicy: IfNotPresent
          command: ["python3", "-m", "http.server", "8000", "--bind", "0.0.0.0"]
          workingDir: /srv
          ports:
            - name: http
              containerPort: 8000
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          volumeMounts:
            - name: srv
              mountPath: /srv
              readOnly: true
            - name: tmp
              mountPath: /tmp
      volumes:
        - name: srv
          configMap:
            name: upstream-page
        - name: tmp
          emptyDir: {{}}
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: upstream-page
data:
  index.html: {json.dumps(UPSTREAM_BODY.decode())}
---
apiVersion: v1
kind: Service
metadata:
  name: upstream
  labels:
    app.kubernetes.io/name: operator-upstream
spec:
  selector:
    app.kubernetes.io/name: operator-upstream
  ports:
    - name: http
      port: 8000
      targetPort: http
"""
    kubectl("--namespace", NAMESPACE, "apply", "-f", "-", input_text=manifest)
    kubectl("--namespace", NAMESPACE, "rollout", "status", "deployment/upstream", "--timeout=300s", timeout=360)


def create_certificate(client, temp):
    chain, key = temp / "chain.pem", temp / "key.pem"
    checked([
        "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", str(key), "-out", str(chain), "-days", "1", "-subj", f"/CN={SITE_HOST}",
        "-addext", f"subjectAltName=DNS:{SITE_HOST}", "-addext", "basicConstraints=critical,CA:FALSE",
    ])
    uploaded = client.call("/api/certificates", "POST", {
        "name": "Operator verification",
        "chain_pem": chain.read_text(encoding="utf-8"),
        "private_key_pem": key.read_text(encoding="utf-8"),
    })
    if not isinstance(uploaded, dict) or not uploaded.get("id"):
        raise AssertionError(f"certificate upload returned {uploaded!r}")
    return int(uploaded["id"])


def create_site(client, temp):
    certificate_id = create_certificate(client, temp)
    site = client.call("/api/sites", "POST", {
        "name": SITE_NAME,
        "hostnames": [SITE_HOST],
        "upstream": "http://upstream:8000",
        "certificate_id": certificate_id,
        "redirect_https": False,
        "preserve_host": True,
        "enabled": True,
    })
    if not isinstance(site, dict) or not site.get("id"):
        raise AssertionError(f"site creation returned {site!r}")
    return int(site["id"])


def attach_baseline(client, site_id):
    policies = client.call("/api/policies")
    baseline = next((policy for policy in policies if policy.get("built_in")), None)
    if baseline is None:
        raise AssertionError("built-in Baseline protection policy is missing")
    client.call(f"/api/policies/{baseline['id']}", "PUT", {
        "spec": baseline["spec"],
        "revision": baseline["revision"],
        "applications": [{"site_id": site_id, "source_cidrs": [], "priority": 10000}],
    })


def sign_in_new(management, bootstrap_secret):
    password = "operator e2e " + secrets.token_urlsafe(18)
    created = management.call("/api/setup", "POST", {
        "username": "operator-admin",
        "password": password,
        "secret": bootstrap_secret,
    }, expected=201)
    if not isinstance(created, dict):
        raise AssertionError(f"setup returned {created!r}")
    sign_in_existing(management, password)
    return password


def sign_in_existing(management, password):
    login = management.call("/api/login", "POST", {"username": "operator-admin", "password": password})
    management.csrf = login["csrf"]
    me = management.call("/api/me")
    if me.get("username") != "operator-admin":
        raise AssertionError(f"signed-in account is {me!r}")


def check_site_kept(management, site_id):
    sites = management.call("/api/sites")
    ids = {int(site["id"]) for site in sites if isinstance(site, dict) and "id" in site}
    if site_id not in ids:
        raise AssertionError(f"stored site {site_id} is missing: {sorted(ids)}")


def check_protection_and_attack(public_port):
    def proxied():
        status, body = public_request(public_port)
        if status != 200 or body != UPSTREAM_BODY:
            raise AssertionError(f"proxied request returned HTTP {status} with {len(body)} bytes")
        return True

    eventually(proxied)

    def blocked():
        status, _ = public_request(public_port, ATTACK_PATH)
        if status != 403:
            raise AssertionError(f"attack canary returned HTTP {status}, expected 403")
        return True

    eventually(blocked)
    status, body = public_request(public_port, "/?q=ordinary")
    if status != 200 or body != UPSTREAM_BODY:
        raise AssertionError(f"benign request returned HTTP {status} with {len(body)} bytes")


@contextlib.contextmanager
def management_session():
    port = free_port()
    with PortForward("deployment/" + RESOURCE, port, 9090):
        wait_http(f"http://127.0.0.1:{port}/readyz")
        yield Management(port)


def wait_csv_succeeded():
    def succeeded():
        text = kubectl("--namespace", NAMESPACE, "get", "csv", "-o", "json")
        for csv in json.loads(text).get("items", []):
            if csv.get("status", {}).get("phase") == "Succeeded":
                return csv.get("metadata", {}).get("name", "")
        raise AssertionError("no ClusterServiceVersion has succeeded yet")

    return eventually(succeeded, timeout=420)


def registry_port_in_use():
    try:
        with socket.create_connection(("127.0.0.1", REGISTRY_PORT), timeout=2):
            return True
    except OSError:
        return False


def start_registry():
    if registry_port_in_use():
        raise AssertionError(
            f"something already listens on 127.0.0.1:{REGISTRY_PORT}; "
            "stop the leftover registry container before running"
        )
    name = f"aegis-operator-e2e-registry-{os.getpid()}"
    checked(
        ["docker", "run", "-d", "--name", name, "-p", f"127.0.0.1:{REGISTRY_PORT}:5000", "registry:2"],
        timeout=300,
    )
    return name


def catalog_dockerfile():
    """Return the Dockerfile of the test catalog image.

    The opm image carries no default command, so the Dockerfile must run the
    serve subcommand over the catalog directory the image copies in.
    """
    return (
        "FROM quay.io/operator-framework/opm:latest\n"
        "COPY catalog.json /configs/catalog.json\n"
        'ENTRYPOINT ["/bin/opm"]\n'
        'CMD ["serve", "/configs"]\n'
    )


def build_images(temp):
    version = bundle_version()
    operator_ref = f"{OPERATOR_IMAGE}:{version}"
    checked(["docker", "build", "-f", str(OPERATOR_DIR / "Dockerfile"), "-t", operator_ref, str(ROOT)], timeout=1200)
    bundle_ref = f"localhost:{REGISTRY_PORT}/aegis-waf-operator-bundle:{version}"
    bundle_context = temp / "bundle"
    bundle_context.mkdir()
    shutil.copyfile(OPERATOR_DIR / "bundle.Dockerfile", bundle_context / "Dockerfile")
    shutil.copytree(BUNDLE_DIR / "manifests", bundle_context / "bundle" / "manifests")
    shutil.copytree(BUNDLE_DIR / "metadata", bundle_context / "bundle" / "metadata")
    checked(["docker", "build", "-t", bundle_ref, str(bundle_context)], timeout=600)
    checked(["docker", "push", bundle_ref], timeout=600)
    catalog_context = temp / "catalog"
    catalog_context.mkdir()
    (catalog_context / "catalog.json").write_text(build_catalog(BUNDLE_DIR, bundle_ref), encoding="utf-8")
    dockerfile = catalog_context / "Dockerfile"
    dockerfile.write_text(catalog_dockerfile(), encoding="utf-8")
    catalog_ref = f"localhost:{REGISTRY_PORT}/aegis-waf-catalog:{version}"
    checked(["docker", "build", "-t", catalog_ref, str(catalog_context)], timeout=600)
    checked(["docker", "push", catalog_ref], timeout=600)
    return operator_ref, catalog_ref


def cluster_config(registry_name, path):
    path.write_text(
        f"""kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
containerdConfigPatches:
  - |-
    [plugins."io.containerd.grpc.v1.cri".registry.mirrors."localhost:{REGISTRY_PORT}"]
      endpoint = ["http://{registry_name}:5000"]
nodes:
  - role: control-plane
""",
        encoding="utf-8",
    )
    return path


def install_olm():
    result = run(["operator-sdk", "olm", "install"], timeout=600)
    if result.returncode != 0:
        raise AssertionError(f"operator-sdk olm install failed:\n{result.stdout}\n{result.stderr}")
    # Wait only for the two operators this install uses. The default
    # OperatorHub catalog and the aggregated packageserver are not needed and
    # take longer than the job allows to become ready from a cold image pull.
    for deployment in ("olm-operator", "catalog-operator"):
        kubectl("--namespace", "olm", "rollout", "status", f"deployment/{deployment}",
                "--timeout=300s", timeout=360)


def catalog_manifest(catalog_ref):
    return f"""apiVersion: operators.coreos.com/v1alpha1
kind: CatalogSource
metadata:
  name: {CATALOG_NAME}
  namespace: {NAMESPACE}
  labels:
    pod-security.kubernetes.io/enforce: restricted
spec:
  sourceType: grpc
  image: {catalog_ref}
  displayName: Aegis WAF test catalog
  publisher: NextGrid IT
  updateStrategy:
    registryPoll:
      interval: 1m
---
apiVersion: operators.coreos.com/v1
kind: OperatorGroup
metadata:
  name: {NAMESPACE}
  namespace: {NAMESPACE}
spec:
  targetNamespaces:
    - {NAMESPACE}
---
apiVersion: operators.coreos.com/v1alpha1
kind: Subscription
metadata:
  name: {PACKAGE}
  namespace: {NAMESPACE}
spec:
  channel: stable
  name: {PACKAGE}
  source: {CATALOG_NAME}
  sourceNamespace: {NAMESPACE}
  installPlanApproval: Automatic
"""


def start_operator(catalog_ref):
    kubectl("apply", "-f", "-", input_text=catalog_manifest(catalog_ref))
    return wait_csv_succeeded()


def main():
    if sys.platform != "linux":
        raise AssertionError("the Operator end-to-end check runs on Linux")
    for tool in ("docker", "kind", "kubectl", "operator-sdk", "openssl"):
        if shutil.which(tool) is None:
            raise AssertionError(f"{tool} is required for the Operator end-to-end check")
    checked(["docker", "info"])

    cluster_name = f"aegis-operator-e2e-{os.getpid()}"
    temp = Path(tempfile.mkdtemp(prefix="aegis-operator-e2e-"))
    registry = ""
    cluster_created = False
    try:
        log("starting the local image registry")
        registry = start_registry()

        log("building the Operator, bundle and test catalog images")
        operator_ref, catalog_ref = build_images(temp)

        log(f"creating kind cluster {cluster_name}")
        checked(["kind", "create", "cluster", "--name", cluster_name,
                 "--config", str(cluster_config(registry, temp / "kind.yaml")),
                 "--wait", "180s"], timeout=900)
        cluster_created = True
        checked(["docker", "network", "connect", "kind", registry], timeout=120)

        log("loading the Operator image into the cluster")
        version = bundle_version()
        checked(["docker", "tag", operator_ref, f"{OPERATOR_IMAGE}:{version}"], timeout=120)
        checked(["kind", "load", "docker-image", f"{OPERATOR_IMAGE}:{version}", "--name", cluster_name], timeout=600)

        log("installing the Operator Lifecycle Manager")
        install_olm()

        log(f"creating the project {NAMESPACE} with the restricted Pod Security Standard")
        kubectl("create", "namespace", NAMESPACE)
        kubectl("label", "namespace", NAMESPACE,
                "pod-security.kubernetes.io/enforce=restricted",
                "pod-security.kubernetes.io/enforce-version=latest",
                "pod-security.kubernetes.io/warn=restricted")

        log("installing the Operator from the test catalog")
        csv_name = start_operator(catalog_ref)
        kubectl("--namespace", NAMESPACE, "rollout", "status", "deployment", "--timeout=300s", timeout=360)
        log(f"ClusterServiceVersion {csv_name} succeeded and the Operator is running")

        log("creating AegisWAF")
        apply_resource("ClusterIP")
        message = wait_resource_ready()
        wait_workloads()
        if "Aegis WAF is installed with image tag latest on Kubernetes" not in message and \
                "Aegis WAF is running with image tag latest on Kubernetes" not in message:
            raise AssertionError(f"the Ready message does not name the installation: {message}")
        secret_data, decoded = read_secret()
        check_secret_values(decoded)
        if secret_data["encryption_key"] in message or decoded["bootstrap_secret"] in message:
            raise AssertionError("the status message printed a secret value")
        log("AegisWAF installed, both pods are ready and the Secret is created")

        log("deploying a fixture upstream and protecting an application")
        apply_upstream()
        with management_session() as management:
            password = sign_in_new(management, decoded["bootstrap_secret"])
            site_id = create_site(management, temp)
            attach_baseline(management, site_id)
        with PortForward("service/" + RESOURCE, free_port(), 80) as public_forward:
            check_protection_and_attack(public_forward.local_port)
        log("signed in, proxied the application, and blocked the attack while the benign request passed")

        log("updating the resource and restarting the Operator")
        pvc_uid = kubectl("--namespace", NAMESPACE, "get", "pvc", "data-aegis-waf-db-0", "-o", "jsonpath={.metadata.uid}")
        apply_resource("NodePort")
        eventually(lambda: kubectl("--namespace", NAMESPACE, "get", "service", RESOURCE,
                                   "-o", "jsonpath={.spec.type}") == "NodePort")
        wait_resource_ready()
        after_data, _ = read_secret()
        if after_data != secret_data:
            raise AssertionError("updating the resource changed the generated Secret values")
        if kubectl("--namespace", NAMESPACE, "get", "pvc", "data-aegis-waf-db-0", "-o", "jsonpath={.metadata.uid}") != pvc_uid:
            raise AssertionError("updating the resource replaced the database volume")
        pod = kubectl("--namespace", NAMESPACE, "get", "pod", "-l", "control-plane=controller-manager",
                      "-o", "jsonpath={.items[0].metadata.name}")
        kubectl("--namespace", NAMESPACE, "delete", "pod", pod, "--wait=true")
        kubectl("--namespace", NAMESPACE, "rollout", "status", "deployment", "aegis-waf-operator-controller-manager",
                "--timeout=300s", timeout=360)
        wait_resource_ready()
        restarted_data, _ = read_secret()
        if restarted_data != secret_data:
            raise AssertionError("restarting the Operator changed the generated Secret values")
        with management_session() as management:
            sign_in_existing(management, password)
            check_site_kept(management, site_id)
        with PortForward("service/" + RESOURCE, free_port(), 80) as updated_forward:
            check_protection_and_attack(updated_forward.local_port)
        log("the update applied the setting and kept the keys, volume, administrator and website")

        log("removing the resource and checking the kept data")
        kubectl("--namespace", NAMESPACE, "delete", "aegiswaf", RESOURCE, "--wait=true")
        wait_resource_gone()
        kept_data, _ = read_secret()
        if kept_data != secret_data:
            raise AssertionError("removing the resource changed or removed the kept Secret")
        if kubectl("--namespace", NAMESPACE, "get", "pvc", "data-aegis-waf-db-0", "-o", "jsonpath={.metadata.uid}") != pvc_uid:
            raise AssertionError("removing the resource removed or replaced the database volume")
        log("removal deleted the workloads and kept the Secret and the database volume")

        log("installing again over the kept data")
        apply_resource("ClusterIP")
        wait_resource_ready()
        wait_workloads()
        reused_data, _ = read_secret()
        if reused_data != secret_data:
            raise AssertionError("installing again over kept data replaced the Secret values")
        with management_session() as management:
            sign_in_existing(management, password)
            check_site_kept(management, site_id)
        with PortForward("service/" + RESOURCE, free_port(), 80) as reinstalled_forward:
            check_protection_and_attack(reinstalled_forward.local_port)
        log("install over kept data reused the key, the volume, the administrator and the website")
        log("all Operator end-to-end checks passed")
    finally:
        if cluster_created:
            run(["kind", "delete", "cluster", "--name", cluster_name], timeout=300)
        if registry:
            run(["docker", "rm", "-f", registry], timeout=120)
        shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    main()
