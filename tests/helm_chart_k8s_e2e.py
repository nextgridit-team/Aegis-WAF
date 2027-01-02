#!/usr/bin/env python3
"""End-to-end check for the Helm chart on a small throwaway Kubernetes cluster.

Creates a throwaway kind cluster with the restricted Pod Security Standard,
installs the chart from deploy/helm/aegis-waf, reads the generated Secret,
runs helm test, signs in through port-forward, protects an application, blocks
an attack while a benign request passes, upgrades, uninstalls and installs
again over the kept Secret and database volume, signs in with the old
password and proves the stored application still blocks the attack, and checks
that an upgrade refuses to generate new keys when the kept Secret is missing.
It also renders okd.enabled=true and validates that render through the API
server. It removes the cluster, containers and folders it creates.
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
CHART = ROOT / "deploy" / "helm" / "aegis-waf"
NAMESPACE = "aegis-waf"
RELEASE = "aegis-waf"
SITE_HOST = "helm.example.com"
SITE_NAME = "Helm verification"
UPSTREAM_BODY = b"helm verified upstream"
ATTACK_PATH = "/?q=%3Cscript%3Ealert(1)%3C/script%3E"
SECRET_NAME = "aegis-waf-secrets"
SECRET_KEYS = ["bootstrap_secret", "database_url", "encryption_key", "postgres_password"]


def log(message):
    print(f"[helm-chart-e2e] {message}", flush=True)


def run(command, timeout=180, input_text=None):
    return subprocess.run(
        command,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def checked(command, timeout=180, input_text=None):
    result = run(command, timeout=timeout, input_text=input_text)
    if result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {command}\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def kubectl(*args, check=True, timeout=180, input_text=None):
    result = run(["kubectl", *args], timeout=timeout, input_text=input_text)
    if check and result.returncode != 0:
        raise AssertionError(
            f"kubectl {' '.join(args)} failed ({result.returncode})\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result.stdout.strip()


def helm(*args, timeout=300, check=True):
    result = run(["helm", *args], timeout=timeout)
    if check and result.returncode != 0:
        raise AssertionError(
            f"helm {' '.join(args)} failed ({result.returncode})\n"
            f"stdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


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


def eventually(step, timeout=180):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            return step()
        except (AssertionError, OSError, urllib.error.URLError, http.client.HTTPException) as error:
            last = error
            time.sleep(1)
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
        connection.request("GET", path, headers={"Host": SITE_HOST, "User-Agent": "Aegis-helm-check"})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


def read_secret():
    result = kubectl("--namespace", NAMESPACE, "get", "secret", SECRET_NAME, "-o", "json")
    secret = json.loads(result)
    data = secret.get("data", {})
    if sorted(data) != sorted(SECRET_KEYS):
        raise AssertionError(f"secret keys are {sorted(data)}, expected {sorted(SECRET_KEYS)}")
    decoded = {}
    for name, value in data.items():
        raw = base64.b64decode(value).decode("utf-8")
        if not raw:
            raise AssertionError(f"secret {name} is empty")
        decoded[name] = raw
    return data, decoded


def check_secret_values(decoded):
    if not re.fullmatch(r"[A-Za-z0-9_-]{64}", decoded["bootstrap_secret"]):
        raise AssertionError("bootstrap_secret is not 64 URL-safe characters")
    encryption = base64.b64decode(decoded["encryption_key"])
    if len(encryption) != 32:
        raise AssertionError(f"encryption_key decodes to {len(encryption)} bytes, expected 32")
    if decoded["database_url"] != f"postgres://aegis_waf:{decoded['postgres_password']}@db:5432/aegis_waf?sslmode=disable":
        raise AssertionError("database_url does not embed the generated postgres password")


def wait_workloads():
    kubectl("--namespace", NAMESPACE, "rollout", "status", "statefulset/aegis-waf-db", "--timeout=300s", timeout=360)
    kubectl("--namespace", NAMESPACE, "rollout", "status", "deployment/aegis-waf", "--timeout=300s", timeout=360)


def apply_upstream():
    manifest = f"""apiVersion: apps/v1
kind: Deployment
metadata:
  name: upstream
  labels:
    app.kubernetes.io/name: helm-upstream
spec:
  replicas: 1
  selector:
    matchLabels:
      app.kubernetes.io/name: helm-upstream
  template:
    metadata:
      labels:
        app.kubernetes.io/name: helm-upstream
    spec:
      automountServiceAccountToken: false
      enableServiceLinks: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
        runAsGroup: 10001
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: upstream
          image: node:22-alpine
          imagePullPolicy: IfNotPresent
          command: ["node", "-e", "require('http').createServer((req,res)=>res.end('helm verified upstream')).listen(8000,'0.0.0.0')"]
          ports:
            - name: http
              containerPort: 8000
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          volumeMounts:
            - name: tmp
              mountPath: /tmp
      volumes:
        - name: tmp
          emptyDir:
            sizeLimit: 8Mi
---
apiVersion: v1
kind: Service
metadata:
  name: upstream
  labels:
    app.kubernetes.io/name: helm-upstream
spec:
  selector:
    app.kubernetes.io/name: helm-upstream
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
        "name": "Helm verification",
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


def sign_in_new(management, bootstrap_secret):
    password = "helm chart e2e " + secrets.token_urlsafe(18)
    created = management.call("/api/setup", "POST", {
        "username": "helm-admin",
        "password": password,
        "secret": bootstrap_secret,
    }, expected=201)
    if not isinstance(created, dict):
        raise AssertionError(f"setup returned {created!r}")
    login = management.call("/api/login", "POST", {"username": "helm-admin", "password": password})
    management.csrf = login["csrf"]
    me = management.call("/api/me")
    if me.get("username") != "helm-admin":
        raise AssertionError(f"signed-in account is {me!r}")
    return password


def sign_in_existing(management, password):
    login = management.call("/api/login", "POST", {"username": "helm-admin", "password": password})
    management.csrf = login["csrf"]
    me = management.call("/api/me")
    if me.get("username") != "helm-admin":
        raise AssertionError(f"signed-in account is {me!r}")


def check_site_kept(management, site_id):
    sites = management.call("/api/sites")
    ids = {int(site["id"]) for site in sites if isinstance(site, dict) and "id" in site}
    if site_id not in ids:
        raise AssertionError(f"stored site {site_id} is missing after the upgrade or reinstall: {sorted(ids)}")


@contextlib.contextmanager
def management_session():
    port = free_port()
    with PortForward("deployment/" + RELEASE, port, 9090):
        wait_http(f"http://127.0.0.1:{port}/readyz")
        yield Management(port)


def check_upgrade_refuses_missing_secret(secret_data):
    log("deleting the kept Secret and checking that an upgrade refuses to generate new keys")
    kubectl("--namespace", NAMESPACE, "delete", "secret", SECRET_NAME)
    refused = helm("upgrade", RELEASE, str(CHART), "--namespace", NAMESPACE,
                   "--reuse-values", "--set", "resources.requests.memory=850Mi",
                   check=False, timeout=600)
    message = refused.stdout + refused.stderr
    if refused.returncode == 0:
        raise AssertionError(f"helm upgrade succeeded after the Secret was deleted:\n{message}")
    if "is missing during an upgrade; refusing to generate new encryption or database keys" not in message:
        raise AssertionError(f"helm upgrade refusal does not explain the missing Secret:\n{message}")
    if run(["kubectl", "--namespace", NAMESPACE, "get", "secret", SECRET_NAME]).returncode == 0:
        raise AssertionError("the refused upgrade created a new Secret")
    restore = {
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": SECRET_NAME,
            "labels": {"app.kubernetes.io/name": "aegis-waf"},
            "annotations": {"helm.sh/resource-policy": "keep"},
        },
        "type": "Opaque",
        "data": secret_data,
    }
    kubectl("--namespace", NAMESPACE, "apply", "-f", "-", input_text=json.dumps(restore))
    restored, _ = read_secret()
    if restored != secret_data:
        raise AssertionError("restoring the Secret did not return the kept values")
    log("the upgrade with a missing Secret was refused and the kept Secret was restored")


def check_okd_render(temp):
    rendered = helm("template", RELEASE, str(CHART), "--namespace", NAMESPACE,
                    "--set", "okd.enabled=true", "--no-hooks").stdout
    for field in ("runAsUser:", "runAsGroup:", "fsGroup:"):
        if field in rendered:
            raise AssertionError(f"okd.enabled render still sets {field}")
    path = temp / "okd-render.yaml"
    path.write_text(rendered, encoding="utf-8")
    kubectl("--namespace", NAMESPACE, "apply", "--dry-run=server", "-f", str(path), timeout=120)
    log("okd.enabled render has no fixed user IDs and the API server accepts it")


def main():
    if sys.platform != "linux":
        raise AssertionError("the Helm chart end-to-end check runs on Linux")
    for tool in ("docker", "kind", "kubectl", "helm", "openssl"):
        if shutil.which(tool) is None:
            raise AssertionError(f"{tool} is required for the Helm chart end-to-end check")
    checked(["docker", "info"])
    lint = helm("lint", str(CHART))
    if "0 chart(s) failed" not in lint.stdout:
        raise AssertionError(f"helm lint output is unexpected:\n{lint.stdout}")

    cluster_name = f"aegis-helm-e2e-{os.getpid()}"
    temp = Path(tempfile.mkdtemp(prefix="aegis-helm-e2e-"))
    cluster_created = False
    try:
        log(f"creating kind cluster {cluster_name}")
        checked(["kind", "create", "cluster", "--name", cluster_name, "--wait", "180s"], timeout=900)
        cluster_created = True
        context = kubectl("config", "current-context")
        if context != f"kind-{cluster_name}":
            raise AssertionError(f"kind set the context to {context}")
        log("enforcing the restricted Pod Security Standard on the namespace")
        kubectl("create", "namespace", NAMESPACE)
        kubectl("label", "namespace", NAMESPACE,
                "pod-security.kubernetes.io/enforce=restricted",
                "pod-security.kubernetes.io/enforce-version=latest",
                "pod-security.kubernetes.io/warn=restricted")

        log("installing the chart")
        install = helm("install", RELEASE, str(CHART), "--namespace", NAMESPACE, timeout=600)
        if "port-forward deployment/aegis-waf 9090:9090" not in install.stdout:
            raise AssertionError(f"install notes are missing the port-forward command:\n{install.stdout}")
        if "helm uninstall" not in install.stdout or "delete pvc data-aegis-waf-db-0" not in install.stdout:
            raise AssertionError(f"install notes are missing the uninstall and removal steps:\n{install.stdout}")
        wait_workloads()
        secret_data, decoded = read_secret()
        check_secret_values(decoded)
        for name, value in decoded.items():
            if value in install.stdout:
                raise AssertionError(f"the chart notes printed the secret value {name}")
        log("install created the Secret and both pods are ready")

        test = helm("test", RELEASE, "--namespace", NAMESPACE, "--timeout", "180s", timeout=240)
        if re.search(r"Phase:\s+Succeeded", test.stdout) is None:
            raise AssertionError(f"helm test did not succeed:\n{test.stdout}")

        log("deploying a fixture upstream and protecting an application")
        apply_upstream()
        with management_session() as management:
            password = sign_in_new(management, decoded["bootstrap_secret"])
            site_id = create_site(management, temp)
            attach_baseline(management, site_id)
        with PortForward("service/" + RELEASE, free_port(), 80) as public_forward:
            check_protection_and_attack(public_forward.local_port)
        log("signed in, proxied the application, and blocked the attack while the benign request passed")

        log("upgrading a setting and keeping the Secret and database")
        pvc_uid = kubectl("--namespace", NAMESPACE, "get", "pvc", "data-aegis-waf-db-0", "-o", "jsonpath={.metadata.uid}")
        upgrade = helm("upgrade", RELEASE, str(CHART), "--namespace", NAMESPACE,
                       "--reuse-values", "--set", "resources.requests.memory=800Mi", timeout=600)
        if "port-forward deployment/aegis-waf 9090:9090" not in upgrade.stdout:
            raise AssertionError("upgrade notes lost the port-forward command")
        wait_workloads()
        after_data, _ = read_secret()
        if after_data != secret_data:
            raise AssertionError("helm upgrade changed the generated Secret values")
        if kubectl("--namespace", NAMESPACE, "get", "pvc", "data-aegis-waf-db-0", "-o", "jsonpath={.metadata.uid}") != pvc_uid:
            raise AssertionError("helm upgrade replaced the database volume")
        memory = kubectl("--namespace", NAMESPACE, "get", "deployment", RELEASE,
                         "-o", "jsonpath={.spec.template.spec.containers[0].resources.requests.memory}")
        if memory != "800Mi":
            raise AssertionError(f"the changed setting did not take effect: memory request is {memory!r}")
        with management_session() as management:
            sign_in_existing(management, password)
            check_site_kept(management, site_id)
        with PortForward("service/" + RELEASE, free_port(), 80) as upgraded_forward:
            check_protection_and_attack(upgraded_forward.local_port)
        log("upgrade kept the keys, database volume and stored website, and applied the new setting")

        log("uninstalling, checking kept data, and installing again over it")
        helm("uninstall", RELEASE, "--namespace", NAMESPACE, "--wait", "--timeout", "180s", timeout=240)
        if run(["kubectl", "--namespace", NAMESPACE, "get", "deployment", RELEASE]).returncode == 0:
            raise AssertionError("helm uninstall left the Deployment behind")
        if run(["kubectl", "--namespace", NAMESPACE, "get", "statefulset", "aegis-waf-db"]).returncode == 0:
            raise AssertionError("helm uninstall left the StatefulSet behind")
        kept_data, _ = read_secret()
        if kept_data != secret_data:
            raise AssertionError("helm uninstall changed or removed the kept Secret")
        phase = kubectl("--namespace", NAMESPACE, "get", "pvc", "data-aegis-waf-db-0", "-o", "jsonpath={.status.phase}")
        if kubectl("--namespace", NAMESPACE, "get", "pvc", "data-aegis-waf-db-0", "-o", "jsonpath={.metadata.uid}") != pvc_uid:
            raise AssertionError("helm uninstall replaced the database volume")
        log(f"uninstall removed the workloads and kept the Secret and database volume ({phase})")

        reinstall = helm("install", RELEASE, str(CHART), "--namespace", NAMESPACE, timeout=600)
        if "port-forward deployment/aegis-waf 9090:9090" not in reinstall.stdout:
            raise AssertionError("reinstall notes are missing the port-forward command")
        wait_workloads()
        reused_data, _ = read_secret()
        if reused_data != secret_data:
            raise AssertionError("installing again over kept data replaced the Secret values")
        with management_session() as management:
            sign_in_existing(management, password)
            check_site_kept(management, site_id)
        with PortForward("service/" + RELEASE, free_port(), 80) as reinstalled_forward:
            check_protection_and_attack(reinstalled_forward.local_port)
        log("install over kept data reused the key, database volume, administrator and website")

        check_upgrade_refuses_missing_secret(secret_data)
        check_okd_render(temp)
        log("all Helm chart end-to-end checks passed")
    finally:
        if cluster_created:
            run(["kind", "delete", "cluster", "--name", cluster_name], timeout=300)
        shutil.rmtree(temp, ignore_errors=True)


if __name__ == "__main__":
    main()
