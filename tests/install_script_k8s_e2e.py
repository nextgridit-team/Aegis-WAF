#!/usr/bin/env python3
"""End-to-end check for install.sh on a small Kubernetes cluster (kind).

Creates a throwaway kind cluster, proves Docker is selected without a question
when Docker and a cluster are both available, proves an answer of no changes
nothing, installs Aegis with --target kubernetes, opens the private dashboard
through port-forward and signs in with the generated setup code, proves a
second run changes nothing, and checks the OKD manifest removes assigned user
ids. It removes the cluster, containers and folders it creates.
"""
import base64
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import pty
import fcntl
import re
import secrets
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import termios
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "install.sh"
IMAGE = "ghcr.io/nextgridit-team/aegis-waf"
NAMESPACE = "aegis-waf"
DASHBOARD = re.compile(r"Dashboard:\s+(https?)://(\[[^\]]+\]|[^:/\s]+):(\d+)/")


def log(message):
    print(f"[install-k8s-e2e] {message}", flush=True)


def run(command, cwd=None, env=None, timeout=120):
    return subprocess.run(
        command,
        cwd=cwd,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def checked(command, cwd=None, env=None, timeout=120):
    result = run(command, cwd=cwd, env=env, timeout=timeout)
    if result.returncode != 0:
        raise AssertionError(
            f"command failed ({result.returncode}): {command}\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result


def kubectl(*args, check=True, timeout=120):
    result = run(["kubectl", *args], timeout=timeout)
    if check and result.returncode != 0:
        raise AssertionError(
            f"kubectl {' '.join(args)} failed ({result.returncode})\nstdout:\n{result.stdout}\nstderr:\n{result.stderr}"
        )
    return result.stdout.strip()


def install(*args, env=None, timeout=900):
    return run(["/bin/sh", str(SCRIPT), *args], env=env, timeout=timeout)


def namespace_exists():
    return run(["kubectl", "get", "namespace", NAMESPACE], timeout=60).returncode == 0


def free_port():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def check_bundle(directory):
    secrets_dir = Path(directory) / "secrets"
    if not secrets_dir.is_dir():
        raise AssertionError(f"{secrets_dir} is missing")
    if stat.S_IMODE(secrets_dir.stat().st_mode) != 0o700:
        raise AssertionError("secrets directory is not 0700")
    names = sorted(path.name for path in secrets_dir.iterdir())
    expected = ["bootstrap_secret", "database_url", "encryption_key", "postgres_password"]
    if names != expected:
        raise AssertionError(f"secret files are {names}, expected {expected}")
    values = {}
    for name in names:
        path = secrets_dir / name
        if stat.S_IMODE(path.stat().st_mode) != 0o444:
            raise AssertionError(f"{name} is not 0444")
        text = path.read_text(encoding="utf-8")
        if not text.endswith("\n") or text.count("\n") != 1:
            raise AssertionError(f"{name} is not one newline-terminated value")
        values[name] = text[:-1]
    if not re.fullmatch(r"[0-9a-f]{64}", values["postgres_password"]):
        raise AssertionError("postgres_password is not 64 lowercase hex characters")
    expected_url = f"postgres://aegis_waf:{values['postgres_password']}@db:5432/aegis_waf?sslmode=disable"
    if values["database_url"] != expected_url:
        raise AssertionError("database_url does not embed the generated password as expected")
    if not re.fullmatch(r"[A-Za-z0-9+/]{43}=", values["encryption_key"]):
        raise AssertionError("encryption_key is not base64 of 32 bytes")
    if len(base64.b64decode(values["encryption_key"], validate=True)) != 32:
        raise AssertionError("encryption_key does not decode to 32 bytes")
    if not re.fullmatch(r"[A-Za-z0-9_-]{64}", values["bootstrap_secret"]):
        raise AssertionError("bootstrap_secret is not 64 URL-safe characters")
    return values


def snapshot(directory):
    items = {}
    for path in sorted(Path(directory).rglob("*")):
        rel = str(path.relative_to(directory))
        mode = stat.S_IMODE(path.stat().st_mode)
        if path.is_dir():
            items[rel] = ("dir", mode)
        else:
            items[rel] = ("file", mode, hashlib.sha256(path.read_bytes()).hexdigest())
    return items


def run_with_pty(args, answer, timeout=120):
    master, slave = pty.openpty()

    def setup():
        os.setsid()
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

    process = subprocess.Popen(
        ["/bin/sh", str(SCRIPT), *args],
        stdin=slave,
        stdout=slave,
        stderr=slave,
        preexec_fn=setup,
        close_fds=True,
    )
    os.close(slave)
    output = b""
    sent = False
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.2)
        if ready:
            try:
                chunk = os.read(master, 4096)
            except OSError:
                break
            if not chunk:
                break
            output += chunk
            if not sent and b"[y/N]" in output:
                os.write(master, answer)
                sent = True
        elif process.poll() is not None:
            break
    if process.poll() is None:
        process.kill()
    process.wait(timeout=5)
    os.close(master)
    return process.returncode, output.decode("utf-8", errors="replace")


def request(opener, method, url, payload=None):
    headers = {"X-Requested-With": "aegis-waf"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with opener.open(req, timeout=30) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


def wait_http(url, timeout=60):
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


def check_manifest_render():
    base = checked(["kubectl", "kustomize", str(ROOT / "deploy" / "kubernetes")]).stdout
    if "runAsUser:" not in base or "fsGroup:" not in base:
        raise AssertionError("the Kubernetes manifest does not pin the database user and group")
    okd = checked(["kubectl", "kustomize", str(ROOT / "deploy" / "okd")]).stdout
    for field in ("runAsUser", "runAsGroup", "fsGroup"):
        if field in okd:
            raise AssertionError(f"the OKD manifest still sets {field}; the cluster must assign user ids")
    log("OKD manifest render assigns user ids instead of pinning them")


def main():
    if sys.platform != "linux":
        raise AssertionError("the Kubernetes end-to-end install check runs on Linux")
    for tool in ("docker", "kind", "kubectl"):
        if shutil.which(tool) is None:
            raise AssertionError(f"{tool} is required for the Kubernetes end-to-end install check")
    checked(["docker", "info"])
    check_manifest_render()

    cluster_name = f"aegis-install-e2e-{os.getpid()}"
    base = Path(tempfile.mkdtemp(prefix="aegis-install-k8s-e2e-"))
    port_forward = None
    cluster_created = False
    try:
        log(f"creating kind cluster {cluster_name}")
        checked(["kind", "create", "cluster", "--name", cluster_name, "--wait", "180s"], timeout=600)
        cluster_created = True
        context = kubectl("config", "current-context")
        if context != f"kind-{cluster_name}":
            raise AssertionError(f"kind set the context to {context}, expected kind-{cluster_name}")
        classes = kubectl("get", "storageclass", "-o", "jsonpath={.items[*].metadata.name}")
        if "standard" not in classes:
            raise AssertionError(f"the kind cluster has no default storage class: {classes}")
        log(f"kind cluster ready: context {context}")

        log("Docker is chosen without a question when Docker and a cluster are both available")
        dry_dir = base / "docker-dry"
        p_http, p_https, p_mgmt = free_port(), free_port(), free_port()
        dry = install(
            "--dry-run",
            "--dir", str(dry_dir),
            "--http-port", str(p_http),
            "--https-port", str(p_https),
            "--management-port", str(p_mgmt),
        )
        if dry.returncode != 0:
            raise AssertionError(f"Docker dry run failed:\nstdout:\n{dry.stdout}\nstderr:\n{dry.stderr}")
        if "Dry run: nothing was downloaded, created or started." not in dry.stdout:
            raise AssertionError(f"Docker dry run output is unexpected:\n{dry.stdout}")
        if "compose.yaml, compose.management-tls.yaml" not in dry.stdout:
            raise AssertionError(f"Docker was not selected with a cluster present:\n{dry.stdout}")
        if "Namespace:  aegis-waf" in dry.stdout or "[y/N]" in dry.stdout + dry.stderr:
            raise AssertionError(f"the Docker path asked about clusters:\n{dry.stdout}")
        if dry_dir.exists():
            raise AssertionError("the Docker dry run created its folder")
        if namespace_exists():
            raise AssertionError("the Docker dry run created the cluster namespace")
        log("Docker selected without a question while the cluster was reachable")

        log("refused cluster targets and an unanswered confirmation change nothing")
        for target_name in ("okd", "openshift"):
            mismatch = install("--target", target_name, "--dir", str(base / f"mismatch-{target_name}"), "--yes")
            if mismatch.returncode == 0:
                raise AssertionError(f"--target {target_name} succeeded on a plain Kubernetes cluster")
            if "is Kubernetes, not OKD or OpenShift" not in mismatch.stderr:
                raise AssertionError(f"--target {target_name} output is unexpected:\n{mismatch.stderr}")
        if namespace_exists():
            raise AssertionError("a refused target created the namespace")

        no_dir = base / "no-answer"
        returncode, output = run_with_pty(
            ["--target", "kubernetes", "--dir", str(no_dir)],
            b"no\n",
        )
        if returncode == 0:
            raise AssertionError(f"the cluster install continued after a no answer:\n{output}")
        for expected in (
            "Cluster:",
            "Context:",
            "Namespace:  aegis-waf",
            f"kind-{cluster_name}",
            "[y/N]",
            "Nothing was installed.",
        ):
            if expected not in output:
                raise AssertionError(f"the no-answer output is missing {expected!r}:\n{output}")
        if no_dir.exists():
            raise AssertionError("the no-answer attempt created the installation folder")
        if namespace_exists():
            raise AssertionError("the no-answer attempt created the namespace")
        log("a no answer showed the cluster, context and namespace and changed nothing")

        log("installing into the kind cluster with --target kubernetes --yes")
        directory = base / "install"
        first = install("--target", "kubernetes", "--dir", str(directory), "--yes", timeout=900)
        if first.returncode != 0:
            raise AssertionError(f"cluster install failed:\nstdout:\n{first.stdout}\nstderr:\n{first.stderr}")
        for expected in (
            "Target:     Kubernetes",
            f"Context:    {context}",
            "Namespace:  aegis-waf",
            "Dashboard:  http://localhost:9090/",
            f"kubectl -n {NAMESPACE} port-forward deployment/aegis-waf 9090:9090",
            "did not create a public address",
            "Keep a copy of",
        ):
            if expected not in first.stdout:
                raise AssertionError(f"install output is missing {expected!r}:\n{first.stdout}")
        match = DASHBOARD.search(first.stdout)
        if match is None or match.group(1) != "http" or match.group(2) != "localhost" or match.group(3) != "9090":
            raise AssertionError(f"unexpected dashboard address:\n{first.stdout}")
        values = check_bundle(directory)
        if f"Setup code: {values['bootstrap_secret']}" not in first.stdout:
            raise AssertionError("the printed setup code does not match secrets/bootstrap_secret")
        for name in ("kustomization.yaml", "app.yaml", "database.yaml", "network-policy.yaml"):
            if not (directory / "deploy" / "kubernetes" / name).is_file():
                raise AssertionError(f"deploy/kubernetes/{name} is missing")
        kustomization = (directory / "deploy" / "kubernetes" / "kustomization.yaml").read_text(encoding="utf-8")
        if f"name: {IMAGE}" not in kustomization or "newTag: latest" not in kustomization:
            raise AssertionError("the installed kustomization does not carry the image and tag")

        secret = json.loads(kubectl("--namespace", NAMESPACE, "get", "secret", "aegis-waf-secrets", "-o", "json"))
        data = secret.get("data", {})
        if sorted(data) != sorted(values):
            raise AssertionError(f"the cluster secret keys are {sorted(data)}, expected {sorted(values)}")
        for name, value in values.items():
            if base64.b64decode(data[name]).decode("utf-8").rstrip("\n") != value:
                raise AssertionError(f"the cluster secret {name} does not match the local key")
        ready_deployment = kubectl("--namespace", NAMESPACE, "get", "deployment", "aegis-waf", "-o", "jsonpath={.status.readyReplicas}")
        ready_statefulset = kubectl("--namespace", NAMESPACE, "get", "statefulset", "aegis-waf-db", "-o", "jsonpath={.status.readyReplicas}")
        if ready_deployment != "1" or ready_statefulset != "1":
            raise AssertionError(f"pods are not ready: app={ready_deployment} db={ready_statefulset}")
        services = json.loads(kubectl("--namespace", NAMESPACE, "get", "services", "-o", "json"))
        for service in services.get("items", []):
            for port in service.get("spec", {}).get("ports", []):
                if port.get("port") == 9090 or port.get("targetPort") == 9090:
                    raise AssertionError("a Service publishes the management dashboard port")
        log("cluster install created the namespace, keys, files and ready pods privately")

        log("opening the dashboard through port-forward and signing in")
        port = free_port()
        port_forward = subprocess.Popen(
            ["kubectl", "--namespace", NAMESPACE, "port-forward", "deployment/aegis-waf", f"{port}:9090"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        base_url = f"http://127.0.0.1:{port}"
        wait_http(f"{base_url}/readyz")
        jar = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
        status, page = request(opener, "GET", f"{base_url}/")
        if status != 200 or "<html" not in page.lower():
            raise AssertionError(f"dashboard page failed: {status}\n{page[:500]}")
        password = "install k8s e2e " + secrets.token_urlsafe(12)
        status, body = request(
            opener,
            "POST",
            f"{base_url}/api/setup",
            {"username": "admin", "password": password, "secret": values["bootstrap_secret"]},
        )
        if status != 201:
            raise AssertionError(f"setup with the generated bootstrap secret answered {status}: {body}")
        status, body = request(
            opener,
            "POST",
            f"{base_url}/api/login",
            {"username": "admin", "password": password},
        )
        if status != 200:
            raise AssertionError(f"sign-in through port-forward answered {status}: {body}")
        status, body = request(opener, "GET", f"{base_url}/api/me")
        if status != 200 or '"username"' not in body:
            raise AssertionError(f"authenticated read after sign-in answered {status}: {body}")
        port_forward.terminate()
        port_forward.wait(timeout=30)
        port_forward = None
        log("dashboard opened through port-forward and sign-in worked")

        log("second run on the same installation changes nothing")
        before_files = snapshot(directory)
        before_deployment = kubectl("--namespace", NAMESPACE, "get", "deployment", "aegis-waf", "-o", "jsonpath={.metadata.resourceVersion}")
        before_statefulset = kubectl("--namespace", NAMESPACE, "get", "statefulset", "aegis-waf-db", "-o", "jsonpath={.metadata.resourceVersion}")
        before_secret = kubectl("--namespace", NAMESPACE, "get", "secret", "aegis-waf-secrets", "-o", "jsonpath={.metadata.resourceVersion}")
        before_pod = kubectl("--namespace", NAMESPACE, "get", "pods", "-l", "app.kubernetes.io/name=aegis-waf", "-o", "jsonpath={.items[0].metadata.name}")
        second = install("--target", "kubernetes", "--dir", str(directory), "--yes", timeout=180)
        if second.returncode != 0:
            raise AssertionError(f"second cluster run failed:\nstdout:\n{second.stdout}\nstderr:\n{second.stderr}")
        for expected in ("already installed in namespace aegis-waf", "Nothing was changed.", "port-forward deployment/aegis-waf 9090:9090"):
            if expected not in second.stdout:
                raise AssertionError(f"second run output is missing {expected!r}:\n{second.stdout}")
        if snapshot(directory) != before_files:
            raise AssertionError("the second run changed files in the installation folder")
        after_values = (
            kubectl("--namespace", NAMESPACE, "get", "deployment", "aegis-waf", "-o", "jsonpath={.metadata.resourceVersion}"),
            kubectl("--namespace", NAMESPACE, "get", "statefulset", "aegis-waf-db", "-o", "jsonpath={.metadata.resourceVersion}"),
            kubectl("--namespace", NAMESPACE, "get", "secret", "aegis-waf-secrets", "-o", "jsonpath={.metadata.resourceVersion}"),
            kubectl("--namespace", NAMESPACE, "get", "pods", "-l", "app.kubernetes.io/name=aegis-waf", "-o", "jsonpath={.items[0].metadata.name}"),
        )
        if after_values != (before_deployment, before_statefulset, before_secret, before_pod):
            raise AssertionError("the second run changed cluster resources")
        log("second run left files and cluster resources unchanged")
    finally:
        if port_forward is not None:
            port_forward.terminate()
            try:
                port_forward.wait(timeout=30)
            except subprocess.TimeoutExpired:
                port_forward.kill()
        if cluster_created:
            run(["kind", "delete", "cluster", "--name", cluster_name], timeout=180)
        shutil.rmtree(base, ignore_errors=True)

    log("all Kubernetes end-to-end install checks passed")


if __name__ == "__main__":
    main()
