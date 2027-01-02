#!/usr/bin/env python3
"""Self-test and static guard for the shared test network helper.

Run with: python3 tests/test_networks_test.py
(the Go wrapper tests/test_networks_test.go runs this through go test).

No Docker daemon is needed: the helper's command runner is stood in, and the
static guard scans the test harness sources on disk.

The guard exempts a `*_test.py` file only while a Go wrapper `<name>_test.go`
sits beside it: such a self-test embeds command strings as assertion data and
never starts a container, while a Python file without that wrapper is graded
like any harness, so a harness named like a self-test is still caught.
"""
from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS))

import test_networks as networks

HELPER_FUNCTIONS = {
    "ComposeNetwork", "cleanup_project", "compose_environment", "compose_file",
    "create_network", "pick_subnet", "register_cleanup", "retry_on_overlap",
    "rewrite_network_file",
}
DIRECT_NETWORK_CREATE = re.compile(
    r"""["']network["']\s*,\s*["']create["']|\bnetwork\s+create\b""")
# A command starts a string or follows a shell separator; prose such as
# "(docker compose stack)" in a message is not a command the file runs.
COMPOSE_COMMAND = re.compile(r"(?:^|[;&|]|\n)\s*(?:docker\s+)?compose\s+\w+")


class FakeDocker:
    """Record Docker helper calls and return scripted results."""

    def __init__(self, results=None):
        self.results = list(results or [])
        self.calls = []

    def __call__(self, arguments, timeout=60):
        self.calls.append(tuple(arguments))
        if self.results:
            return self.results.pop(0)
        return subprocess.CompletedProcess(["docker", *arguments], 0, "", "")


def completed(returncode=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(["docker"], returncode, stdout, stderr)


def helper_calls(source):
    """Return the test_networks function names a source file references."""
    calls = set(re.findall(r"\btest_networks\.(\w+)\s*\(", source))
    imported = re.findall(r"from\s+test_networks\s+import\s+([^\n]+)", source)
    names = {word for segment in imported for word in re.findall(r"\w+", segment)}
    return calls | names


def mentions_compose(tree):
    """Return True when one source file runs a docker compose command.

    Any verb counts, not a fixed list: `docker compose create` builds the
    project's networks too, so a guard that names verbs misses the next one.
    """
    for node in ast.walk(tree):
        if not isinstance(node, ast.Constant) or not isinstance(node.value, str):
            continue
        if node.value == "compose" or COMPOSE_COMMAND.search(node.value):
            return True
    return False


def is_self_test(path):
    """Return True for a Python self-test that a Go wrapper runs under go test."""
    return path.name.endswith("_test.py") and path.with_suffix(".go").is_file()


def network_violations(directory):
    """Return files that create a Docker network without the shared helper."""
    problems = []
    for path in sorted(Path(directory).rglob("*.py")):
        if path.name == "test_networks.py" or is_self_test(path):
            continue
        source = path.read_text(encoding="utf-8")
        if DIRECT_NETWORK_CREATE.search(source):
            problems.append(f"{path}: creates a network without test_networks")
            continue
        try:
            tree = ast.parse(source)
        except SyntaxError:
            continue
        if not mentions_compose(tree):
            continue
        if not (helper_calls(source) & HELPER_FUNCTIONS):
            problems.append(f"{path}: starts Compose without test_networks")
    return problems


class SubnetSelectionTests(unittest.TestCase):
    def test_private_candidate_is_a_private_slash_24(self):
        subnet = networks.private_candidates()[0]
        self.assertTrue(subnet.startswith("10.213."))
        self.assertTrue(subnet.endswith(".0/24"))
        self.assertTrue(networks.private_candidates()[1].endswith(".0/24"))

    def test_pick_subnet_skips_used_and_excluded_ranges(self):
        candidates = ("10.213.20.0/24", "10.213.21.0/24", "10.213.22.0/24")
        used = {"10.213.20.0/25"}
        subnet = networks.pick_subnet(candidates=candidates, used=used,
                                      exclude={"10.213.21.0/24"})
        self.assertEqual(subnet, "10.213.22.0/24")

    def test_pick_subnet_raises_when_every_candidate_is_used(self):
        candidates = ("10.213.20.0/24",)
        with self.assertRaises(RuntimeError):
            networks.pick_subnet(candidates=candidates, used={"10.213.20.0/24"})

    def test_gateway_is_the_first_host_address(self):
        self.assertEqual(networks.gateway_address("10.213.44.0/24"), "10.213.44.1")

    def test_used_subnets_reads_network_inspect(self):
        inspected = json.dumps([
            {"IPAM": {"Config": [{"Subnet": "10.213.20.0/24"}]}},
            {"IPAM": {"Config": [{"Subnet": "10.213.21.0/24"}]}},
        ])
        docker = FakeDocker([completed(stdout="one\n"), completed(stdout=inspected)])
        used = networks.used_docker_subnets(docker)
        self.assertEqual(used, {"10.213.20.0/24", "10.213.21.0/24"})
        self.assertEqual(docker.calls[0], ("network", "ls", "-q"))


class CreateNetworkTests(unittest.TestCase):
    def test_retries_another_subnet_on_overlap(self):
        docker = FakeDocker([
            completed(stdout=""),
            completed(1, stderr="Error response from daemon: Pool overlaps with other one on this address space"),
            completed(stdout=""),
            completed(0),
        ])
        subnet = networks.create_network(
            "aegis-test", execute=docker,
            candidates=("10.213.20.0/24", "10.213.21.0/24"))
        self.assertIn(subnet, ("10.213.20.0/24", "10.213.21.0/24"))
        creates = [call for call in docker.calls if call[:2] == ("network", "create")]
        self.assertEqual(len(creates), 2)
        self.assertNotEqual(creates[0][3], creates[1][3])

    def test_non_overlap_failure_stops_at_once(self):
        docker = FakeDocker([
            completed(stdout=""),
            completed(1, stderr="network with name x already exists"),
        ])
        with self.assertRaises(RuntimeError):
            networks.create_network("aegis-test", execute=docker,
                                    candidates=("10.213.20.0/24", "10.213.21.0/24"))
        creates = [call for call in docker.calls if call[:2] == ("network", "create")]
        self.assertEqual(len(creates), 1)


class ComposeOverrideTests(unittest.TestCase):
    def setUp(self):
        self.temp = Path(tempfile.mkdtemp(prefix="network-helper-test-"))
        self.addCleanup(shutil.rmtree, self.temp, ignore_errors=True)

    def test_compose_network_writes_small_override_and_rewrites_on_overlap(self):
        network = networks.ComposeNetwork(
            "aegis-example", self.temp, subnet="10.213.30.0/24",
            candidates=("10.213.30.0/24", "10.213.31.0/24"), execute=FakeDocker())
        document = json.loads(network.path.read_text(encoding="utf-8"))
        self.assertEqual(document, networks.network_override("10.213.30.0/24"))
        self.assertEqual(network.gateway, "10.213.30.1")
        network.rewrite()
        self.assertEqual(network.subnet, "10.213.31.0/24")
        document = json.loads(network.path.read_text(encoding="utf-8"))
        self.assertEqual(document["networks"]["default"]["ipam"]["config"][0]["subnet"],
                         "10.213.31.0/24")

    def test_compose_network_refreshes_extra_service_settings_on_rewrite(self):
        def extra(subnet):
            host = subnet.rsplit(".", 1)[0] + ".53"
            return {"services": {"app": {
                "extra_hosts": [f"api.github.com:{host}"],
                "networks": {"default": {"ipv4_address": host}}}}}

        network = networks.ComposeNetwork(
            "aegis-example", self.temp, subnet="10.213.30.0/24",
            candidates=("10.213.30.0/24", "10.213.31.0/24"), execute=FakeDocker(),
            extra=extra)
        document = json.loads(network.path.read_text(encoding="utf-8"))
        self.assertEqual(document, networks.network_override("10.213.30.0/24", extra=extra("10.213.30.0/24")))
        self.assertEqual(document["services"]["app"]["extra_hosts"], ["api.github.com:10.213.30.53"])
        network.rewrite()
        document = json.loads(network.path.read_text(encoding="utf-8"))
        self.assertEqual(document["networks"]["default"]["ipam"]["config"][0]["subnet"],
                         "10.213.31.0/24")
        self.assertEqual(document["services"]["app"]["extra_hosts"], ["api.github.com:10.213.31.53"])
        self.assertEqual(document["services"]["app"]["networks"]["default"]["ipv4_address"],
                         "10.213.31.53")

    def test_rewrite_network_file_chooses_a_different_subnet(self):
        path = self.temp / "network.json"
        path.write_text(json.dumps(networks.network_override("10.213.32.0/24")), encoding="utf-8")
        chosen = networks.rewrite_network_file(
            path, candidates=("10.213.32.0/24", "10.213.33.0/24"))
        self.assertEqual(chosen, "10.213.33.0/24")
        document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(document["networks"]["default"]["ipam"]["config"][0]["subnet"], chosen)

    def test_compose_network_cleanup_is_scoped_to_its_directory(self):
        docker = FakeDocker([
            completed(stdout="container-1\ncontainer-2\n"),
            completed(stdout=json.dumps([
                {"Id": "container-1", "Config": {"Labels": {
                    networks.PROJECT_LABEL: "aegis-example",
                    networks.WORKING_DIR_LABEL: str(self.temp / "install")}}},
                {"Id": "container-2", "Config": {"Labels": {
                    networks.PROJECT_LABEL: "aegis-example",
                    networks.WORKING_DIR_LABEL: str(self.temp.parent / "other-run" / "aegis-waf")}}},
            ])),
            completed(0),
            completed(stdout=""),
            completed(stdout=""),
            completed(stdout=""),
        ])
        network = networks.ComposeNetwork(
            "aegis-example", self.temp, subnet="10.213.30.0/24", execute=docker)
        removed = network.cleanup()
        self.assertEqual(removed, ["container-1"])
        flat = [" ".join(call) for call in docker.calls]
        self.assertIn("rm -f container-1", flat)
        self.assertNotIn("rm -f container-2", flat)

    def test_compose_environment_appends_the_network_file_last(self):
        environment = networks.compose_environment(
            {"HOME": "/home/example"}, "/tmp/network.json", "compose.yaml", "compose.tls.yaml")
        self.assertEqual(environment["COMPOSE_FILE"],
                         "compose.yaml:compose.tls.yaml:/tmp/network.json")
        self.assertEqual(environment["HOME"], "/home/example")


class RetryTests(unittest.TestCase):
    def test_retry_rewrites_and_retries_after_overlap_failure(self):
        calls = []
        rewrites = []

        def invoke():
            calls.append(1)
            if len(calls) == 1:
                raise RuntimeError("Pool overlaps with other one on this address space")
            return completed(0)

        result = networks.retry_on_overlap(invoke, lambda: rewrites.append(1))
        self.assertEqual(result.returncode, 0)
        self.assertEqual(len(calls), 2)
        self.assertEqual(len(rewrites), 1)

    def test_retry_leaves_an_unrelated_failure_alone(self):
        calls = []

        def invoke():
            calls.append(1)
            raise RuntimeError("network helper failed before Docker started")

        with self.assertRaises(RuntimeError):
            networks.retry_on_overlap(invoke, lambda: None)
        self.assertEqual(len(calls), 1)

    def test_retry_gives_up_after_the_attempt_limit(self):
        rewrites = []

        def invoke():
            return completed(1, stderr="Pool overlaps with other one on this address space")

        with self.assertRaises(RuntimeError):
            networks.retry_on_overlap(invoke, lambda: rewrites.append(1), attempts=3)
        self.assertEqual(len(rewrites), 2)


class CleanupTests(unittest.TestCase):
    def setUp(self):
        self.owner = Path(tempfile.mkdtemp(prefix="network-owner-"))
        self.addCleanup(shutil.rmtree, self.owner, ignore_errors=True)

    def test_cleanup_project_removes_containers_networks_and_volumes_by_label(self):
        docker = FakeDocker([
            completed(stdout="container-1\n"),
            completed(0),
            completed(stdout="network-1\n"),
            completed(0),
            completed(stdout="volume-1\n"),
            completed(0),
        ])
        removed = networks.cleanup_project("aegis-example", docker)
        flat = [" ".join(call) for call in docker.calls]
        self.assertEqual(flat[1], "rm -f container-1")
        self.assertEqual(flat[3], "network rm network-1")
        self.assertEqual(flat[5], "volume rm volume-1")
        self.assertIn("label=com.docker.compose.project=aegis-example", flat[0])
        self.assertEqual(removed, ["container-1", "network-1", "volume-1"])

    def test_scoped_cleanup_removes_only_resources_under_the_owner_root(self):
        bystander = "/home/example/aegis-waf"
        installed = self.owner / "aegis-waf"
        containers = json.dumps([
            {"Id": "container-1", "Config": {"Labels": {
                networks.PROJECT_LABEL: "aegis-waf",
                networks.WORKING_DIR_LABEL: str(installed)}}},
            {"Id": "container-2", "Config": {"Labels": {
                networks.PROJECT_LABEL: "aegis-waf",
                networks.WORKING_DIR_LABEL: bystander}}},
        ])
        nets = json.dumps([
            {"Id": "network-1", "Labels": {
                networks.PROJECT_LABEL: "aegis-waf",
                networks.CONFIG_FILES_LABEL: f"{installed}/compose.yaml,{installed}/compose.management-tls.yaml"}},
            {"Id": "network-2", "Labels": {
                networks.PROJECT_LABEL: "aegis-waf",
                networks.WORKING_DIR_LABEL: bystander}},
        ])
        volumes = json.dumps([
            {"Name": "volume-1", "Labels": {networks.PROJECT_LABEL: "aegis-waf"}},
        ])
        docker = FakeDocker([
            completed(stdout="container-1\ncontainer-2\n"),
            completed(stdout=containers),
            completed(0),
            completed(stdout="network-1\nnetwork-2\n"),
            completed(stdout=nets),
            completed(0),
            completed(stdout="volume-1\n"),
            completed(stdout=volumes),
        ])
        removed = networks.cleanup_project("aegis-waf", docker, owner_root=self.owner)
        self.assertEqual(removed, ["container-1", "network-1"])
        flat = [" ".join(call) for call in docker.calls]
        self.assertIn("rm -f container-1", flat)
        self.assertIn("network rm network-1", flat)
        self.assertNotIn("rm -f container-2", flat)
        self.assertNotIn("network rm network-2", flat)
        self.assertFalse(any(call.startswith("volume rm") for call in flat))
        self.assertIn(f"label={networks.PROJECT_LABEL}=aegis-waf", flat[0])

    def test_scoped_cleanup_keeps_resources_whose_labels_cannot_be_read(self):
        docker = FakeDocker([
            completed(stdout="container-1\n"),
            completed(1, stderr="Error response from daemon: No such container"),
            completed(stdout="network-1\n"),
            completed(1, stderr="Error response from daemon: No such network"),
            completed(stdout="volume-1\n"),
            completed(1, stderr="Error response from daemon: No such volume"),
        ])
        removed = networks.cleanup_project("aegis-waf", docker, owner_root=self.owner)
        self.assertEqual(removed, [])
        flat = [" ".join(call) for call in docker.calls]
        self.assertFalse(any(call.startswith(("rm ", "network rm", "volume rm")) for call in flat))

    def test_cleanup_resources_removes_helper_containers_and_network(self):
        docker = FakeDocker()
        original = networks._execute_docker
        networks._execute_docker = docker
        try:
            networks.cleanup_resources(["net-one"], containers=["helper"], volumes=["vol-one"])
        finally:
            networks._execute_docker = original
        flat = [" ".join(call) for call in docker.calls]
        self.assertEqual(flat, ["rm -f helper", "volume rm -f vol-one", "network rm net-one"])


class StaticGuardTests(unittest.TestCase):
    def test_every_test_harness_uses_the_shared_helper(self):
        self.assertEqual(network_violations(TESTS), [])

    def test_guard_rejects_a_new_direct_network_create(self):
        temp = Path(tempfile.mkdtemp(prefix="network-guard-"))
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        (temp / "bad.py").write_text(
            'import subprocess\nsubprocess.run(["docker", "network", "create", "x"])\n',
            encoding="utf-8")
        problems = network_violations(temp)
        self.assertEqual(len(problems), 1)
        self.assertIn("creates a network without test_networks", problems[0])

    def test_guard_rejects_compose_up_without_the_helper(self):
        temp = Path(tempfile.mkdtemp(prefix="network-guard-"))
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        (temp / "bad.py").write_text(
            'command = ["docker", "compose", "up", "-d"]\n', encoding="utf-8")
        problems = network_violations(temp)
        self.assertEqual(len(problems), 1)
        self.assertIn("starts Compose without test_networks", problems[0])

    def test_guard_rejects_a_compose_string_with_any_verb(self):
        temp = Path(tempfile.mkdtemp(prefix="network-guard-"))
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        (temp / "bad.py").write_text(
            'command = "docker compose create"\n', encoding="utf-8")
        problems = network_violations(temp)
        self.assertEqual(len(problems), 1)
        self.assertIn("starts Compose without test_networks", problems[0])

    def test_guard_rejects_a_test_named_file_without_a_go_wrapper(self):
        temp = Path(tempfile.mkdtemp(prefix="network-guard-"))
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        (temp / "sneaky_test.py").write_text(
            'import subprocess\nsubprocess.run(["docker", "network", "create", "x"])\n',
            encoding="utf-8")
        problems = network_violations(temp)
        self.assertEqual(len(problems), 1)
        self.assertIn("creates a network without test_networks", problems[0])

    def test_guard_exempts_a_self_test_that_a_go_wrapper_runs(self):
        temp = Path(tempfile.mkdtemp(prefix="network-guard-"))
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        (temp / "sneaky_test.py").write_text(
            'notice = "docker compose up -d"\n', encoding="utf-8")
        (temp / "sneaky_test.go").write_text("package tests\n", encoding="utf-8")
        self.assertEqual(network_violations(temp), [])

    def test_guard_accepts_a_compose_harness_that_uses_the_helper(self):
        temp = Path(tempfile.mkdtemp(prefix="network-guard-"))
        self.addCleanup(shutil.rmtree, temp, ignore_errors=True)
        (temp / "good.py").write_text(
            "import test_networks\n"
            "network = test_networks.ComposeNetwork('p', __import__('pathlib').Path('.'))\n"
            "command = ['docker', 'compose', 'up', '-d']\n",
            encoding="utf-8")
        self.assertEqual(network_violations(temp), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
