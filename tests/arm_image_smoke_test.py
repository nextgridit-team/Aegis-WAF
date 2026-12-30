#!/usr/bin/env python3
"""Self-test for the ARM image smoke check without Docker or a server.

The merge-arm check copies the serving container's program file out with
docker cp and searches the copy on the host, so the search never runs
under the container's emulation. These tests exercise the scan and the
copy wiring with stand-ins for docker: a copy carrying the placeholder
marker fails, a missing, empty or unreadable copy fails with a clear
message, and the temporary copy is removed on every path.

Run with: python3 tests/arm_image_smoke_test.py (unittest -h shows options).
"""

import importlib.util
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"
HARNESS = TESTS / "arm-image-smoke.py"
if str(TESTS) not in sys.path:
    sys.path.insert(0, str(TESTS))
_spec = importlib.util.spec_from_file_location("arm_image_smoke", HARNESS)
assert _spec is not None and _spec.loader is not None
smoke = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(smoke)

import dashboard_assets  # noqa: E402  (sibling of the loaded harness)

MARKER = dashboard_assets.PLACEHOLDER_MARKER.encode()


class FakeStack:
    """Stand-in ComposeStack serving one fixed container id for the app."""

    def __init__(self, container_id: str = "fake-serving-container") -> None:
        self.container_id = container_id

    def container(self, service: str) -> str:
        assert service == "app", f"the check asked for service {service}"
        return self.container_id


def fake_copy(content: bytes):
    """Return a run() stand-in and its call record; it writes content to the copy."""
    recorded: dict[str, object] = {}

    def fake_run(*args: object, **kwargs: object) -> None:
        recorded["args"] = args
        destination = Path(str(args[-1]))
        recorded["destination"] = destination
        destination.write_bytes(content)

    return fake_run, recorded


def failing_copy():
    """Return a run() stand-in whose docker cp fails and its call record."""
    recorded: dict[str, object] = {}

    def fake_run(*args: object, **kwargs: object) -> None:
        recorded["args"] = args
        recorded["destination"] = Path(str(args[-1]))
        raise RuntimeError(f"Command failed: {args[0]} {args[1]}\nError: No such container:path")

    return fake_run, recorded


class ScanProgramFileTests(unittest.TestCase):
    """The host-side search refuses the marker and every unreadable copy."""

    def test_clean_file_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "aegis-waf"
            path.write_bytes(b"\x7fELF" + b"program " * 4096)
            smoke.scan_program_file(path)

    def test_marker_in_the_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "aegis-waf"
            path.write_bytes(b"\x7fELF lead " + MARKER + b" trail")
            with self.assertRaisesRegex(AssertionError, "placeholder"):
                smoke.scan_program_file(path)

    def test_marker_split_at_every_chunk_offset_is_found(self) -> None:
        # The marker can straddle the read boundary with 1 to len-1 bytes in
        # the first chunk; the carry-over must catch every such position.
        for offset in (1, 13, len(MARKER) - 1):
            with self.subTest(offset=offset):
                with tempfile.TemporaryDirectory() as directory:
                    path = Path(directory) / "aegis-waf"
                    split = smoke.SCAN_CHUNK_BYTES - offset
                    path.write_bytes(b"a" * split + MARKER + b"z" * 4096)
                    with self.assertRaises(AssertionError):
                        smoke.scan_program_file(path)

    def test_clean_file_larger_than_one_chunk_passes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "aegis-waf"
            path.write_bytes(b"q" * (smoke.SCAN_CHUNK_BYTES * 2 + 7))
            smoke.scan_program_file(path)

    def test_missing_file_fails_with_a_clear_message(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "absent"
            with self.assertRaisesRegex(RuntimeError, "could not read"):
                smoke.scan_program_file(path)

    def test_empty_file_fails_with_a_clear_message(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "aegis-waf"
            path.write_bytes(b"")
            with self.assertRaisesRegex(RuntimeError, "empty"):
                smoke.scan_program_file(path)

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads every file")
    def test_unreadable_file_fails_with_a_clear_message(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "aegis-waf"
            path.write_bytes(b"\x7fELF program")
            path.chmod(0)
            try:
                with self.assertRaisesRegex(RuntimeError, "could not read"):
                    smoke.scan_program_file(path)
            finally:
                path.chmod(stat.S_IRUSR | stat.S_IWUSR)


class CopyAndScanProgramFileTests(unittest.TestCase):
    """The check copies the serving container's file out and removes the copy."""

    def test_copy_uses_the_serving_container_and_program_path(self) -> None:
        fake_run, recorded = fake_copy(b"\x7fELF clean program")
        with mock.patch.object(smoke, "run", fake_run):
            smoke.copy_and_scan_program_file(FakeStack("fake-serving-container"))
        self.assertEqual(smoke.PROGRAM_PATH, "/usr/local/bin/aegis-waf")
        self.assertEqual(
            recorded["args"],
            ("docker", "cp", "fake-serving-container:" + smoke.PROGRAM_PATH, str(recorded["destination"])),
        )

    def test_clean_copy_passes_and_is_removed(self) -> None:
        fake_run, recorded = fake_copy(b"\x7fELF clean program")
        with mock.patch.object(smoke, "run", fake_run):
            smoke.copy_and_scan_program_file(FakeStack())
        self.assertFalse(recorded["destination"].exists(), "the temporary copy outlived the check")
        self.assertFalse(recorded["destination"].parent.exists(), "the scan directory outlived the check")

    def test_marker_copy_fails_and_is_removed(self) -> None:
        fake_run, recorded = fake_copy(b"lead " + MARKER)
        with mock.patch.object(smoke, "run", fake_run):
            with self.assertRaises(AssertionError):
                smoke.copy_and_scan_program_file(FakeStack())
        self.assertFalse(recorded["destination"].exists(), "the temporary copy outlived the failed check")

    def test_copy_failure_names_the_serving_container(self) -> None:
        fake_run, recorded = failing_copy()
        with mock.patch.object(smoke, "run", fake_run):
            with self.assertRaisesRegex(RuntimeError, "serving container fake-serving-container"):
                smoke.copy_and_scan_program_file(FakeStack("fake-serving-container"))
        self.assertFalse(recorded["destination"].parent.exists(), "the scan directory outlived the failed copy")


if __name__ == "__main__":
    unittest.main(verbosity=2)
