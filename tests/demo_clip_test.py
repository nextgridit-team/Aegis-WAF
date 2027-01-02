#!/usr/bin/env python3
"""Self-test for tests/demo_clip.py and the committed README clip (no Docker).

Checks the pure helpers of the recorder and reads the committed GIF files
directly, so the README clip keeps its promised shape: two themes, a looping
animation of 10 to 20 seconds, 800 by 512 pixels, under 5 MB, a still picture,
and a README that embeds all three with text for people who cannot see them.
"""
import contextlib
import importlib.util
import io
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = Path(__file__).resolve().parent / "demo_clip.py"
_spec = importlib.util.spec_from_file_location("demo_clip", _SCRIPT)
assert _spec is not None and _spec.loader is not None
demo_clip = importlib.util.module_from_spec(_spec)
sys.modules["demo_clip"] = demo_clip  # dataclasses resolves string annotations through sys.modules
_spec.loader.exec_module(demo_clip)

GRAPHICS = ROOT / "docs" / "graphics"
MAX_BYTES = 5_000_000
MIN_MS, MAX_MS = 10_000, 20_000
WIDTH, HEIGHT = 800, 512


def read_sub_blocks(data: bytes, pos: int) -> tuple[bytes, int]:
    """Read GIF data sub-blocks starting at pos; return their bytes and the bytes consumed."""
    chunks: list[bytes] = []
    start = pos
    while pos < len(data):
        size = data[pos]
        pos += 1
        if size == 0:
            return b"".join(chunks), pos - start
        chunks.append(data[pos:pos + size])
        pos += size
    raise ValueError("truncated GIF sub-blocks")


def color_table_bytes(packed: int) -> int:
    """Return the byte length of the optional GIF colour table described by packed."""
    return 3 * (2 ** ((packed & 7) + 1)) if packed & 0x80 else 0


def read_image(data: bytes, pos: int) -> int:
    """Return the bytes one GIF image descriptor, its colour table and its data occupy."""
    local = data[pos + 9]
    offset = 10 + color_table_bytes(local)
    _, consumed = read_sub_blocks(data, pos + offset + 1)
    return offset + 1 + consumed


def read_extension(data: bytes, pos: int) -> tuple[int, int, int]:
    """Read one GIF extension; return its size, frame delay in ms and loop count (-1 if none)."""
    label = data[pos + 1]
    blocks, consumed = read_sub_blocks(data, pos + 2)
    delay, loop = 0, -1
    if label == 0xF9 and len(blocks) >= 4:
        delay = struct.unpack("<H", blocks[1:3])[0] * 10
    if label == 0xFF and blocks[:11] == b"NETSCAPE2.0" and len(blocks) >= 14:
        loop = struct.unpack("<H", blocks[12:14])[0]
    return consumed + 2, delay, loop


def parse_gif(data: bytes) -> dict[str, int]:
    """Return width, height, frames, duration in milliseconds and loop count of one GIF."""
    if len(data) < 13 or data[:6] not in (b"GIF87a", b"GIF89a"):
        raise ValueError("not a GIF file")
    width, height = struct.unpack("<HH", data[6:10])
    pos, frames, duration, loop = 13 + color_table_bytes(data[10]), 0, 0, -1
    while pos < len(data):
        marker = data[pos]
        if marker == 0x3B:
            break
        if marker == 0x21:
            consumed, delay, seen = read_extension(data, pos)
            duration += delay
            loop = seen if seen >= 0 else loop
            pos += consumed
        elif marker == 0x2C:
            frames += 1
            pos += read_image(data, pos)
        else:
            raise ValueError(f"unexpected GIF block 0x{marker:02x} at byte {pos}")
    return {"width": width, "height": height, "frames": frames, "duration_ms": duration, "loop": loop}


def png_size(data: bytes) -> tuple[int, int]:
    """Return the width and height from a PNG file's header."""
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG file")
    width, height = struct.unpack(">II", data[16:24])
    return width, height


class CommittedClipTest(unittest.TestCase):
    """The clip files committed for the README keep the promised shape."""

    def clip(self, name: str) -> Path:
        path = GRAPHICS / name
        self.assertTrue(path.is_file(), f"missing committed clip file docs/graphics/{name}")
        return path

    def test_both_themes_play_loop_and_stay_small(self) -> None:
        for name in ("demo-clip-light.gif", "demo-clip-dark.gif"):
            with self.subTest(name=name):
                path = self.clip(name)
                data = path.read_bytes()
                self.assertLessEqual(len(data), MAX_BYTES, f"{name} is over 5 MB")
                info = parse_gif(data)
                self.assertEqual((info["width"], info["height"]), (WIDTH, HEIGHT))
                self.assertGreater(info["frames"], 100, "the clip is not animated")
                self.assertGreaterEqual(info["duration_ms"], MIN_MS, "the clip is shorter than 10 seconds")
                self.assertLessEqual(info["duration_ms"], MAX_MS, "the clip is longer than 20 seconds")
                self.assertEqual(info["loop"], 0, "the clip does not repeat")

    def test_the_still_picture_matches_the_clip(self) -> None:
        path = self.clip("demo-clip-poster.png")
        data = path.read_bytes()
        self.assertLessEqual(len(data), MAX_BYTES)
        self.assertEqual(png_size(data), (WIDTH, HEIGHT))

    def test_readme_embeds_the_clip_with_light_dark_and_text(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn('srcset="docs/graphics/demo-clip-dark.gif"', readme)
        self.assertIn('src="docs/graphics/demo-clip-light.gif"', readme)
        self.assertIn("docs/graphics/demo-clip-poster.png", readme)
        self.assertIn("prefers-color-scheme: dark", readme)
        clip_line = next((line for line in readme.splitlines() if 'src="docs/graphics/demo-clip-light.gif"' in line), "")
        self.assertIn('alt="', clip_line)
        alt = clip_line.split('alt="', 1)[1].split('"', 1)[0]
        self.assertGreater(len(alt), 60, "the clip needs a describing alternative text")
        self.assertIn("block page", alt)
        self.assertIn("Script injection", alt)
        self.assertIn("no sound", readme)

    def test_the_recorder_files_exist(self) -> None:
        self.assertTrue((Path(__file__).resolve().parent / "demo_clip.cjs").is_file())


class RecorderHelperTest(unittest.TestCase):
    """The recorder's pure helpers behave as the recording run depends on."""

    def test_conflicts_spots_overlapping_subnets_only(self) -> None:
        self.assertTrue(demo_clip.conflicts("203.0.113.0/24", ["203.0.113.128/25"]))
        self.assertFalse(demo_clip.conflicts("203.0.113.0/24", ["198.51.100.0/24"]))
        self.assertFalse(demo_clip.conflicts("203.0.113.0/24", ["not-a-subnet", ""]))

    def test_stack_override_pins_the_image_and_documentation_network(self) -> None:
        text = demo_clip.stack_override("aegis-waf:test", "203.0.113.0/24")
        self.assertIn("image: aegis-waf:test", text)
        self.assertIn("name: aegis-demo-clip-net", text)
        self.assertIn("subnet: 203.0.113.0/24", text)
        self.assertEqual(text.count("pull_policy: never"), 1, "only the locally built image may refuse a pull")
        self.assertIn("image: node:22-alpine\n    restart:", text)

    def test_options_default_to_docs_graphics_and_refuse_an_unknown_option(self) -> None:
        defaults = demo_clip.parse_options(["record"])
        self.assertEqual(defaults.out, ROOT / "docs" / "graphics")
        self.assertFalse(defaults.keep)
        choice = demo_clip.parse_options(["record", "--out", "/tmp/clip-out", "--keep"])
        self.assertEqual(choice.out, Path("/tmp/clip-out"))
        self.assertTrue(choice.keep)
        with self.assertRaises(SystemExit) as caught:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                demo_clip.parse_options(["record", "--unknown"])
        self.assertEqual(caught.exception.code, 2)

    def test_run_reports_a_failing_command(self) -> None:
        ok = demo_clip.run([sys.executable, "-c", "print('hello')"], ROOT, 30)
        self.assertTrue(ok.status)
        self.assertEqual(ok.output, "hello")
        bad = demo_clip.run([sys.executable, "-c", "import sys; sys.exit(3)"], ROOT, 30)
        self.assertFalse(bad.status)
        self.assertIn("exited 3", str(bad.error))

    def test_parse_gif_refuses_other_bytes(self) -> None:
        with self.assertRaises(ValueError):
            parse_gif(b"not a gif file at all")


if __name__ == "__main__":
    unittest.main(verbosity=2)
