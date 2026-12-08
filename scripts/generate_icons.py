#!/usr/bin/env python3
"""Render the project SVG into PNG, Windows ICO and macOS ICNS resources.

Run on macOS with librsvg's rsvg-convert and Apple's iconutil installed.
"""
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ICONS = ROOT / "assets/icons"


def main() -> None:
    for tool in ("rsvg-convert", "iconutil"):
        if not shutil.which(tool):
            raise SystemExit(f"Missing required tool: {tool}")
    with tempfile.TemporaryDirectory(prefix="tenimon-icons-") as temporary:
        directory = Path(temporary)
        sizes = (16, 32, 48, 64, 128, 256, 512, 1024)
        rendered = {}
        for size in sizes:
            path = directory / f"{size}.png"
            subprocess.run([
                "rsvg-convert", "-w", str(size), "-h", str(size),
                str(ICONS / "tenimon.svg"), "-o", str(path),
            ], check=True)
            rendered[size] = path
        shutil.copyfile(rendered[1024], ICONS / "tenimon.png")

        # Windows 10+ supports PNG payloads in ICO entries at every size.
        frames = [(size, rendered[size].read_bytes()) for size in sizes if size <= 256]
        offset = 6 + 16 * len(frames)
        entries = []
        for size, data in frames:
            entries.append(struct.pack(
                "<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(data), offset,
            ))
            offset += len(data)
        (ICONS / "tenimon.ico").write_bytes(
            struct.pack("<HHH", 0, 1, len(frames))
            + b"".join(entries) + b"".join(data for _, data in frames)
        )

        iconset = directory / "tenimon.iconset"
        iconset.mkdir()
        for size in (16, 32, 128, 256, 512):
            shutil.copyfile(rendered[size], iconset / f"icon_{size}x{size}.png")
            shutil.copyfile(rendered[size * 2], iconset / f"icon_{size}x{size}@2x.png")
        subprocess.run([
            "iconutil", "-c", "icns", str(iconset), "-o", str(ICONS / "tenimon.icns"),
        ], check=True)
    print("Generated tenimon.png, tenimon.ico and tenimon.icns from tenimon.svg")


if __name__ == "__main__":
    main()
