#!/usr/bin/env python3
"""Regenerate every BroSSH raster icon from brossh.svg; requires librsvg and Pillow."""
import io
from pathlib import Path
import subprocess
import struct

from PIL import Image


def main():
    root = Path(__file__).resolve().parent
    rendered = subprocess.check_output([
        "rsvg-convert", "--width", "1024", "--height", "1024",
        str(root / "brossh.svg"),
    ])
    master = Image.open(io.BytesIO(rendered)).convert("RGBA")
    sizes = (16, 24, 32, 48, 64, 128, 256, 512)
    for size in sizes:
        master.resize((size, size), Image.Resampling.LANCZOS).save(
            root / f"brossh-{size}.png", optimize=True,
        )
    master.resize((256, 256), Image.Resampling.LANCZOS).save(
        root / "brossh.ico", sizes=[(s, s) for s in sizes if s <= 256],
    )
                                                                           
                                                                         
    chunks = []
    for tag, size in ((b"icp4", 16), (b"icp5", 32), (b"icp6", 64),
                      (b"ic07", 128), (b"ic08", 256), (b"ic09", 512),
                      (b"ic10", 1024)):
        buffer = io.BytesIO()
        master.resize((size, size), Image.Resampling.LANCZOS).save(
            buffer, format="PNG", optimize=True,
        )
        png = buffer.getvalue()
        chunks.append(tag + struct.pack(">I", len(png) + 8) + png)
    body = b"".join(chunks)
    (root / "brossh.icns").write_bytes(b"icns" + struct.pack(">I", len(body) + 8) + body)
    for size in sizes:
        with Image.open(root / f"brossh-{size}.png") as icon:
            icon.load()
            assert icon.size == (size, size) and icon.mode == "RGBA"
    with Image.open(root / "brossh.ico") as icon:
        assert icon.ico.sizes() == {(s, s) for s in sizes if s <= 256}
        for size in icon.ico.sizes():
            icon.ico.getimage(size).load()
    with Image.open(root / "brossh.icns") as icon:
        available = icon.info["sizes"]
        for size in (16, 32, 64, 128, 256, 512, 1024):
            assert any(w * scale == size and h * scale == size
                       for w, h, scale in available), (size, available)
        for size in available:
            icon.icns.getimage(size).load()
    for path in sorted(root.glob("brossh*")):
        print(f"{path.name}: {path.stat().st_size:,} bytes")


if __name__ == "__main__":
    main()
