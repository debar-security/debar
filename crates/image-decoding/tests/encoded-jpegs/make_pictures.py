#!/usr/bin/env python3
"""Makes the progressive JPEGs in this folder: draws each picture and has cjpeg encode it.

usage: python3 -I crates/image-decoding/tests/encoded-jpegs/make_pictures.py DIRECTORY

Needs cjpeg of libjpeg-turbo.
"""
import pathlib
import subprocess
import sys

ONE_SCAN_OF_THE_DC_FOR_EACH_COMPONENT = """
0: 0-0, 0, 1;
1: 0-0, 0, 0;
2: 0-0, 0, 0;
0: 1-63, 0, 0;
0: 0-0, 1, 0;
2: 1-63, 0, 0;
1: 1-63, 0, 0;
"""

PICTURES = [
    ("progressive-420-203x141.jpg", 203, 141, 80, ["-sample", "2x2"]),
    ("progressive-420-restarting-203x141.jpg", 203, 141, 70, ["-sample", "2x2", "-restart", "2B"]),
    ("progressive-422-96x64.jpg", 96, 64, 75, ["-sample", "2x1"]),
    ("progressive-440-96x64.jpg", 96, 64, 75, ["-sample", "1x2"]),
    ("progressive-444-61x47.jpg", 61, 47, 90, ["-sample", "1x1"]),
    ("progressive-444-restarting-96x64.jpg", 96, 64, 95, ["-sample", "1x1", "-restart", "1"]),
    ("progressive-dc-per-component-420-203x141.jpg", 203, 141, 80, ["-sample", "2x2", "-scans", "SCANS"]),
    ("progressive-grey-203x141.jpg", 203, 141, 85, ["-grayscale"]),
    ("progressive-grey-restarting-61x47.jpg", 61, 47, 60, ["-grayscale", "-restart", "3B"]),
    ("progressive-refining-optimised-444-96x64.jpg", 96, 64, 80, ["-sample", "1x1", "-optimize"]),
]


def drawn(width, height, seed):
    noise = seed
    pixels = bytearray()
    for y in range(height):
        for x in range(width):
            noise = (noise * 1103515245 + 12345) & 0x7FFFFFFF
            red, green, blue = 255 * x // width, 255 * y // height, 255 * (x + y) // (width + height)
            if (3 * x - width) ** 2 + (3 * y - height) ** 2 < height * height:
                red, green, blue = 250, 40 + red // 4, 20
            elif x > width // 2 and y > height // 2:
                grain = (noise >> 16) % 61 - 30
                red, green, blue = red + grain, green - grain, blue + grain // 2
            elif (x // 5 + y // 7) % 6 == 0:
                red, green, blue = 10, 30, 240
            pixels += bytes(min(255, max(0, value)) for value in (red, green, blue))
    return b"P6\n%d %d\n255\n" % (width, height) + pixels


if len(sys.argv) != 2:
    sys.exit(__doc__)
folder = pathlib.Path(sys.argv[1])
scans = folder / "scans.txt"
scans.write_text(ONE_SCAN_OF_THE_DC_FOR_EACH_COMPONENT)
for seed, (name, width, height, quality, options) in enumerate(PICTURES, 1):
    options = [str(scans) if option == "SCANS" else option for option in options]
    encoded = subprocess.run(
        ["cjpeg", "-quality", str(quality), "-progressive", *options],
        input=drawn(width, height, seed), stdout=subprocess.PIPE, check=True,
    )
    (folder / name).write_bytes(encoded.stdout)
scans.unlink()
