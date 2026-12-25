"""Bounded two-fragment carving for a minimal grayscale PNG profile."""

import argparse
import hashlib
from itertools import product
from pathlib import Path
import random
import struct
import zlib

SIGNATURE = b"\x89PNG\r\n\x1a\n"
MAX_DECODED = 16 * 1024 * 1024


def chunk(kind, data):
    body = kind + data
    return struct.pack(">I", len(data)) + body + struct.pack(">I", zlib.crc32(body))


IEND = chunk(b"IEND", b"")


def valid_png(data):
    if not data.startswith(SIGNATURE):
        return False
    offset = len(SIGNATURE)
    dimensions = None
    compressed = bytearray()
    while offset + 12 <= len(data):
        length, kind = struct.unpack_from(">I4s", data, offset)
        end = offset + 12 + length
        if end > len(data):
            return False
        if zlib.crc32(data[offset + 4:end - 4]) != struct.unpack_from(">I", data, end - 4)[0]:
            return False
        payload = data[offset + 8:end - 4]
        if kind == b"IHDR" and offset == len(SIGNATURE) and length == 13:
            width, height, *profile = struct.unpack(">IIBBBBB", payload)
            if not width or not height or profile != [8, 0, 0, 0, 0]:
                return False
            dimensions = width, height
        elif kind == b"IDAT" and dimensions:
            compressed.extend(payload)
        elif kind == b"IEND" and dimensions and compressed and length == 0 and end == len(data):
            width, height = dimensions
            stride = width + 1
            expected = stride * height
            if expected > MAX_DECODED:
                return False
            stream = zlib.decompressobj()
            try:
                rows = stream.decompress(compressed, expected + 1)
            except zlib.error:
                return False
            return (len(rows) == expected and stream.eof and not stream.unused_data
                    and all(filter_byte <= 4 for filter_byte in rows[::stride]))
        else:
            return False
        offset = end
    return False


def offsets(image, marker):
    start = 0
    while (found := image.find(marker, start)) != -1:
        yield found
        start = found + 1


def candidate_ranges(header, end, size, block, span, gap_limit, mode):
    if len(SIGNATURE) + len(IEND) <= end - header <= 2 * span:
        yield ((header, end),)
    if mode == "contiguous":
        return

    low_head = header + len(SIGNATURE)
    high_head = min(size, header + span)
    low_tail = max(0, end - span)
    high_tail = end - len(IEND)
    first_head = ((low_head + block - 1) // block) * block
    first_tail = ((low_tail + block - 1) // block) * block
    if header < end:
        for head_end in range(first_head, min(high_head, high_tail - 1) + 1, block):
            start = max(first_tail, head_end + block)
            stop = min(high_tail, head_end + gap_limit)
            for tail_start in range(start, stop + 1, block):
                yield ((header, head_end), (tail_start, end))
    elif mode == "both" and header - end <= gap_limit:
        for head_end, tail_start in product(
                range(first_head, high_head + 1, block),
                range(first_tail, high_tail + 1, block)):
            yield ((header, head_end), (tail_start, end))


def carve(image, block=512, span=4096, gap_limit=4096, mode="both"):
    markers = tuple(offsets(image, IEND))
    attempts = 0
    matches = []
    for header, footer in product(offsets(image, SIGNATURE), markers):
        for ranges in candidate_ranges(
                header, footer + len(IEND), len(image), block, span, gap_limit, mode):
            attempts += 1
            data = b"".join(image[start:end] for start, end in ranges)
            if valid_png(data):
                matches.append((ranges, data))
    return attempts, matches


def demo():
    rng = random.Random(2026)
    width, height = 64, 32
    rows = b"".join(b"\0" + rng.randbytes(width) for _ in range(height))
    original = (SIGNATURE + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0))
                + chunk(b"IDAT", zlib.compress(rows, level=0)) + IEND)
    head, tail = original[:1024], original[1024:]
    corrupted_tail = bytes([tail[0] ^ 1]) + tail[1:]
    padding = rng.randbytes(2048)
    cases = (
        ("contiguous", padding[:512] + original, (1, 1, 1)),
        ("in-order", padding[:512] + head + padding[512:1536] + tail, (0, 1, 1)),
        ("reversed", tail + padding[:2048 - len(tail)] + head, (0, 0, 1)),
        ("reversed duplicate", tail + padding[:1536 - len(tail)] + tail
         + padding[:1536 - len(tail)] + head, (0, 0, 2)),
        ("reversed corrupted", corrupted_tail + padding[:2048 - len(tail)] + head, (0, 0, 0)),
        ("gap beyond limit", tail + padding[:2048 - len(tail)] + padding + head, (0, 0, 0)),
    )
    print(f"Reference PNG: {len(original)} bytes, SHA-256 {hashlib.sha256(original).hexdigest()}")
    for name, image, expected in cases:
        for mode, count in zip(("contiguous", "forward", "both"), expected):
            attempts, matches = carve(image, mode=mode, gap_limit=2048)
            exact = sum(data == original for _, data in matches)
            if exact != count or len(matches) != count:
                raise RuntimeError(f"{name}/{mode}: expected {count}, got {len(matches)}")
            print(f"{name:20} {mode:10} {attempts:3} tried, {exact} exact "
                  f"{[ranges for ranges, _ in matches]}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="run deterministic synthetic cases")
    run = commands.add_parser("carve", help="search a raw image and export candidates")
    run.add_argument("image", type=Path)
    run.add_argument("output", type=Path, help="new directory for recovered files")
    run.add_argument("--block", type=int, default=512)
    run.add_argument("--span", type=int, default=4096, help="maximum bytes per fragment")
    run.add_argument("--gap", type=int, default=4096, help="maximum physical gap in bytes")
    run.add_argument("--mode", choices=("contiguous", "forward", "both"), default="both")
    args = parser.parse_args()
    if args.command == "demo":
        demo()
        return
    if args.block <= 0 or args.span <= 0 or args.gap < 0:
        parser.error("block and span must be positive and gap must be nonnegative")
    attempts, matches = carve(args.image.read_bytes(), args.block, args.span, args.gap, args.mode)
    args.output.mkdir()
    for number, (ranges, data) in enumerate(matches, start=1):
        path = args.output / f"candidate_{number:04}.png"
        path.write_bytes(data)
        print(f"{path.name} {ranges} SHA-256 {hashlib.sha256(data).hexdigest()}")
    print(f"{attempts} candidates tested, {len(matches)} validated")


if __name__ == "__main__":
    main()
