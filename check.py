"""Run with python check.py. Uses only synthetic evidence."""
import csv
import json
import random
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

from forensics import recover
from gap_carver import SIGNATURE, IEND, chunk, demo


def cli(*args, expected=0):
    result = subprocess.run([sys.executable, str(Path(__file__).with_name("forensics.py")), *args])
    if result.returncode != expected:
        raise RuntimeError((args, result.returncode))


def run(root):
    rng = random.Random(2026)
    rows = b"".join(b"\0" + rng.randbytes(64) for _ in range(32))
    png = (SIGNATURE + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 32, 8, 0, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(rows, 0)) + IEND)
    raw, baseline, out = root/"sample.raw", root/"baseline.json", root/"exports"
    sample = png[1024:].ljust(2048, b"\0") + png[:1024]
    raw.write_bytes(sample)
    cli("record", raw, baseline)
    cli("verify", raw, baseline)
    cli("record", raw, baseline, expected=2)
    cli("carve", raw, out)
    cli("audit", raw, out)
    cli("carve", raw, out, expected=2)
    candidate = out/"candidate_0001.png"
    if candidate.read_bytes() != png or raw.read_bytes() != sample:
        raise RuntimeError("Byte comparison failed")
    candidate.write_bytes(png[:-1])
    cli("audit", raw, out, expected=2)
    candidate.write_bytes(png)
    raw.write_bytes(bytes([sample[0]^1]) + sample[1:])
    cli("verify", raw, baseline, expected=1)
    cli("audit", raw, out, expected=2)
    raw.write_bytes(sample)
    manifest = out/"manifest.json"
    record = json.loads(manifest.read_text(encoding="utf8"))
    record["matches"][0]["ranges_logical_order"][0][0] = -1
    manifest.write_text(json.dumps(record), encoding="utf8")
    cli("audit", raw, out, expected=2)
    with open("timings.csv", "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["MiB", "median_ms", "MiB_s", *range(1, 8)])
        for size in (1, 4, 16):
            raw.write_bytes(sample.ljust(size*1048576, b"\0"))
            times = []
            for i in range(8):
                folder = root/f"run-{size}-{i}"
                start = time.perf_counter()
                recover(raw, folder, 512, 4096, 2048, "both")
                elapsed = (time.perf_counter()-start)*1000
                if list(folder.glob("*.png")) != [folder/"candidate_0001.png"] or (folder/"candidate_0001.png").read_bytes() != png:
                    raise RuntimeError("Unexpected recovery")
                if i:
                    times.append(elapsed)
            median = statistics.median(times)
            writer.writerow([size, round(median, 3), round(1000*size/median, 2), *times])


if __name__ == "__main__":
    demo()
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory))
    print("Checks passed. Expected rejection messages above are intentional.")
