"""本地证据登记、完整性核验与 PNG 雕刻。"""
import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path

from gap_carver import IEND, SIGNATURE, candidate_ranges, offsets, valid_png

MAX_IMAGE = 16 * 1024 * 1024
MAX_PAIRS = 100_000
MAX_ATTEMPTS = 100_000
MAX_WORK = 256 * 1024 * 1024


def utc(seconds=None):
    moment = datetime.now(timezone.utc) if seconds is None else datetime.fromtimestamp(seconds, timezone.utc)
    return moment.isoformat()


def read_evidence(path, capture=False):
    digest = hashlib.sha256()
    size = 0
    image = bytearray() if capture else None
    initial = path.stat()
    with path.open("rb") as source:
        before = os.fstat(source.fileno())
        if capture and before.st_size > MAX_IMAGE:
            raise ValueError("雕刻输入超过 16 MiB")
        for block in iter(lambda: source.read(1024 * 1024), b""):
            size += len(block)
            digest.update(block)
            if capture:
                if size > MAX_IMAGE:
                    raise ValueError("雕刻输入超过 16 MiB")
                image.extend(block)
        after = os.fstat(source.fileno())
    current = path.stat()
    def version(s):
        return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns
    if version(before) != version(after) or version(initial) != version(current) or size != before.st_size:
        raise ValueError("读取期间证据发生变化，请重新获取稳定副本")
    return {"path": str(path), "size": size, "sha256": digest.hexdigest(),
            "modified_utc": utc(current.st_mtime), "read_completed_utc": utc()}, image


def write_json(path, value):
    with path.open("x", encoding="utf-8") as target:
        json.dump(value, target, ensure_ascii=False, indent=2)
        target.write("\n")


def recover(path, output, block, span, gap, mode):
    evidence, image = read_evidence(path, capture=True)
    headers = list(offsets(image, SIGNATURE))
    footers = list(offsets(image, IEND))
    if len(headers) * len(footers) > MAX_PAIRS:
        raise ValueError("签名配对超过 100000")
    matches = []
    attempts = work = 0
    for header in headers:
        for footer in footers:
            for ranges in candidate_ranges(header, footer + len(IEND), len(image), block, span, gap, mode):
                attempts += 1
                work += sum(end - start for start, end in ranges)
                if attempts > MAX_ATTEMPTS or work > MAX_WORK:
                    raise ValueError("候选验证预算耗尽，请缩小片段或间隙上限")
                data = b"".join(image[start:end] for start, end in ranges)
                if valid_png(data):
                    entry = {"file": f"candidate_{len(matches)+1:04}.png",
                             "ranges_logical_order": ranges, "size": len(data),
                             "sha256": hashlib.sha256(data).hexdigest()}
                    matches.append((entry, data))

    manifest = {"schema": 1, "evidence": evidence,
                "parameters": {"block": block, "span": span, "gap": gap, "mode": mode},
                "header_count": len(headers), "footer_count": len(footers),
                "attempts": attempts, "matches": [entry for entry, _ in matches]}
    output.mkdir()
    for entry, data in matches:
        with (output / entry["file"]).open("xb") as target:
            target.write(data)
    # 清单最后写入。缺少完整清单的目录应视为未完成。
    write_json(output / "manifest.json", manifest)
    print(f"验证 {attempts} 个候选，恢复 {len(matches)} 个。清单 {output / 'manifest.json'}")


def audit(path, folder):
    """Replay exported ranges without trusting filenames supplied by JSON."""
    evidence, image = read_evidence(path, capture=True)
    report = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    if report["schema"] != 1 or any(report["evidence"][k] != evidence[k]
                                    for k in ("size", "sha256")):
        raise ValueError("Source mismatch or unknown schema")
    entries = report["matches"]
    if not isinstance(entries, list):
        raise ValueError("Invalid matches")
    for i, item in enumerate(entries, 1):
        name = f"candidate_{i:04}.png"
        ranges = item["ranges_logical_order"]
        if item["file"] != name or not 1 <= len(ranges) <= 2:
            raise ValueError("Invalid export entry")
        parts = []
        for start, end in ranges:
            if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(image):
                raise ValueError("Invalid source range")
            parts.append(image[start:end])
        if len(ranges) == 2 and max(r[0] for r in ranges) < min(r[1] for r in ranges):
            raise ValueError("Overlapping ranges")
        data = b"".join(parts)
        with (folder / name).open("rb") as f:
            if (len(data) != item["size"] or hashlib.sha256(data).hexdigest() != item["sha256"]
                    or f.read(len(data)+1) != data or not valid_png(data)):
                raise ValueError(f"Replay failed: {name}")
    print(f"Verified {len(entries)} listed exports")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("audit", "Replay manifest against evidence and exports"), ("record", "生成证据登记 JSON"), ("verify", "与登记基线比对"),
                            ("carve", "恢复 PNG 并生成来源清单")):
        command = commands.add_parser(name, help=help_text)
        command.add_argument("evidence", type=Path)
        command.add_argument("destination", type=Path, help="登记文件、基线文件或新恢复目录")
        if name == "carve":
            command.add_argument("--block", type=int, default=512)
            command.add_argument("--span", type=int, default=4096)
            command.add_argument("--gap", type=int, default=2048)
            command.add_argument("--mode", choices=("contiguous", "forward", "both"), default="both")
    commands.add_parser("demo", help="运行可复现的雕刻演示")
    args = parser.parse_args()
    try:
        if args.command == "demo":
            from gap_carver import demo
            demo()
            return 0
        path = args.evidence.resolve(strict=True)
        if not path.is_file():
            raise ValueError("请输入普通文件或 RAW 镜像文件")
        if args.command == "audit":
            audit(path, args.destination)
            return 0
        if args.command == "carve":
            if args.block <= 0 or not 0 < args.span <= MAX_IMAGE or args.gap < 0:
                raise ValueError("参数要求 block > 0、0 < span <= 16 MiB、gap >= 0")
            recover(path, args.destination, args.block, args.span, args.gap, args.mode)
            return 0
        evidence, _ = read_evidence(path)
        if args.command == "record":
            write_json(args.destination, {"schema": 1, "evidence": evidence})
            print(f"已登记 SHA-256 {evidence['sha256']}")
            return 0
        baseline = json.loads(args.destination.read_text(encoding="utf-8"))
        if baseline["schema"] != 1:
            raise ValueError("基线版本不受支持")
        expected = baseline["evidence"]
        match = all(expected[key] == evidence[key] for key in ("size", "sha256"))
        print(("内容一致" if match else "内容不一致") + f" | SHA-256 {evidence['sha256']}")
        return 0 if match else 1
    except (OSError, ValueError, TypeError, KeyError) as error:
        parser.exit(2, f"错误：{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())

