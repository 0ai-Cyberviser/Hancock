#!/usr/bin/env python3
"""PeachFuzz adversarial curriculum loader for Hancock training.

Loads Mistral/Unsloth-style chat JSONL, preserves fuzz metadata
(weight, severity, category), mixes pentest / CVE / fuzz sources by
ratio, and draws fuzz records in proportion to metadata.weight.

This module does not execute payloads or contact any target. It only
reads local JSONL files produced for defensive parser, validation, and
model-robustness training.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from collections import Counter
from pathlib import Path
from typing import Iterable

SEVERITY_WEIGHTS = {
    "high": 1.0,
    "medium": 0.6,
    "low": 0.3,
}

REQUIRED_ROLES = ("system", "user", "assistant")


class CurriculumError(ValueError):
    """Raised when a curriculum file or mix specification is invalid."""


def load_jsonl(path: str | Path) -> list[dict]:
    """Load a JSONL file and return records with metadata preserved."""
    path = Path(path)
    if not path.exists():
        raise CurriculumError(f"dataset not found: {path}")
    records: list[dict] = []
    with path.open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError as exc:
                raise CurriculumError(f"{path}:{line_no}: invalid JSON ({exc.msg})") from exc
            if not isinstance(record, dict):
                raise CurriculumError(f"{path}:{line_no}: record must be a JSON object")
            records.append(record)
    return records


def _message_errors(record: dict, where: str) -> list[str]:
    errors: list[str] = []
    messages = record.get("messages")
    if not isinstance(messages, list) or not messages:
        errors.append(f"{where}: missing messages list")
        return errors
    roles = []
    for index, message in enumerate(messages):
        if not isinstance(message, dict):
            errors.append(f"{where}: messages[{index}] must be an object")
            continue
        role = message.get("role")
        content = message.get("content")
        if not isinstance(role, str) or not role:
            errors.append(f"{where}: messages[{index}] missing role")
        else:
            roles.append(role)
        if not isinstance(content, str):
            errors.append(f"{where}: messages[{index}] content must be a string")
    missing = [role for role in REQUIRED_ROLES if role not in roles]
    if missing:
        errors.append(f"{where}: missing roles {missing}")
    return errors


def validate_record(
    record: dict,
    where: str = "record",
    *,
    require_fuzz_metadata: bool = False,
) -> list[str]:
    """Return validation errors for one chat record."""
    errors = _message_errors(record, where)
    metadata = record.get("metadata")
    if metadata is None:
        if require_fuzz_metadata:
            errors.append(f"{where}: missing metadata")
        return errors
    if not isinstance(metadata, dict):
        errors.append(f"{where}: metadata must be an object")
        return errors
    if require_fuzz_metadata or metadata.get("mode") == "fuzz":
        for key in ("weight", "severity", "category"):
            if key not in metadata or metadata.get(key) in (None, ""):
                errors.append(f"{where}: metadata.{key} is required for fuzz records")
        weight = metadata.get("weight")
        if weight is not None and (
            isinstance(weight, bool) or not isinstance(weight, (int, float))
        ):
            errors.append(f"{where}: metadata.weight must be numeric")
        elif (
            isinstance(weight, (int, float))
            and not isinstance(weight, bool)
            and weight < 0
        ):
            errors.append(f"{where}: metadata.weight must be >= 0")
        severity = metadata.get("severity")
        if severity is not None and not isinstance(severity, str):
            errors.append(f"{where}: metadata.severity must be a string")
        category = metadata.get("category")
        if category is not None and not isinstance(category, str):
            errors.append(f"{where}: metadata.category must be a string")
    return errors


def validate_jsonl(path: str | Path, *, require_fuzz_metadata: bool = False) -> dict:
    """Validate every JSONL record. Raises CurriculumError on failure."""
    path = Path(path)
    records = load_jsonl(path)
    errors: list[str] = []
    for index, record in enumerate(records, start=1):
        errors.extend(
            validate_record(
                record,
                f"{path}:{index}",
                require_fuzz_metadata=require_fuzz_metadata,
            )
        )
    if not records:
        errors.append(f"{path}: no records")
    if errors:
        preview = "\n".join(errors[:20])
        extra = "" if len(errors) <= 20 else f"\n... {len(errors) - 20} more"
        raise CurriculumError(f"{len(errors)} validation error(s):\n{preview}{extra}")
    return {
        "path": str(path),
        "records": len(records),
        "with_metadata": sum(
            1 for record in records if isinstance(record.get("metadata"), dict)
        ),
    }


def dedupe_lines(lines: Iterable[str]) -> tuple[list[str], int]:
    """Drop exact duplicate non-empty lines, preserving first-seen order."""
    seen: set[str] = set()
    out: list[str] = []
    original = 0
    for line in lines:
        if not line.strip():
            continue
        original += 1
        if line in seen:
            continue
        seen.add(line)
        out.append(line)
    return out, original


def dedupe_jsonl(path: str | Path, output: str | Path | None = None) -> dict:
    """Deduplicate a JSONL file by exact line content."""
    path = Path(path)
    if not path.exists():
        raise CurriculumError(f"dataset not found: {path}")
    lines = path.read_text(encoding="utf-8").splitlines()
    unique, original = dedupe_lines(lines)
    destination = Path(output) if output else path
    destination.parent.mkdir(parents=True, exist_ok=True)
    text = ("\n".join(unique) + "\n") if unique else ""
    destination.write_text(text, encoding="utf-8")
    return {
        "path": str(path),
        "output": str(destination),
        "before": original,
        "after": len(unique),
        "removed": original - len(unique),
    }


def record_weight(record: dict) -> float:
    """Return the sampling weight, preferring metadata.weight."""
    metadata = record.get("metadata")
    if isinstance(metadata, dict):
        weight = metadata.get("weight")
        if isinstance(weight, (int, float)) and not isinstance(weight, bool):
            return max(float(weight), 0.0)
        severity = metadata.get("severity")
        if isinstance(severity, str) and severity.lower() in SEVERITY_WEIGHTS:
            return SEVERITY_WEIGHTS[severity.lower()]
    return 1.0


def annotate_source(record: dict, source: str) -> dict:
    """Copy a record and preserve metadata while tagging its curriculum source."""
    copied = json.loads(json.dumps(record))
    metadata = copied.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
        copied["metadata"] = metadata
    metadata.setdefault("source", source)
    if "weight" not in metadata or metadata.get("weight") is None:
        metadata["weight"] = record_weight(copied)
    return copied


def parse_ratios(spec: str) -> dict[str, float]:
    """Parse pentest=0.6,cve=0.2,fuzz=0.2 into normalized ratios."""
    ratios: dict[str, float] = {}
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "=" not in part:
            raise CurriculumError(f"invalid ratio {part!r}; expected name=value")
        name, raw = part.split("=", 1)
        name = name.strip()
        try:
            value = float(raw)
        except ValueError as exc:
            raise CurriculumError(f"invalid ratio value for {name!r}: {raw!r}") from exc
        if value < 0:
            raise CurriculumError(f"ratio for {name!r} must be >= 0")
        ratios[name] = value
    total = sum(ratios.values())
    if not ratios or total <= 0:
        raise CurriculumError("at least one positive mixing ratio is required")
    return {name: value / total for name, value in ratios.items()}


def allocate_counts(size: int, ratios: dict[str, float]) -> dict[str, int]:
    """Allocate integer sample counts that sum to size (largest remainder)."""
    if size < 0:
        raise CurriculumError("size must be >= 0")
    raw = {name: size * ratio for name, ratio in ratios.items()}
    counts = {name: int(value) for name, value in raw.items()}
    remainder = size - sum(counts.values())
    order = sorted(
        ratios,
        key=lambda name: (raw[name] - counts[name], name),
        reverse=True,
    )
    for name in order[:remainder]:
        counts[name] += 1
    return counts


def weighted_sample(records: list[dict], count: int, rng: random.Random) -> list[dict]:
    """Sample records proportional to metadata.weight.

    Uses weighted sampling without replacement when count fits in the
    source, otherwise samples with replacement so a small fuzz set can
    still fill its mixing quota.
    """
    if count <= 0 or not records:
        return []
    weights = [record_weight(record) for record in records]
    if sum(weights) <= 0:
        weights = [1.0] * len(records)

    if count <= len(records):
        keyed = []
        for record, weight in zip(records, weights):
            if weight <= 0:
                key = -1.0
            else:
                key = rng.random() ** (1.0 / weight)
            keyed.append((key, record))
        keyed.sort(key=lambda item: item[0], reverse=True)
        return [record for _, record in keyed[:count]]

    return list(rng.choices(records, weights=weights, k=count))


def mix_sources(
    sources: dict[str, list[dict]],
    ratios: dict[str, float],
    size: int,
    seed: int = 42,
) -> list[dict]:
    """Mix named sources by ratio and weight fuzz records by metadata.weight."""
    missing = [name for name, ratio in ratios.items() if ratio > 0 and name not in sources]
    if missing:
        raise CurriculumError(f"missing sources for ratios: {missing}")
    empty = [name for name, ratio in ratios.items() if ratio > 0 and not sources.get(name)]
    if empty:
        raise CurriculumError(f"empty sources for ratios: {empty}")

    rng = random.Random(seed)
    counts = allocate_counts(size, ratios)
    mixed: list[dict] = []
    for name, count in counts.items():
        if count <= 0:
            continue
        pool = [annotate_source(record, name) for record in sources[name]]
        if name == "fuzz":
            drawn = weighted_sample(pool, count, rng)
        elif count <= len(pool):
            drawn = rng.sample(pool, count)
        else:
            drawn = [rng.choice(pool) for _ in range(count)]
        mixed.extend(drawn)
    rng.shuffle(mixed)
    return mixed


def write_jsonl(path: str | Path, records: Iterable[dict]) -> int:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            count += 1
    return count


def summarize(records: list[dict]) -> dict:
    sources = Counter()
    severities = Counter()
    categories = Counter()
    for record in records:
        metadata = record.get("metadata") if isinstance(record.get("metadata"), dict) else {}
        sources[str(metadata.get("source", "unknown"))] += 1
        if metadata.get("severity") is not None:
            severities[str(metadata.get("severity"))] += 1
        if metadata.get("category") is not None:
            categories[str(metadata.get("category"))] += 1
    return {
        "records": len(records),
        "sources": dict(sources),
        "severities": dict(severities),
        "categories": dict(categories),
    }


def _parse_sources(items: list[str]) -> dict[str, Path]:
    sources: dict[str, Path] = {}
    for item in items:
        if "=" not in item:
            raise CurriculumError(f"invalid source {item!r}; expected name=path")
        name, raw_path = item.split("=", 1)
        name = name.strip()
        if not name:
            raise CurriculumError(f"invalid source {item!r}")
        sources[name] = Path(raw_path)
    if not sources:
        raise CurriculumError("at least one --source name=path is required")
    return sources


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m hancock_fuzz_curriculum",
        description="Validate, dedupe, and mix PeachFuzz curriculum JSONL for Hancock training.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    validate = sub.add_parser("validate", help="Validate chat JSONL records")
    validate.add_argument("paths", nargs="+", type=Path)
    validate.add_argument(
        "--require-fuzz-metadata",
        action="store_true",
        help="Require metadata.weight, metadata.severity, and metadata.category",
    )

    dedupe = sub.add_parser("dedupe", help="Drop exact duplicate JSONL lines")
    dedupe.add_argument("path", type=Path)
    dedupe.add_argument("--output", type=Path, default=None)
    dedupe.add_argument("--in-place", action="store_true")

    mix = sub.add_parser("mix", help="Mix curriculum sources by ratio")
    mix.add_argument("--source", action="append", default=[], help="name=path (repeatable)")
    mix.add_argument("--ratio", required=True, help="comma-separated name=ratio values")
    mix.add_argument("--size", type=int, required=True)
    mix.add_argument("--seed", type=int, default=42)
    mix.add_argument("--output", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            for path in args.paths:
                report = validate_jsonl(
                    path, require_fuzz_metadata=args.require_fuzz_metadata
                )
                print(
                    f"[+] valid {report['path']}: {report['records']} records, "
                    f"{report['with_metadata']} with metadata"
                )
            return 0
        if args.command == "dedupe":
            if args.output and args.in_place:
                raise CurriculumError("use either --output or --in-place, not both")
            if args.output is None and not args.in_place:
                raise CurriculumError("dedupe requires --in-place or --output")
            output = args.path if args.in_place else args.output
            report = dedupe_jsonl(args.path, output)
            print(
                f"[+] deduped {report['path']}: {report['before']} -> {report['after']} "
                f"(removed {report['removed']}) -> {report['output']}"
            )
            return 0
        if args.command == "mix":
            source_paths = _parse_sources(args.source)
            ratios = parse_ratios(args.ratio)
            loaded = {name: load_jsonl(path) for name, path in source_paths.items()}
            mixed = mix_sources(loaded, ratios, args.size, seed=args.seed)
            write_jsonl(args.output, mixed)
            summary = summarize(mixed)
            print(f"[+] wrote {summary['records']} mixed records -> {args.output}")
            print(json.dumps(summary, indent=2, sort_keys=True))
            return 0
    except CurriculumError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 1
    parser.error(f"unknown command {args.command}")
    return 2


if __name__ == "__main__":
    sys.exit(main())
