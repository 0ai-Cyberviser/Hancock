"""Tests for the PeachFuzz adversarial curriculum loader."""
import json
from pathlib import Path

import pytest

import hancock_fuzz_curriculum as curriculum


def _chat(user, assistant="ok", metadata=None):
    record = {
        "messages": [
            {"role": "system", "content": "You are Hancock."},
            {"role": "user", "content": user},
            {"role": "assistant", "content": assistant},
        ]
    }
    if metadata is not None:
        record["metadata"] = metadata
    return record


def _write(path: Path, records):
    path.write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")


def test_validate_fuzz_dataset_preserves_metadata(tmp_path):
    path = tmp_path / "fuzz.jsonl"
    records = [
        _chat(
            "bad json",
            metadata={
                "mode": "fuzz",
                "category": "json_parse_error",
                "severity": "medium",
                "weight": 0.6,
            },
        ),
        _chat(
            "short",
            metadata={
                "mode": "fuzz",
                "category": "json_empty_payload",
                "severity": "low",
                "weight": 0.3,
            },
        ),
    ]
    _write(path, records)
    report = curriculum.validate_jsonl(path, require_fuzz_metadata=True)
    assert report["records"] == 2
    loaded = curriculum.load_jsonl(path)
    assert loaded[0]["metadata"]["weight"] == 0.6
    assert loaded[0]["metadata"]["severity"] == "medium"
    assert loaded[0]["metadata"]["category"] == "json_parse_error"


def test_validate_rejects_missing_fuzz_metadata(tmp_path):
    path = tmp_path / "fuzz.jsonl"
    _write(path, [_chat("x", metadata={"mode": "fuzz", "severity": "low"})])
    with pytest.raises(curriculum.CurriculumError, match="metadata.weight"):
        curriculum.validate_jsonl(path, require_fuzz_metadata=True)


def test_validate_rejects_invalid_json(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text("{not json\n", encoding="utf-8")
    with pytest.raises(curriculum.CurriculumError, match="invalid JSON"):
        curriculum.validate_jsonl(path)


def test_dedupe_preserves_first_seen_order(tmp_path):
    path = tmp_path / "dupes.jsonl"
    first = json.dumps(_chat("one"))
    second = json.dumps(_chat("two"))
    path.write_text("\n".join([first, second, first, "", second]) + "\n", encoding="utf-8")
    report = curriculum.dedupe_jsonl(path, path)
    assert report["before"] == 4
    assert report["after"] == 2
    assert report["removed"] == 2
    lines = path.read_text(encoding="utf-8").splitlines()
    assert lines == [first, second]


def test_mix_ratios_and_metadata():
    pentest = [_chat(f"pentest-{i}") for i in range(10)]
    cve = [_chat(f"cve-{i}", metadata={"category": "cve"}) for i in range(10)]
    fuzz = [
        _chat(
            f"fuzz-{i}",
            metadata={
                "mode": "fuzz",
                "category": "json_parse_error" if i < 5 else "unicode_decode_error",
                "severity": "medium" if i < 5 else "low",
                "weight": 0.6 if i < 5 else 0.3,
            },
        )
        for i in range(10)
    ]
    mixed = curriculum.mix_sources(
        {"pentest": pentest, "cve": cve, "fuzz": fuzz},
        curriculum.parse_ratios("pentest=0.5,cve=0.2,fuzz=0.3"),
        size=20,
        seed=7,
    )
    assert len(mixed) == 20
    summary = curriculum.summarize(mixed)
    assert summary["sources"] == {"pentest": 10, "cve": 4, "fuzz": 6}
    for record in mixed:
        assert "messages" in record
        assert record["metadata"]["source"] in {"pentest", "cve", "fuzz"}
        assert "weight" in record["metadata"]
        if record["metadata"]["source"] == "fuzz":
            assert record["metadata"]["severity"] in {"low", "medium"}
            assert record["metadata"]["category"]


def test_fuzz_weighting_prefers_heavier_records():
    fuzz = [
        _chat(
            "heavy",
            metadata={"mode": "fuzz", "category": "a", "severity": "high", "weight": 1.0},
        ),
        _chat(
            "light",
            metadata={"mode": "fuzz", "category": "b", "severity": "low", "weight": 0.01},
        ),
    ]
    heavy = 0
    for seed in range(40):
        drawn = curriculum.mix_sources({"fuzz": fuzz}, {"fuzz": 1.0}, size=1, seed=seed)
        if drawn[0]["messages"][1]["content"] == "heavy":
            heavy += 1
    assert heavy >= 30


def test_mix_is_deterministic():
    fuzz = [
        _chat(
            str(i),
            metadata={"mode": "fuzz", "category": "c", "severity": "low", "weight": 0.3},
        )
        for i in range(8)
    ]
    pentest = [_chat(f"p{i}") for i in range(8)]
    sources = {"pentest": pentest, "fuzz": fuzz}
    ratios = curriculum.parse_ratios("pentest=1,fuzz=1")
    first = curriculum.mix_sources(sources, ratios, size=6, seed=99)
    second = curriculum.mix_sources(sources, ratios, size=6, seed=99)
    assert first == second


def test_cli_validate_and_mix(tmp_path):
    fuzz_path = tmp_path / "fuzz.jsonl"
    pentest_path = tmp_path / "pentest.jsonl"
    out_path = tmp_path / "mixed.jsonl"
    _write(
        fuzz_path,
        [
            _chat(
                "fuzz",
                metadata={
                    "mode": "fuzz",
                    "category": "json_parse_error",
                    "severity": "medium",
                    "weight": 0.6,
                },
            )
        ],
    )
    _write(pentest_path, [_chat("pentest")])
    assert curriculum.main(["validate", str(fuzz_path), "--require-fuzz-metadata"]) == 0
    assert (
        curriculum.main(
            [
                "mix",
                "--source",
                f"pentest={pentest_path}",
                "--source",
                f"fuzz={fuzz_path}",
                "--ratio",
                "pentest=0.5,fuzz=0.5",
                "--size",
                "4",
                "--seed",
                "1",
                "--output",
                str(out_path),
            ]
        )
        == 0
    )
    mixed = curriculum.load_jsonl(out_path)
    assert len(mixed) == 4
    assert {record["metadata"]["source"] for record in mixed} == {"pentest", "fuzz"}


def test_repo_fuzz_export_if_present():
    path = Path("data/fuzz/hancock_fuzz_v1.jsonl")
    if not path.exists():
        pytest.skip("fuzz export not present")
    report = curriculum.validate_jsonl(path, require_fuzz_metadata=True)
    assert report["records"] > 0
    copy = Path("data/hancock_fuzz_v1.jsonl")
    assert copy.exists()
    assert copy.read_text(encoding="utf-8") == path.read_text(encoding="utf-8")
