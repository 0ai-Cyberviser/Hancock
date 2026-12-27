# PeachFuzz adversarial curriculum for Hancock

PeachFuzz produces a structured adversarial training dataset for Hancock.
The flow is:

```text
PeachFuzz → mutate → fuzz → classify → severity/weight → export Hancock chat JSONL → Hancock LoRA training
```

Upstream source: [0ai-Cyberviser/peachfuzz](https://github.com/0ai-Cyberviser/peachfuzz) commit `33dbb95` (`feat: add structured adversarial dataset pipeline for Hancock`).

## Dataset files

| Path | Role |
|---|---|
| `data/fuzz/hancock_fuzz_v1.jsonl` | Canonical fuzz curriculum export |
| `data/hancock_fuzz_v1.jsonl` | Same export, kept at the path named in issue #78 |
| `data/hancock_pentest_v1.jsonl` | Existing pentest chat data |
| `data/hancock_v2.jsonl` | Existing pentest + SOC chat data |

Each fuzz record is a Mistral/Unsloth-style chat object:

```json
{
  "messages": [
    {"role": "system", "content": "..."},
    {"role": "user", "content": "..."},
    {"role": "assistant", "content": "..."}
  ],
  "metadata": {
    "mode": "fuzz",
    "category": "json_parse_error",
    "severity": "medium",
    "weight": 0.6,
    "target": "json_loose",
    "exception": "JSONDecodeError"
  }
}
```

The original local export described in issue #78 had 146 records and was never committed. `data/hancock_pentest_v3.jsonl` was also a local-only file and is not in this repository. The committed fuzz files were regenerated from PeachFuzz `33dbb95` by running the local `json` and `json_loose` parser targets, then `scripts/build_dataset.py` and `scripts/export_hancock_jsonl.py`. That regeneration produced 272 classified records. The committed pentest files `data/hancock_pentest_v1.jsonl` and `data/hancock_v2.jsonl` were already unique by exact line.

## Loader and sampler

`hancock_fuzz_curriculum.py` is the training loader path:

- loads JSONL without dropping `metadata`
- preserves `metadata.weight`, `metadata.severity`, and `metadata.category`
- tags each mixed record with `metadata.source`
- mixes named sources (`pentest`, `cve`, `fuzz`, or any other label) by ratio
- samples the `fuzz` source in proportion to `metadata.weight`
- deduplicates exact duplicate JSONL lines

Validate:

```bash
python -m hancock_fuzz_curriculum validate --require-fuzz-metadata \
  data/fuzz/hancock_fuzz_v1.jsonl data/hancock_fuzz_v1.jsonl
```

Deduplicate a training file before commit:

```bash
python -m hancock_fuzz_curriculum dedupe data/hancock_pentest_v1.jsonl --in-place
```

Mix pentest and fuzz data, weighting fuzz rows by severity weight:

```bash
python -m hancock_fuzz_curriculum mix \
  --source pentest=data/hancock_pentest_v1.jsonl \
  --source fuzz=data/fuzz/hancock_fuzz_v1.jsonl \
  --ratio pentest=0.7,fuzz=0.3 \
  --size 500 \
  --seed 42 \
  --output data/hancock_curriculum_mix.jsonl
```

Add a CVE JSONL source the same way when one is available:

```bash
python -m hancock_fuzz_curriculum mix \
  --source pentest=data/hancock_pentest_v1.jsonl \
  --source cve=data/hancock_cve.jsonl \
  --source fuzz=data/fuzz/hancock_fuzz_v1.jsonl \
  --ratio pentest=0.5,cve=0.2,fuzz=0.3 \
  --size 500 \
  --output data/hancock_curriculum_mix.jsonl
```

Point an existing trainer at the mixed file, for example:

```bash
python hancock_cpu_finetune.py --dataset data/hancock_curriculum_mix.jsonl
```

`data/` is gitignored, so new dataset files must be force-added if they should be committed.

## Safety

- Fuzzing must remain local-only / owned-target only.
- Generated payloads are for defensive parser, validation, and model robustness training.
- No unauthorized target execution.
- The loader only reads local JSONL. It does not run payloads or contact a target.
