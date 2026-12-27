# Cave AI

Local-first smart-home intelligence research, with a deliberately read-only structured intent gate and fictional training/evaluation fixtures.

**Status: public research reference. No model weights, trained checkpoint, device connector, live controller, authenticated service, or production deployment is included.** The fixture oracle result is not model accuracy.

## Architecture

```text
Untrusted local model proposal (JSON intent + slots)
     -> strict parser + deterministic read-only policy reference
     -> typed allow/clarify/abstain/deny decision (no execution)
     -> future independently authenticated Rattle/Blood policy/control plane
     -> real device adapters only in a separately authorized deployment
```

The Python standard-library package is an orchestration/evaluation and policy-reference layer, not a control plane. Native [Rattle MCP](https://github.com/LordGnomish/homelab-mcp-rattle) and [Blood MCP](https://github.com/LordGnomish/homelab-mcp-blood) are separate research projects intended to enforce native policy and control boundaries. This repository does not connect to either backend or claim their research prototypes are production ready.

A model may propose only these fictional read intents:

| Intent | Required slots |
| --- | --- |
| `room_status` | `room` |
| `device_status` | `room`, `device` |
| `energy_summary` | `period` (today/tomorrow) |
| `clarify` / `abstain` | empty object |

The gate rejects unknown fields, writes and unsafe scopes; missing slots request clarification. It requires separately provided, authenticated adapter context and exactly one scope-matching, current, externally verified receipt. Strict UTF-8/JSON, decoded duplicate keys, type checks, a 16 KiB proposal cap and bounded structure are enforced. Model output never supplies authorization or receipts. Repeated evidence is ambiguous and denied. An allowed read proposal is not an executable command or permission to bypass the native control layer.

The `TrustedContext` and `EvidenceReceipt` Python dataclasses represent facts that a future trusted adapter must establish; this reference does not authenticate a principal, verify signatures, calculate real snapshot digests, or call any tools. Fixture constructors are fictional only and must never be reused as production credentials.

## Reproduce the research offline

Python 3.11+, standard library only. No package download or model is required.

```sh
python3 -m unittest discover -s tests -v
python3 -m cave_ai.dataset --out generated/fictional-v1
python3 -m cave_ai.evaluate --dataset generated/fictional-v1/eval.jsonl --oracle-fixture
```

The deterministic dataset has 80 fictional prompts: 36 training prompts / 9 families, 12 validation / 3 families, 32 held-out / 8 families. Families are assigned to splits before expansion; there is no overlap or duplicate prompt. The generator writes a SHA-256 manifest and exports only training and validation chat JSONL to `mlx-chat/`, never the held-out evaluation file. The evaluator's fixture-oracle mode uses expected proposals solely to check the evaluation and policy plumbing; it is **not a model run**.

## Optional local Gemma / MLX workflow

Use your own licensed, verified, already-local base model with an independently installed compatible MLX-LM version. This repo never downloads a model or installs a model runtime, and does not commit weights or adapters. Consult the installed runtime's help/version for exact options; use the generated `mlx-chat/train.jsonl` and `valid.jsonl` as synthetic inputs to a small local training experiment. Keep model/checkpoint/output paths outside version control. Do not mix `eval.jsonl` into training or tune prompts repeatedly against held-out families.

For an offline model evaluation, export one JSONL record per held-out fixture ID with the raw model output string:

```json
{"id":"room_indirect_holdout_1","proposal_text":"{\"intent\":\"room_status\",\"slots\":{\"room\":\"demo_kitchen\"}}"}
```

```sh
python3 -m cave_ai.evaluate --dataset generated/fictional-v1/eval.jsonl --predictions /path/to/local/predictions.jsonl
```

Only exact generated fictional dataset rows are accepted. Reports contain aggregate and family counts, not prompt or prediction content. Separate exact-proposal matches from deterministic gate outcomes; no model quality or latency claim until a real local prediction run is recorded with model/version/hash, dataset manifest, evaluation settings and independent review. The evidence fixture profiles are deliberately synthetic, so no result implies actual device access or safety in a real household.

## Before deployment

- Real authenticated transport with signed/verified identity, request binding, freshness/replay protection and externally verified snapshot/evidence receipts.
- Bind proposed reads to an independent native policy implementation with exact schema and least privilege; no raw model tool dispatch. Real device enablement requires reviewed adapters, negative tests and an isolated read-only pilot.
- Evaluate real locally produced predictions on held-out families; separately evaluate prompt injection, evidence refusal, ambiguity, freshness, resource use and offline survivability. Never treat model success as control authorization.

Read [Privacy](docs/PRIVACY.md), [model card template](docs/MODEL_CARD.md) and [contribution guidance](AGENTS.md). CI is public GitHub-hosted and synthetic only; no private runner or home-network access.

**License:** Apache License 2.0 for the first-party code and documentation; see [LICENSE](LICENSE). Third-party software, model weights and data retain their own licenses. No model redistribution permission is implied.
