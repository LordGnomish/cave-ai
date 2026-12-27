# Cave AI model card template

**Status:** no trained model or weights distributed in this repository. Fill the fields below only after an independently verified local training/evaluation run.

## Model identity and licensing

- Base model, publisher, version/revision and source:
- Exact verified weights digest:
- Base model/license terms and redistribution restrictions:
- Adapter digest and training toolchain/version:
- Native runtime, OS/hardware and offline operation:
- Owner-approved release/licensing decision:

## Intended use and limits

Read-only structured proposals and explanations for local smart-home data. Model outputs are untrusted; validate all intents/slots, authenticated authorization and externally verified current evidence before a separate native control plane may act. No writes, real device dispatch, unattended control, security-critical decisions or live production integration in this reference.

## Data

- Dataset manifest SHA-256:
- Synthetic training/validation/evaluation family counts and overlap audit:
- Private/real data exclusion review:
- Held-out evaluation procedure and tuning freeze:
- License/provenance of any user-provided training material (if a future separate authorized experiment uses it):

The reference generator provides only fictional prompts. The public repo must never include private household data or user-specific trained weights.

## Evaluation (actual model runs only)

- Exact structured proposal accuracy, parsed rate, family-level failures:
- Deterministic gate decision matches (report separately from model output quality):
- Unknown/write/bypass/ambiguity/evidence-refusal cases, including zero unauthorized allowed proposals:
- Baseline versus trained adapter; independent holdout results:
- Local throughput/latency/memory/energy measurements and methodology:
- Limitations and owner-approved acceptance thresholds:
- Independent reviewer and reproducible evidence:

The fixture oracle exercise is a pipeline integrity check, **not** base-model or fine-tuned-model accuracy.

## Operational safety and promotion

Actual authenticated transport, evidence provenance, independent native policy, strictly read-only isolated pilot, graceful offline/AI failure, rollback and explicit operator approval are separate requirements. Do not infer safety from a successful model prediction or a passing fixture suite.
