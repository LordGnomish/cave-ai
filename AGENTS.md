# Cave AI contributor instructions

- Keep this public repository synthetic, reproducible and offline-first. Do not add any real home/device data, credentials, model weights, user-adapters, private telemetry, logs or output artifacts.
- Treat model responses and dataset inputs as untrusted. Do not introduce write intents, device calls, provider calls, shell execution from model text or automatic deployment. Trusted adapter facts must be separate from model JSON. Do not weaken deny-by-default, exact scope and freshness/evidence checks.
- Use the Python standard-library reference for dataset generation, evaluation and validation. Native Rattle/Blood policy/control integration belongs to reviewed native components; do not claim a native deployment from Python tests.
- Keep train/validation/evaluation prompt families disjoint. Never export held-out evaluation rows into training chat data or tune against the evaluation set. Fixture-oracle results are pipeline tests, not model quality. Record actual model/toolchain/revision/evidence only when verified.
- Run `python3 -m unittest discover -s tests -v` and deterministic generation/evaluation before review. Public CI uses GitHub-hosted runners with read-only permissions and synthetic data; no private runner, household network or secrets.
- Keep docs and model card honest about implemented source, tests, actual runtime and deployment. No license selection or model redistribution without owner-approved policy.
- `main` takes only a green pull request with the newest `main` in it. A file that stands in `.github/protected.toml` changes in two steps: first the list says what the file will become and why, and the next pull request changes it. [The page about the checks](docs/SECURITY_PIPELINE.md) says which seven there are.
