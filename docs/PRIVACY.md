# Privacy and data boundary

The tracked source and deterministic fixtures are fictional: no real household names, room plans, device IDs/addresses, private messages, telemetry, recordings, credentials, or trained weights. The package performs no network or device I/O and sends no analytics. It does not import any household files or train a model.

The optional local workflow is intentionally outside repository automation. Keep user-owned models, adapters, training/checkpoint output, model predictions, logs and any future authorized private data outside Git. The generator writes only fictional user-selected outputs. The evaluator accepts only exact fictional dataset rows and produces aggregate counts; local prediction files may contain sensitive model output and must remain local, untracked, and reviewed before sharing.

Never commit real floors/rooms, camera/audio, personal names, account identifiers, Home Assistant or device configuration, private endpoint addresses, tokens, secrets, or user-trained parameters. Do not use production input to make public examples. Fictional identifiers in this repo are stable test data, not a mapping to a real household.

The gate's adapter context and evidence receipt represent facts from a future authenticated external control plane. The synthetic fixture context is not real authentication, and a model proposal cannot override authorization. No network model provider, weights download, real tool dispatch or deployment is configured here.

Public GitHub-hosted CI runs synthetic unit tests and deterministic fixture generation only, with read-only repository permissions and no private runners; do not add household secrets or live integrations to CI. Deployment approval and personal/private datasets belong in a separately authorized private project.
