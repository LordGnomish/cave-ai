# Security pipeline proposal — source-only research

This additive workflow is a proposed public GitHub-hosted gate for Cave AI. It does not expose a service, scan a real house or execute a model. It has not been run on GitHub in this review.

## Observed baseline

At Cave AI main commit `d93edd2a5dba28c80245ac335a443575bc5fbfb4`, the existing `.github/workflows/ci.yml` runs stdlib unit tests, deterministic fictional dataset generation and the fixture oracle. The application declares no external dependencies. It has no real service or deployable model artifact; it has no separate secrets/SAST/SCA/SBOM/provenance workflow. The proposed file is additive and leaves that CI untouched.

## Gates

- **Local public-source guard:** tracked regular UTF-8 files only, no symlinks/submodules, no private paths/weights/datasets, bounded file scan, simple credential-pattern detection (without printing matched values), application imports restricted to the stdlib/local package, and explicit zero-dependency policy. The guard is intentionally not a comprehensive secret scanner. Local execution: `python3 -m unittest discover -s security -p 'test_*.py' -v` and `python3 security/check_repository.py`.
- **Secrets:** Gitleaks CLI scans Git history and current worktree with redacted output and nonzero exit on findings. Pinned official OCI image, no network in the scanner container, read-only source mount. Findings require review and rotation; deleting a committed secret is not sufficient. No action comments, org-license keys or private data.
- **SAST:** local Semgrep rules enforce no dynamic code, process/provider execution, network imports, unsafe deserialization. Bandit CLI and Ruff security/correctness rules provide broader independent Python checks. These are static analysis, not exploit proof. No remote Semgrep rule registry, account or telemetry; no scanner exemptions via inline comments. Ruff uses the Bandit-derived S rule family alongside correctness/bugbear rules. Existing official Bandit *action* v1.0.1 is not used because its composite source includes unpinned tools and a fail-open `bandit ... || true` invocation.
- **SCA:** no declared application dependencies today, so application SCA is explicitly N/A, not a clean CVE claim. The guard fails if dependencies, optional/dynamic/build/dependency groups or lock/requirements manifests are introduced. A reviewed dependency-change PR must add a fully pinned hash-verified lock, actual runtime SBOM, and fail-closed dependency audit (e.g. PyPA pip-audit over the complete locked resolution; no unreviewed exclusions). The toolchain images/actions are independently pinned; their supply-chain risk is not zero.
- **SBOM and provenance:** only after security gates on a main push in the canonical repo, export the exact committed **source** archive, generate a source CycloneDX SBOM with Syft, check it parses, and attest source archive and SBOM digests via GitHub. This is not a model-weight, installed runtime, container, or deployment attestation. No release publication or dependency snapshot writes. Source bundle/checksum artifacts are workflow-only with seven-day retention. PRs cannot obtain the attestation job's OIDC/attestation permissions.
- **DAST:** not applicable until a real service exists. Unit tests, fixture oracle, subprocess tests and static code checks are not DAST. Future DAST must launch a disposable loopback-only synthetic service with no house network, secrets or production devices; review explicit negative auth, Host/Origin, malformed messages and resource bounds separately.

The public workflow uses GitHub-hosted Ubuntu 26.04, read-only repository permissions for all analyzer jobs, immutable action and OCI digests, no persisted checkout credentials, no secrets, and fail-closed command exits. The source attestation job alone gets id-token/attestations write permissions and runs only on main pushes in this repository. Tool versions/digests require review on update; pinned image content is not itself a guarantee of tool safety. Registry pulls/tool installation occur on a future public hosted runner, never on a private home runner.

## Verified public tool metadata used in this proposal

| Tool | Pin / source |
| --- | --- |
| Gitleaks v8.30.1 | [release](https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1), official GHCR Linux amd64 manifest `sha256:b109bc5f8f76a38196a3e413704fc5b9e3c32360bce4e4b603bd6f45b3721dbb` |
| Semgrep v1.190.0 | [source release](https://github.com/semgrep/semgrep/releases/tag/v1.190.0), official Docker Hub Linux amd64 manifest `sha256:0c0fe9fef107f51e1f5b14be4214f6763da376af817efef17e30a859671dbdf9` |
| Bandit CLI | [official image instructions](https://github.com/PyCQA/bandit/blob/main/README.rst), GHCR Linux amd64 manifest `sha256:4b6ba8848ae70f39f350fbe7210c644b977f54142267a79c62d8b3ce6d472482` resolved from latest published image at review time; actual internal version must be logged by runner, not assumed |
| Ruff 0.17.8 | [release](https://github.com/astral-sh/ruff/releases/tag/0.17.8), pinned [ruff-action v4.1.0](https://github.com/astral-sh/ruff-action/commit/278981a28ce3188b1e39527901f38254bf3aac89), release Linux x86_64 GNU archive digest checked |
| Syft v1.58.0 | [release](https://github.com/anchore/syft/releases/tag/v1.58.0), pinned [sbom-action v0.24.4](https://github.com/anchore/sbom-action/commit/dfcb83b97731532d72be422cbc51ee64adb6fd56) |
| Attestation | [actions/attest v4.2.2](https://github.com/actions/attest/commit/1e69f48acb82d1966a394da916b4c1698aa569d6) (recommended newer action rather than legacy attest-build-provenance) |
| Future Python SCA | [pip-audit v2.10.1](https://github.com/pypa/pip-audit/releases/tag/v2.10.1); application is currently dependency-free, do not install/audit unrelated runner packages as application dependencies |

Registry index manifests and amd64 child manifests/config hashes were verified by read-only public metadata requests; container layers were not fetched or run. Action inputs/runtime reviewed at the exact pinned commits. No external scan pass, generated SBOM or signed attestation is claimed yet. Run the new hosted workflow and inspect every result before making it mandatory or using its artifacts as promotion evidence.
