"""Public-source guard and zero-dependency gate; no package installation.

A small complementary local check, NOT a replacement for a full secret scanner.
Only tracked regular files are inspected; do not print secret values.
"""
from __future__ import annotations

import ast
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import sys
import tomllib

MAX_FILE = 1_048_576
MAX_TOTAL = 20 * MAX_FILE
BANNED_PARTS = frozenset({
    "models", "weights", "checkpoints", "adapters", "runs", "outputs",
    "generated", "data", "wandb", ".cache", "__pycache__", ".venv", "venv",
})
BANNED_SUFFIXES = frozenset({
    ".key", ".pem", ".p12", ".pfx", ".safetensors", ".gguf", ".bin",
    ".pt", ".pth", ".ckpt", ".npz", ".jsonl", ".log", ".onnx",
    ".h5", ".mlmodel", ".sqlite", ".sqlite3", ".pyc",
})
DEPENDENCY_FILES = re.compile(
    r"(?i)(?:requirements[^/]*\.(?:txt|in|lock)|poetry\.lock|uv\.lock|Pipfile(?:\.lock)?|setup\.py|setup\.cfg|environment\.ya?ml|pdm\.lock|conda-lock\.ya?ml)\Z"
)
RULES = (
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("aws-key", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    ("literal-credential", re.compile(
        r"""(?ix)\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|password)\s*[:=]\s*['"][A-Za-z0-9_./+\-=]{12,}['"]"""
    )),
)


class GuardError(ValueError):
    pass


def source_path(path: str) -> PurePosixPath:
    p = PurePosixPath(path)
    if p.is_absolute() or path != p.as_posix() or any(x in (".", "..") for x in p.parts):
        raise GuardError("noncanonical tracked path")
    if len(path) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in path):
        raise GuardError("invalid tracked path")
    low = p.name.lower()
    if any(part.lower() in BANNED_PARTS for part in p.parts):
        raise GuardError("private/generated path")
    if p.suffix.lower() in BANNED_SUFFIXES or low.startswith((".env", "credentials", "secrets")):
        raise GuardError("private/secret/model artifact path")
    if DEPENDENCY_FILES.fullmatch(p.name):
        raise GuardError("dependency manifest requires approved lock/audit update")
    return p


def check_text(path: str, data: bytes) -> list[str]:
    if len(data) > MAX_FILE or b"\x00" in data:
        raise GuardError("oversized or non-text tracked file")
    text = data.decode("utf-8", errors="strict")
    findings = [name for name, regex in RULES if regex.search(text)]
    if path.startswith("cave_ai/") and path.endswith(".py"):
        tree = ast.parse(text, filename=path)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = [name.name.split(".")[0] for name in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                modules = [str(node.module).split(".")[0]]
            else:
                continue
            if any(m not in sys.stdlib_module_names and m != "cave_ai" for m in modules):
                findings.append("non-stdlib application import")
    return findings


def check_dependency_policy(raw: bytes) -> None:
    config = tomllib.loads(raw.decode("utf-8"))
    project = config.get("project")
    if type(project) is not dict or project.get("dependencies") != []:
        raise GuardError("nonzero/missing/dynamic application dependency declaration")
    if project.get("optional-dependencies") or project.get("dynamic"):
        raise GuardError("optional/dynamic dependencies require a lock and SCA gate")
    if "build-system" in config or "dependency-groups" in config:
        raise GuardError("build/dependency groups require a lock and SCA gate")


def tracked_files(root: Path) -> list[tuple[str, str]]:
    # Fixed local git metadata command only. This is repository guard tooling,
    # separate from the application and never driven by model prompts.
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--stage", "-z"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=15,
    )
    files = []
    for item in result.stdout.split(b"\x00"):
        if not item:
            continue
        meta, rawpath = item.split(b"\t", 1)
        mode, _, stage = meta.decode("ascii").split(" ")
        if mode not in {"100644", "100755"} or stage != "0":
            raise GuardError("tracked symlink, submodule or conflict")
        files.append((mode, rawpath.decode("utf-8", errors="strict")))
    if not files:
        raise GuardError("no tracked files")
    return files


def run(root: Path) -> None:
    total = 0
    findings = []
    raw_project = None
    for _, name in tracked_files(root):
        try:
            src = source_path(name)
            path = root.joinpath(*src.parts)
            # Do not follow tracked symlinks or symlinked parents.
            if path.resolve(strict=True) != path or not stat.S_ISREG(path.lstat().st_mode):
                raise GuardError("non-regular tracked path")
            if path.stat().st_size > MAX_FILE:
                raise GuardError("oversized tracked file")
            with path.open("rb") as f:
                data = f.read(MAX_FILE + 1)
            total += len(data)
            if total > MAX_TOTAL:
                raise GuardError("tracked scan size limit")
            for finding in check_text(name, data):
                findings.append((name, finding))
            if name == "pyproject.toml":
                raw_project = data
        except (OSError, UnicodeError, GuardError, SyntaxError) as exc:
            # Print path/rule only, never matched secret or file contents.
            reason = str(exc) if isinstance(exc, GuardError) else type(exc).__name__
            findings.append((name, reason))
    if raw_project is None:
        findings.append(("pyproject.toml", "missing dependency declaration"))
    else:
        try:
            check_dependency_policy(raw_project)
        except (GuardError, ValueError, UnicodeError):
            findings.append(("pyproject.toml", "dependency policy needs approved lock + SCA"))
    if findings:
        for path, rule in findings:
            print(f"DENY {path!r}: {rule}", file=sys.stderr)
        raise SystemExit(1)
    print("Tracked source/public-data boundary and zero application dependency policy passed.")
    print("SCA status: N/A for declared zero application dependencies; new dependencies fail closed.")


if __name__ == "__main__":
    try:
        # Derive repository root from this checked-in script, not input arguments.
        run(Path(__file__).resolve().parents[1])
    except (OSError, subprocess.SubprocessError, UnicodeError, GuardError, ValueError) as exc:
        # Avoid dumping underlying subprocess stderr or raw data.
        print(f"Repository guard failed: {type(exc).__name__}", file=sys.stderr)
        raise SystemExit(1)
