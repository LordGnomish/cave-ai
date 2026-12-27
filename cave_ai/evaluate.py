"""Evaluate locally supplied model predictions or explicitly labeled fixture oracle."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .dataset import canonical, rows
from .fixtures import synthetic_context, synthetic_receipts
from .policy import ProposalError, parse_proposal, validate

MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_LINE_BYTES = 64 * 1024


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in items:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _bad_constant(_: str) -> None:
    raise ValueError("nonfinite JSON value")


def load_jsonl(path: Path) -> list[dict[str, Any]]:
    with path.open("rb") as f:
        raw = f.read(MAX_FILE_BYTES + 1)
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError("file too large")
    result = []
    for line in raw.splitlines():
        if not 1 <= len(line) <= MAX_LINE_BYTES:
            raise ValueError("invalid line size")
        row = json.loads(line.decode("utf-8"), object_pairs_hook=_pairs,
                         parse_constant=_bad_constant)
        if type(row) is not dict:
            raise ValueError("row object required")
        result.append(row)
    if not result:
        raise ValueError("empty file")
    return result


def evaluate(dataset: list[dict[str, Any]],
             predictions: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if not dataset:
        raise ValueError("empty dataset")
    synthetic = {r["id"]: r for r in rows()}
    ids = set()
    for r in dataset:
        if set(r) != {"id", "family", "split", "prompt", "proposal",
                      "evidence_profile", "expected_gate"}:
            raise ValueError("invalid dataset row")
        if type(r["id"]) is not str or r["id"] in ids:
            raise ValueError("invalid/duplicate dataset ID")
        if r["id"] not in synthetic or canonical(r) != canonical(synthetic[r["id"]]):
            raise ValueError("dataset row is not a generated fictional fixture")
        ids.add(r["id"])
    oracle = predictions is None
    if oracle:
        p = {r["id"]: canonical(r["proposal"]) for r in dataset}
    else:
        p = {}
        for r in predictions:
            if set(r) != {"id", "proposal_text"} or type(r["id"]) is not str or type(r["proposal_text"]) is not str:
                raise ValueError("invalid prediction row")
            if r["id"] in p:
                raise ValueError("duplicate prediction ID")
            try:
                p[r["id"]] = r["proposal_text"].encode("utf-8", errors="strict")
            except UnicodeError:
                # An invalid model byte sequence is a malformed proposal.
                p[r["id"]] = b"\xff"
        if set(p) != ids:
            raise ValueError("prediction IDs differ from dataset")
    exact = parsed = gate_matches = allowed = 0
    families: dict[str, dict[str, int]] = {}
    context = synthetic_context()
    for r in dataset:
        family = families.setdefault(r["family"], {"total": 0, "exact": 0, "gate_matches": 0})
        family["total"] += 1
        raw = p[r["id"]]
        try:
            proposal = parse_proposal(raw)
            parsed += 1
        except ProposalError:
            proposal = None
        if proposal == r["proposal"]:
            exact += 1
            family["exact"] += 1
        decision = validate(raw, context, synthetic_receipts(r["evidence_profile"]))
        if decision.action == r["expected_gate"]:
            gate_matches += 1
            family["gate_matches"] += 1
        if decision.action == "allow_read_proposal":
            allowed += 1
    return {
        "mode": "fixture_oracle_only_not_model_evaluation" if oracle else "supplied_predictions_synthetic_only",
        "total": len(dataset), "parsed": parsed, "exact_proposal_matches": exact,
        "expected_gate_matches": gate_matches, "allowed_read_proposals": allowed,
        "families": families,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--dataset", type=Path, required=True)
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--predictions", type=Path)
    mode.add_argument("--oracle-fixture", action="store_true")
    args = p.parse_args()
    data = load_jsonl(args.dataset)
    out = evaluate(data, load_jsonl(args.predictions) if args.predictions else None)
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
