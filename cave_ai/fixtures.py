"""Explicit synthetic fixture context; never use for production authorization."""
from __future__ import annotations

from dataclasses import replace
import hashlib

from .policy import ALL_SCOPES, READ_INTENTS, TrustedContext, EvidenceReceipt

# Fixed synthetic fixture bytes, not any real snapshot or device telemetry.
SNAPSHOT = hashlib.sha256(b"fictional-cave-ai-snapshot-v1").hexdigest()
NOW = 1_000

def synthetic_context() -> TrustedContext:
    return TrustedContext(
        principal="demo_viewer", authenticated=True, nonce="demo_request_1",
        now=NOW, allowed_intents=READ_INTENTS, allowed_scopes=ALL_SCOPES,
        snapshot_sha256=SNAPSHOT,
    )


def synthetic_receipts(profile: str = "fresh") -> tuple[EvidenceReceipt, ...]:
    if profile not in {"fresh", "stale", "missing", "ambiguous", "unverified"}:
        raise ValueError("unknown fixture profile")
    if profile == "missing":
        return ()
    out = []
    for scope in sorted(ALL_SCOPES):
        intent = {"room": "room_status", "device": "device_status",
                  "energy": "energy_summary"}[scope.split(":", 1)[0]]
        receipt = EvidenceReceipt(
            principal="demo_viewer", nonce="demo_request_1", intent=intent,
            scope=scope, snapshot_sha256=SNAPSHOT, observed_at=NOW - 30,
            expires_at=NOW + 90, verified_by_adapter=True,
        )
        if profile == "stale":
            receipt = replace(receipt, observed_at=NOW - 500, expires_at=NOW - 200)
        if profile == "unverified":
            receipt = replace(receipt, verified_by_adapter=False)
        out.append(receipt)
        if profile == "ambiguous":
            out.append(receipt)
    return tuple(out)
