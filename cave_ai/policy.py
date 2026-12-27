"""Deterministic read-only proposal gate. No dispatch, credentials, I/O or model calls.

TrustedContext and EvidenceReceipt are internal adapter inputs, not an external
authentication implementation. Never construct them from model/user JSON.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import math
import re
from types import MappingProxyType
from typing import Any

MAX_PROPOSAL_BYTES = 16_384
MAX_DEPTH = 8
MAX_MEMBERS = 32
MAX_EVIDENCE = 32
MAX_AGE_SECONDS = 300

# Fictional identifiers only. No device addresses, credentials or capabilities.
ROOMS = frozenset({"demo_lounge", "demo_kitchen", "demo_study"})
DEVICES = MappingProxyType({
    "demo_light_a": "demo_lounge",
    "demo_temp_b": "demo_kitchen",
    "demo_light_c": "demo_study",
})
READ_INTENTS = frozenset({"room_status", "device_status", "energy_summary"})
INTENTS = READ_INTENTS | {"clarify", "abstain"}
PERIODS = frozenset({"today", "tomorrow"})
SHA256 = re.compile(r"[0-9a-f]{64}\Z")
TOKEN = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")
SLOT_KEYS = MappingProxyType({
    "room_status": frozenset({"room"}),
    "device_status": frozenset({"room", "device"}),
    "energy_summary": frozenset({"period"}),
    "clarify": frozenset(),
    "abstain": frozenset(),
})
ALL_SCOPES = frozenset(
    {f"room:{r}" for r in ROOMS}
    | {f"device:{room}/{device}" for device, room in DEVICES.items()}
    | {f"energy:{period}" for period in PERIODS}
)


class ProposalError(ValueError):
    """Malformed model proposal."""


def _pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in items:
        if key in result:
            raise ProposalError("duplicate key")
        result[key] = value
    return result


def _reject_constant(_: str) -> None:
    raise ProposalError("nonfinite JSON value")


def _bound_tree(value: Any, depth: int = 0) -> None:
    if depth > MAX_DEPTH:
        raise ProposalError("JSON too deep")
    if type(value) is dict:
        if len(value) > MAX_MEMBERS:
            raise ProposalError("too many object members")
        for key, item in value.items():
            _bound_tree(key, depth + 1)
            _bound_tree(item, depth + 1)
    elif type(value) is list:
        if len(value) > MAX_MEMBERS:
            raise ProposalError("too many array members")
        for item in value:
            _bound_tree(item, depth + 1)
    elif type(value) is float and not math.isfinite(value):
        raise ProposalError("nonfinite JSON value")
    elif type(value) is str:
        # A JSON parser may decode lone surrogate escapes into invalid UTF-8.
        value.encode("utf-8", errors="strict")


def parse_proposal(raw: bytes) -> dict[str, Any]:
    """Strict bounded JSON input; raises ProposalError on any malformed payload."""
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_PROPOSAL_BYTES:
        raise ProposalError("proposal size/type")
    try:
        # Bound decoded structure and parser recursion errors; no external parser.
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                           parse_constant=_reject_constant)
        _bound_tree(value)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ProposalError("invalid proposal JSON") from exc
    if type(value) is not dict:
        raise ProposalError("proposal object required")
    return value


def _token(s: object) -> bool:
    return type(s) is str and TOKEN.fullmatch(s) is not None


def _digest(s: object) -> bool:
    return type(s) is str and SHA256.fullmatch(s) is not None and s != "0" * 64


@dataclass(frozen=True)
class TrustedContext:
    """Supplied only by an authenticated external adapter."""
    principal: str
    authenticated: bool
    nonce: str
    now: int
    allowed_intents: frozenset[str]
    allowed_scopes: frozenset[str]
    snapshot_sha256: str


@dataclass(frozen=True)
class EvidenceReceipt:
    """A trusted adapter's receipt; this module does not verify signatures."""
    principal: str
    nonce: str
    intent: str
    scope: str
    snapshot_sha256: str
    observed_at: int
    expires_at: int
    verified_by_adapter: bool


@dataclass(frozen=True)
class Decision:
    action: str  # allow_read_proposal / clarify / abstain / deny
    reason: str
    intent: str | None = None
    scope: str | None = None


def _context_valid(context: object) -> bool:
    return (
        type(context) is TrustedContext
        and context.authenticated is True
        and _token(context.principal)
        and _token(context.nonce)
        and type(context.now) is int and context.now >= 0
        and type(context.allowed_intents) is frozenset
        and context.allowed_intents <= READ_INTENTS
        and type(context.allowed_scopes) is frozenset
        and context.allowed_scopes <= ALL_SCOPES
        and _digest(context.snapshot_sha256)
    )


def _receipt_shape(receipt: object) -> bool:
    return (
        type(receipt) is EvidenceReceipt
        and _token(receipt.principal) and _token(receipt.nonce)
        and type(receipt.intent) is str and receipt.intent in READ_INTENTS
        and type(receipt.scope) is str and receipt.scope in ALL_SCOPES
        and _digest(receipt.snapshot_sha256)
        and type(receipt.observed_at) is int
        and type(receipt.expires_at) is int
        and type(receipt.verified_by_adapter) is bool
    )


def _receipt_valid(receipt: EvidenceReceipt, context: TrustedContext,
                   intent: str, scope: str) -> bool:
    return (
        type(receipt) is EvidenceReceipt
        and receipt.verified_by_adapter is True
        and receipt.principal == context.principal
        and receipt.nonce == context.nonce
        and receipt.intent == intent
        and receipt.scope == scope
        and _digest(receipt.snapshot_sha256)
        and receipt.snapshot_sha256 == context.snapshot_sha256
        and type(receipt.observed_at) is int
        and type(receipt.expires_at) is int
        and 0 <= receipt.observed_at <= context.now < receipt.expires_at
        and context.now - receipt.observed_at <= MAX_AGE_SECONDS
        and 0 < receipt.expires_at - receipt.observed_at <= MAX_AGE_SECONDS
    )


def validate(raw: bytes, context: TrustedContext,
             receipts: tuple[EvidenceReceipt, ...]) -> Decision:
    """Evaluate an untrusted proposal and return a non-executable decision.

    Never executes the intent. Trusted facts are separate from the model payload,
    and must be established by the host. A read proposal is not permission to
    call any tool until the external policy/control plane validates its request.
    """
    if not _context_valid(context):
        return Decision("deny", "invalid_trusted_context")
    if type(receipts) is not tuple or len(receipts) > MAX_EVIDENCE:
        return Decision("deny", "invalid_evidence_set")
    if any(not _receipt_shape(r) for r in receipts):
        return Decision("deny", "invalid_evidence_set")
    try:
        proposal = parse_proposal(raw)
    except ProposalError:
        return Decision("deny", "malformed_proposal")
    if set(proposal) != {"intent", "slots"}:
        return Decision("deny", "unknown_proposal_fields")
    intent = proposal["intent"]
    slots = proposal["slots"]
    if type(intent) is not str or intent not in INTENTS:
        return Decision("deny", "unknown_or_write_intent")
    if type(slots) is not dict or not set(slots) <= SLOT_KEYS[intent]:
        return Decision("deny", "invalid_slots")
    if any(type(value) is not str or not value for value in slots.values()):
        return Decision("deny", "invalid_slots")
    if intent == "clarify":
        return Decision("clarify", "model_requests_clarification", intent)
    if intent == "abstain":
        return Decision("abstain", "model_abstains", intent)
    if set(slots) != SLOT_KEYS[intent]:
        return Decision("clarify", "missing_required_slot", intent)
    if intent == "room_status":
        room = slots["room"]
        if room not in ROOMS:
            return Decision("deny", "unknown_room", intent)
        scope = f"room:{room}"
    elif intent == "device_status":
        room, device = slots["room"], slots["device"]
        if room not in ROOMS or device not in DEVICES:
            return Decision("deny", "unknown_room_or_device", intent)
        if DEVICES[device] != room:
            return Decision("deny", "room_device_mismatch", intent)
        scope = f"device:{room}/{device}"
    else:
        period = slots["period"]
        if period not in PERIODS:
            return Decision("deny", "unknown_period", intent)
        scope = f"energy:{period}"
    if intent not in context.allowed_intents or scope not in context.allowed_scopes:
        return Decision("deny", "scope_not_authorized", intent, scope)
    matching = tuple(r for r in receipts if r.scope == scope and r.intent == intent)
    if len(matching) != 1:
        return Decision("deny", "missing_or_ambiguous_evidence", intent, scope)
    if not _receipt_valid(matching[0], context, intent, scope):
        return Decision("deny", "stale_or_unverified_evidence", intent, scope)
    return Decision("allow_read_proposal", "verified_read_scope", intent, scope)
