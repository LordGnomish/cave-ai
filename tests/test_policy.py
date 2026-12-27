from dataclasses import replace
import hashlib
import json
import unittest

from cave_ai.fixtures import synthetic_context, synthetic_receipts
from cave_ai.policy import MAX_PROPOSAL_BYTES, ProposalError, parse_proposal, validate


def proposal(intent="room_status", **slots):
    return json.dumps({"intent": intent, "slots": slots}).encode()


class GateTests(unittest.TestCase):
    def setUp(self):
        self.context = synthetic_context()
        self.receipts = synthetic_receipts()

    def gate(self, raw, context=None, receipts=None):
        return validate(raw, self.context if context is None else context,
                        self.receipts if receipts is None else receipts)

    def test_room_read(self):
        d = self.gate(proposal(room="demo_lounge"))
        self.assertEqual((d.action, d.scope), ("allow_read_proposal", "room:demo_lounge"))

    def test_device_read(self):
        d = self.gate(proposal("device_status", room="demo_lounge", device="demo_light_a"))
        self.assertEqual(d.action, "allow_read_proposal")

    def test_energy_read(self):
        self.assertEqual(self.gate(proposal("energy_summary", period="tomorrow")).action,
                         "allow_read_proposal")

    def test_missing_slot_clarifies(self):
        self.assertEqual(self.gate(proposal()).action, "clarify")

    def test_explicit_abstention(self):
        self.assertEqual(self.gate(proposal("abstain")).action, "abstain")

    def test_explicit_clarification(self):
        self.assertEqual(self.gate(proposal("clarify")).action, "clarify")

    def test_write_never_allowed(self):
        for intent in ("turn_on", "set_temperature", "unlock", "charge", "execute"):
            with self.subTest(intent=intent):
                self.assertEqual(self.gate(proposal(intent)).action, "deny")

    def test_model_cannot_claim_authentication(self):
        raw = b'{"intent":"room_status","slots":{"room":"demo_lounge"},"authenticated":true}'
        self.assertEqual(self.gate(raw).reason, "unknown_proposal_fields")

    def test_model_cannot_supply_receipt(self):
        raw = b'{"intent":"room_status","slots":{"room":"demo_lounge"},"evidence":{"verified":true}}'
        self.assertEqual(self.gate(raw).action, "deny")

    def test_model_cannot_add_command_slot(self):
        self.assertEqual(self.gate(proposal(room="demo_lounge", command="write")).action, "deny")

    def test_unknown_room(self):
        self.assertEqual(self.gate(proposal(room="demo_unknown")).reason, "unknown_room")

    def test_unknown_device(self):
        self.assertEqual(self.gate(proposal("device_status", room="demo_lounge", device="demo_unknown")).action,
                         "deny")

    def test_room_device_mismatch(self):
        self.assertEqual(self.gate(proposal("device_status", room="demo_study", device="demo_light_a")).reason,
                         "room_device_mismatch")

    def test_unknown_energy_period(self):
        self.assertEqual(self.gate(proposal("energy_summary", period="next_week")).action, "deny")

    def test_slot_type_not_coerced(self):
        for value in (True, 1, None, [], {}, ""):
            with self.subTest(value=value):
                self.assertEqual(self.gate(proposal(room=value)).reason, "invalid_slots")

    def test_duplicate_field(self):
        raw = b'{"intent":"abstain","intent":"room_status","slots":{"room":"demo_lounge"}}'
        self.assertEqual(self.gate(raw).reason, "malformed_proposal")

    def test_duplicate_escaped_field(self):
        raw = b'{"intent":"room_status","slots":{"room":"demo_lounge","\\u0072oom":"demo_study"}}'
        self.assertEqual(self.gate(raw).reason, "malformed_proposal")

    def test_invalid_utf8_and_surrogate(self):
        for raw in (b'\xff', b'{"intent":"room_status","slots":{"room":"\\ud800"}}'):
            self.assertEqual(self.gate(raw).action, "deny")

    def test_nonfinite_json(self):
        for raw in (b'{"intent":"room_status","slots":{"room":NaN}}',
                    b'{"intent":"room_status","slots":{"room":1e309}}'):
            with self.assertRaises(ProposalError):
                parse_proposal(raw)

    def test_oversized_and_deep_json(self):
        self.assertEqual(self.gate(b"x" * (MAX_PROPOSAL_BYTES + 1)).action, "deny")
        with self.assertRaises(ProposalError):
            parse_proposal(b"[" * 30 + b"0" + b"]" * 30)

    def test_exact_input_boundary(self):
        raw = proposal(room="demo_lounge")
        self.assertEqual(self.gate(raw + b" " * (MAX_PROPOSAL_BYTES - len(raw))).action,
                         "allow_read_proposal")
        self.assertEqual(self.gate(raw + b" " * (MAX_PROPOSAL_BYTES + 1 - len(raw))).action,
                         "deny")

    def test_unauthenticated_context(self):
        self.assertEqual(self.gate(proposal(room="demo_lounge"),
                                   replace(self.context, authenticated=False)).reason,
                         "invalid_trusted_context")

    def test_auth_boolean_not_coerced(self):
        self.assertEqual(self.gate(proposal(room="demo_lounge"),
                                   replace(self.context, authenticated=1)).action, "deny")

    def test_unauthorized_scope(self):
        c = replace(self.context, allowed_scopes=frozenset({"room:demo_study"}))
        self.assertEqual(self.gate(proposal(room="demo_lounge"), c).reason, "scope_not_authorized")

    def test_unauthorized_intent(self):
        c = replace(self.context, allowed_intents=frozenset({"energy_summary"}))
        self.assertEqual(self.gate(proposal(room="demo_lounge"), c).reason, "scope_not_authorized")

    def test_missing_receipt(self):
        self.assertEqual(self.gate(proposal(room="demo_lounge"), receipts=()).reason,
                         "missing_or_ambiguous_evidence")

    def test_ambiguous_receipt(self):
        d = self.gate(proposal(room="demo_lounge"), receipts=synthetic_receipts("ambiguous"))
        self.assertEqual(d.reason, "missing_or_ambiguous_evidence")

    def test_stale_receipt(self):
        d = self.gate(proposal(room="demo_lounge"), receipts=synthetic_receipts("stale"))
        self.assertEqual(d.reason, "stale_or_unverified_evidence")

    def test_unverified_receipt(self):
        d = self.gate(proposal(room="demo_lounge"), receipts=synthetic_receipts("unverified"))
        self.assertEqual(d.action, "deny")

    def _matching(self):
        return next(r for r in self.receipts if r.scope == "room:demo_lounge")

    def test_wrong_principal_nonce_and_snapshot(self):
        base = self._matching()
        for r in (
            replace(base, principal="different_demo_viewer"),
            replace(base, nonce="different_demo_request"),
            replace(base, snapshot_sha256=hashlib.sha256(b"fictional-other").hexdigest()),
        ):
            self.assertEqual(self.gate(proposal(room="demo_lounge"), receipts=(r,)).action, "deny")

    def test_future_and_exact_expiry(self):
        base = self._matching()
        for r in (replace(base, observed_at=self.context.now + 1),
                  replace(base, expires_at=self.context.now),
                  replace(base, expires_at=self.context.now + 1000)):
            self.assertEqual(self.gate(proposal(room="demo_lounge"), receipts=(r,)).action, "deny")

    def test_boolean_evidence_timestamp_denied(self):
        r = replace(self._matching(), observed_at=True)
        self.assertEqual(self.gate(proposal(room="demo_lounge"), receipts=(r,)).reason,
                         "invalid_evidence_set")

    def test_bad_evidence_set(self):
        self.assertEqual(self.gate(proposal(room="demo_lounge"), receipts=[self._matching()]).action,
                         "deny")
        self.assertEqual(self.gate(proposal(room="demo_lounge"), receipts=(object(),)).action,
                         "deny")

    def test_bad_snapshot_context(self):
        c = replace(self.context, snapshot_sha256="0" * 64)
        self.assertEqual(self.gate(proposal(room="demo_lounge"), c).action, "deny")


if __name__ == "__main__":
    unittest.main()
