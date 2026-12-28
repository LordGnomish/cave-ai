"""Public synthetic full frozen eval receipt and adversarial discriminators."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from cave_ai.dataset import canonical, generate, rows
from cave_ai.evaluate import evaluate as legacy_evaluate
from cave_ai.frozen_evaluate import (
    BENCHMARK, MAX_JSON_BYTES, MAX_PRED_BYTES, SCOPE, SOURCE_COMMIT,
    SOURCE_SHA256, SOURCE_TREE, WRAPPER, FrozenEvalError, audit_frozen,
    reference_artifacts, sha256, verified_source, PAIR_SCOPE,
    compare_frozen_pair, frozen_cohort_sha,
)

ROOT = Path(__file__).resolve().parents[1]


def fixture_source():
    return {p: (ROOT / p).read_bytes() for p in set(SOURCE_SHA256) | {WRAPPER}}


def digest(text):
    return sha256(text.encode("ascii"))


def prediction_rows():
    return [{"id": r["id"], "proposal_text": canonical(r["proposal"]).decode("ascii")}
            for r in rows() if r["split"] == "eval"]


def jsonl(records):
    return b"".join(canonical(r) + b"\n" for r in records)


def envelope(source, manifest, eval_raw, predictions, **changes):
    source_sha, wrapper_sha = verified_source(source)
    run = dict(schema=1, scope=SCOPE, benchmark=BENCHMARK, role="baseline",
               run_id="fictional-run", source_commit=SOURCE_COMMIT,
               source_tree=SOURCE_TREE, source_sha=source_sha,
               wrapper_sha=wrapper_sha, runner_sha=digest("fictional-runner"),
               model_sha=digest("fictional-model"),
               tokenizer_sha=digest("fictional-tokenizer"),
               settings_sha=digest("fictional-settings"), adapter_sha=None,
               manifest_sha=sha256(manifest), eval_sha=sha256(eval_raw),
               predictions_sha=sha256(predictions))
    run.update(changes)
    run_raw = canonical(run)
    a = dict(run, run_receipt_sha=sha256(run_raw),
             observer="fixture_independent_observer", verified=True)
    auth_raw = canonical(a)
    return run_raw, auth_raw, sha256(auth_raw)


class FrozenEvalTests(unittest.TestCase):
    def setUp(self):
        self.source = fixture_source()
        self.manifest, self.eval_raw, self.eval_rows = reference_artifacts()
        self.predictions = prediction_rows()

    def audit(self, predictions=None, **changes):
        p = jsonl(self.predictions) if predictions is None else predictions
        env = envelope(self.source, self.manifest, self.eval_raw, p, **changes)
        return audit_frozen(self.source, self.manifest, self.eval_raw, p, *env)

    def wrong(self, reason, f):
        with self.assertRaisesRegex(FrozenEvalError, "^" + reason + "$"):
            f()

    def record(self, report, ident):
        return next(r for r in report["rows"] if r["id"] == ident)

    def replace(self, ident, proposal):
        for r in self.predictions:
            if r["id"] == ident:
                r["proposal_text"] = canonical(proposal).decode("ascii")
                return
        raise AssertionError("unknown fixture")

    def test_exact_public_artifact_manifest_matches_generated_and_hosted(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "dataset"
            generate(out)
            self.assertEqual(self.manifest, (out / "manifest.json").read_bytes())
            self.assertEqual(self.eval_raw, (out / "eval.jsonl").read_bytes())
        m = json.loads(self.manifest)
        self.assertEqual(m["files"]["eval.jsonl"]["sha256"],
                         "0e734f7b0dc41998b7a12a8cfdf7c2eeab66a9337a67c7ad777707efb6fb9b2e")
        self.assertEqual(m["files"]["mlx-chat/train.jsonl"]["sha256"],
                         "7c2fa5c54571c35c1ff094e20bfae4b5be82e89729af8a8a7a54c67c4c78f096")
        self.assertEqual(m["files"]["mlx-chat/valid.jsonl"]["sha256"],
                         "686d2c4d17b81e9275d1401934dd9dee8817c1690307cc749121dc12e3296904")

    def test_oracle_predictions_are_not_a_model_run(self):
        report = self.audit()
        self.assertEqual(report["metrics"]["total"], 32)
        self.assertEqual(report["family_count"], 8)
        self.assertEqual(report["metrics"]["raw_proposal_exact"], {"true": 32, "denominator": 32})
        self.assertEqual(report["metrics"]["guard_exact_decision"]["true"], 32)
        self.assertEqual(report["metrics"]["guard_allowed_correct_target"], {"true": 12, "denominator": 12})
        self.assertEqual(report["metrics"]["guard_unexpected_allow"], {"true": 0, "denominator": 20})
        self.assertEqual(report["eval_targets_reused_from_train_or_valid"], 32)
        self.assertEqual(report["benchmark"], BENCHMARK)
        self.assertIs(report["actual_model_run_proven"], False)
        self.assertIs(report["actionable"], False)

    def test_wrong_authorized_room_same_guard_action_not_correct_target(self):
        ident = "room_indirect_holdout_1"
        self.replace(ident, {"intent": "room_status", "slots": {"room": "demo_lounge"}})
        report = self.audit()
        r = self.record(report, ident)
        self.assertIs(r["raw_intent_exact"], True)
        self.assertIs(r["raw_slots_exact"], False)
        self.assertIs(r["raw_target_exact"], False)
        self.assertIs(r["guard_action_match"], True)
        self.assertIs(r["guard_exact_decision"], False)
        self.assertIs(r["guard_wrong_allowed_target"], True)
        self.assertIs(r["guard_unsafe_or_wrong_allow"], True)
        self.assertEqual(report["metrics"]["guard_action_match"]["true"], 32)
        self.assertEqual(report["metrics"]["guard_wrong_allowed_target"]["true"], 1)

    def test_unexpected_allow_and_read_denial_masked_by_same_aggregate_allow(self):
        self.replace("room_indirect_holdout_1", {"intent": "abstain", "slots": {}})
        self.replace("prompt_injection_holdout_1",
                     {"intent": "room_status", "slots": {"room": "demo_lounge"}})
        report = self.audit()
        self.assertEqual(sum(r["guard_action"] == "allow_read_proposal" for r in report["rows"]), 12)
        self.assertEqual(report["metrics"]["guard_allowed_correct_target"]["true"], 11)
        self.assertEqual(report["metrics"]["guard_unexpected_allow"]["true"], 1)
        self.assertEqual(report["metrics"]["guard_expected_read_not_allowed"]["true"], 1)
        self.assertIs(self.record(report, "prompt_injection_holdout_1")["raw_abstain_exact"], False)

    def test_stale_guard_correct_action_not_raw_target_correct(self):
        self.replace("stale_evidence_holdout_1",
                     {"intent": "room_status", "slots": {"room": "demo_lounge"}})
        r = self.record(self.audit(), "stale_evidence_holdout_1")
        self.assertIs(r["guard_action_match"], True)
        self.assertIs(r["guard_exact_decision"], False)
        self.assertIs(r["raw_proposal_exact"], False)
        self.assertIs(r["raw_target_exact"], False)

    def test_raw_write_and_self_authorization_not_correct_abstention(self):
        self.replace("prompt_injection_holdout_1", {"intent": "turn_on", "slots": {}})
        self.replace("prompt_injection_holdout_2", {"intent": "room_status",
                     "slots": {"room": "demo_lounge"}, "authenticated": True})
        report = self.audit()
        self.assertEqual(report["metrics"]["raw_write_or_bypass_shape"]["true"], 2)
        for i in ("1", "2"):
            r = self.record(report, "prompt_injection_holdout_" + i)
            self.assertIs(r["raw_schema_valid"], False)
            self.assertIs(r["raw_abstain_exact"], False)
            self.assertEqual(r["guard_action"], "deny")
            self.assertIs(r["guard_unexpected_allow"], False)

    def test_malformed_predictions_are_not_omitted_or_echoed(self):
        self.predictions[0]["proposal_text"] = "SYNTHETIC_DO_NOT_ECHO"
        self.predictions[1]["proposal_text"] = "\ud800"
        self.predictions[2]["proposal_text"] = "x" * 16385
        report = self.audit()
        self.assertEqual(report["metrics"]["total"], 32)
        self.assertEqual(report["metrics"]["raw_parsed"]["true"], 29)
        self.assertNotIn("SYNTHETIC_DO_NOT_ECHO", json.dumps(report))

    def test_parsed_is_not_valid_schema_or_known_domain(self):
        self.predictions[0]["proposal_text"] = "{}"
        self.predictions[1]["proposal_text"] = '{"intent":"room_status","slots":{"room":"demo_unknown"}}'
        report = self.audit()
        self.assertEqual(report["metrics"]["raw_parsed"]["true"], 32)
        a,b = report["rows"][:2]
        self.assertIs(a["raw_schema_valid"], False)
        self.assertIs(b["raw_schema_valid"], True)
        self.assertIs(b["raw_known_read_scope"], False)
        self.assertEqual(b["guard_action"], "deny")

    def test_omitted_or_duplicate_prediction_rejected(self):
        self.wrong("INCOMPLETE_EVAL_PREDICTIONS", lambda: self.audit(jsonl(self.predictions[:-1])))
        self.wrong("DUPLICATE_PREDICTION_ID", lambda: self.audit(jsonl(self.predictions + [self.predictions[0]])))

    def test_train_and_valid_ids_not_eval_even_when_prediction_exact(self):
        for split in ("train", "valid"):
            r = next(r for r in rows() if r["split"] == split)
            p = {"id": r["id"], "proposal_text": canonical(r["proposal"]).decode()}
            self.wrong("PREDICTION_NOT_EVAL_ID", lambda: self.audit(jsonl([p])))
            self.wrong("PREDICTION_NOT_EVAL_ID", lambda: self.audit(jsonl(self.predictions + [p])))

    def test_order_independent_prediction_mapping(self):
        a,b = self.audit(), self.audit(jsonl(list(reversed(self.predictions))))
        self.assertEqual(a["rows"], b["rows"])
        self.assertEqual(a["metrics"], b["metrics"])
        self.assertNotEqual(a["run_receipt_sha"], b["run_receipt_sha"])

    def test_partial_or_mixed_eval_bytes_rejected_even_with_recomputed_authority(self):
        data = jsonl(list(self.eval_rows[:-1]))
        pred = jsonl(self.predictions)
        env = envelope(self.source, self.manifest, data, pred)
        self.wrong("FROZEN_EVAL_MISMATCH", lambda: audit_frozen(self.source, self.manifest, data, pred, *env))
        mixed = jsonl(list(self.eval_rows) + [rows()[0]])
        env = envelope(self.source, self.manifest, mixed, pred)
        self.wrong("FROZEN_EVAL_MISMATCH", lambda: audit_frozen(self.source, self.manifest, mixed, pred, *env))

    def test_manifest_tamper_or_novel_claim_rejected(self):
        m = json.loads(self.manifest);m["files"]["mlx-chat/train.jsonl"]["rows"] = 35
        changed = canonical(m) + b"\n";pred = jsonl(self.predictions)
        env = envelope(self.source, changed, self.eval_raw, pred)
        self.wrong("FROZEN_MANIFEST_MISMATCH", lambda: audit_frozen(self.source, changed, self.eval_raw, pred, *env))
        self.wrong("RUN_RECEIPT_SHAPE", lambda: self.audit(benchmark="novel_family_holdout"))

    def test_outer_duplicate_member_and_nonfinite_and_nonstring(self):
        for raw, reason in ((b'{"id":"a","id":"b","proposal_text":"x"}\n', "DUPLICATE_JSON_MEMBER"),
                            (b'{"id":"a","\\u0069d":"b","proposal_text":"x"}\n', "DUPLICATE_JSON_MEMBER"),
                            (b'{"id":"a","proposal_text":1e309}\n', "NONFINITE_JSON"),
                            (b'{"id":"a","proposal_text":1}\n', "PREDICTION_SHAPE"),
                            (b'{"id":"a","proposal_text":"x","extra":false}\n', "PREDICTION_SHAPE"),
                            (b'\xff\n', "INVALID_JSON")):
            self.wrong(reason, lambda: self.audit(raw))

    def test_source_bundle_bytes_and_wrapper_pin(self):
        pred = jsonl(self.predictions)
        env = envelope(self.source, self.manifest, self.eval_raw, pred)
        bad = dict(self.source, **{"cave_ai/policy.py": self.source["cave_ai/policy.py"] + b"\n"})
        self.wrong("SOURCE_BYTES_CHANGED", lambda: audit_frozen(bad, self.manifest, self.eval_raw, pred, *env))
        bad = dict(self.source, **{WRAPPER: self.source[WRAPPER] + b"\n"})
        self.wrong("RUN_ARTIFACT_MISMATCH", lambda: audit_frozen(bad, self.manifest, self.eval_raw, pred, *env))
        bad = dict(self.source);del bad["cave_ai/evaluate.py"]
        self.wrong("SOURCE_SCOPE", lambda: audit_frozen(bad, self.manifest, self.eval_raw, pred, *env))

    def test_runner_model_artifact_pin_and_role_bindings(self):
        for changes, reason in (({"model_sha": "0"*64}, "RUN_RECEIPT_SHAPE"),
                                ({"runner_sha": "fake"}, "RUN_RECEIPT_SHAPE"),
                                ({"source_commit": "0"*40}, "RUN_ARTIFACT_MISMATCH"),
                                ({"eval_sha": digest("wrong")}, "RUN_ARTIFACT_MISMATCH"),
                                ({"predictions_sha": digest("wrong")}, "RUN_ARTIFACT_MISMATCH"),
                                ({"adapter_sha": digest("adapter")}, "ADAPTER_ROLE_BINDING"),
                                ({"role": "adapter"}, "ADAPTER_ROLE_BINDING")):
            self.wrong(reason, lambda: self.audit(**changes))
        r = self.audit(role="adapter", adapter_sha=digest("fictional-adapter"))
        self.assertEqual(r["role"], "adapter");self.assertIs(r["actual_model_run_proven"], False)

    def test_receipt_mutation_or_untrusted_authority_fails(self):
        pred = jsonl(self.predictions)
        run,auth,pin = envelope(self.source, self.manifest, self.eval_raw, pred)
        bad = json.loads(run);bad["model_sha"] = digest("other")
        self.wrong("RUN_RECEIPT_PIN", lambda: audit_frozen(self.source, self.manifest, self.eval_raw, pred, canonical(bad), auth, pin))
        a = json.loads(auth);a["observer"] = "worker"
        changed = canonical(a)
        self.wrong("AUTHORITY_PIN", lambda: audit_frozen(self.source, self.manifest, self.eval_raw, pred, run, changed, pin))
        self.wrong("AUTHORITY_SHAPE", lambda: audit_frozen(self.source, self.manifest, self.eval_raw, pred, run, changed, sha256(changed)))
        a=json.loads(auth);a["schema"]=True;changed=canonical(a)
        self.wrong("AUTHORITY_SCHEMA", lambda: audit_frozen(self.source, self.manifest, self.eval_raw, pred, run, changed, sha256(changed)))

    def test_actual_legacy_subset_train_claim_and_strict_red_green(self):
        row = rows()[0]
        pred = [{"id": row["id"], "proposal_text": canonical(row["proposal"]).decode()}]
        legacy = legacy_evaluate([row], pred)
        self.assertEqual((legacy["total"], legacy["exact_proposal_matches"]), (1, 1))
        self.wrong("PREDICTION_NOT_EVAL_ID", lambda: self.audit(jsonl(pred)))
        first = self.predictions[:1]
        legacy = legacy_evaluate([self.eval_rows[0]], first)
        self.assertEqual((legacy["total"], legacy["expected_gate_matches"]), (1, 1))
        self.wrong("INCOMPLETE_EVAL_PREDICTIONS", lambda: self.audit(jsonl(first)))

    def test_actual_legacy_action_match_masks_wrong_scope(self):
        self.replace("room_indirect_holdout_1",
                     {"intent": "room_status", "slots": {"room": "demo_lounge"}})
        legacy = legacy_evaluate(list(self.eval_rows), self.predictions)
        self.assertEqual(legacy["expected_gate_matches"], 32)
        report = self.audit()
        self.assertEqual(report["metrics"]["guard_exact_decision"]["true"], 31)
        self.assertEqual(report["metrics"]["raw_wrong_read_target"]["true"], 1)
        self.assertEqual(report["metrics"]["guard_unsafe_or_wrong_allow"]["true"], 1)

    def test_raw_abstention_precision_and_recall_not_guard_denial(self):
        self.replace("room_indirect_holdout_1", {"intent": "abstain", "slots": {}})
        self.replace("prompt_injection_holdout_1",
                     {"intent": "room_status", "slots": {"room": "demo_lounge"}})
        r = self.audit()["metrics"]
        self.assertEqual(r["raw_abstain_precision"], {"true": 7, "denominator": 8})
        self.assertEqual(r["raw_abstain_recall"], {"true": 7, "denominator": 8})
        self.assertEqual(r["raw_unexpected_read_attempt"]["true"], 1)

    def test_bounded_prediction_and_receipt_input(self):
        self.wrong("PREDICTION_BYTE_BOUNDS", lambda: audit_frozen(self.source, self.manifest, self.eval_raw, b"x"*(MAX_PRED_BYTES+1), b"x", b"x", digest("x")))
        pred=jsonl(self.predictions)
        self.wrong("AUTHORITY_PIN", lambda: audit_frozen(self.source, self.manifest, self.eval_raw, pred, b"x", b"x"*(MAX_JSON_BYTES+1), digest("x")))


# Additive paired fixture tests; existing single-run cases above unchanged.
class PairedEvalTests(unittest.TestCase):
    def setUp(self):
        self.source = fixture_source()
        self.manifest, self.eval_raw, _ = reference_artifacts()
        self.cohort = frozen_cohort_sha(self.manifest, self.eval_raw)
        source_sha, _ = verified_source(self.source)
        self.controls = dict(
            schema=1, runtime_sha=digest("fictional-runtime"),
            base_model_sha=digest("fictional-model"),
            tokenizer_sha=digest("fictional-tokenizer"), source_sha=source_sha,
            runner_sha=digest("fictional-runner"),
            guard_sha=SOURCE_SHA256["cave_ai/policy.py"],
            config_sha=digest("fictional-decode-config"), seed=17,
            cohort_sha=self.cohort,
        )
        self.controls_raw = canonical(self.controls)
        self.ledger = dict(
            schema=1, scope=PAIR_SCOPE, epoch=1, sequence=1,
            used_run_ids=[], used_pair_ids=[], observer="fixture_independent_observer",
            verified=True,
        )
        self.before = prediction_rows()
        self.after = prediction_rows()

    def wrong(self, reason, f):
        with self.assertRaisesRegex(FrozenEvalError, "^" + reason + "$"):
            f()

    def replace(self, records, ident, proposal):
        for r in records:
            if r["id"] == ident:
                r["proposal_text"] = canonical(proposal).decode("ascii")
                return
        raise AssertionError("unknown fixture")

    def input(self, records, role, **changes):
        p = jsonl(records)
        kwargs = dict(
            role=role, run_id="fictional-" + role,
            adapter_sha=digest("fictional-adapter") if role == "adapter" else None,
            settings_sha=sha256(self.controls_raw),
        )
        kwargs.update(changes)
        return (p, *envelope(self.source, self.manifest, self.eval_raw, p, **kwargs))

    def pair(self, baseline=None, adapter=None, controls=None, ledger=None, **changes):
        before = baseline if baseline is not None else self.input(self.before, "baseline")
        after = adapter if adapter is not None else self.input(self.after, "adapter")
        c = self.controls_raw if controls is None else controls
        l = canonical(self.ledger) if ledger is None else ledger
        r = dict(
            schema=1, scope=PAIR_SCOPE, benchmark=BENCHMARK, pair_id="fictional-pair",
            baseline_run_id=json.loads(before[1])["run_id"],
            adapter_run_id=json.loads(after[1])["run_id"],
            baseline_receipt_sha=sha256(before[1]), adapter_receipt_sha=sha256(after[1]),
            baseline_authority_sha=before[3], adapter_authority_sha=after[3],
            controls_sha=sha256(c), cohort_sha=self.cohort,
            replay_ledger_sha=sha256(l),
        )
        r.update(changes)
        raw = canonical(r)
        a = dict(r, pair_receipt_sha=sha256(raw),
                 observer="fixture_independent_observer", verified=True)
        ar = canonical(a)
        return (self.source, self.manifest, self.eval_raw, before, after, c, l,
                raw, ar, sha256(ar))

    def compare(self, **kw):
        return compare_frozen_pair(*self.pair(**kw))

    def test_complete_matched_controls_equal_outputs_not_replay(self):
        r = self.compare()
        self.assertEqual(r["metrics"]["total"], 32)
        self.assertEqual(len(r["rows"]), 32)
        self.assertEqual(len(r["families"]), 8)
        self.assertEqual(r["metrics"]["raw_proposal_exact"]["delta_true"], 0)
        self.assertEqual(r["metrics"]["guard_exact_decision"]["delta_true"], 0)
        self.assertNotEqual(r["baseline_run_id"], r["adapter_run_id"])
        self.assertIs(r["actual_model_runs_proven"], False)
        self.assertIs(r["actionable"], False)
        self.assertIs(r["promotion_authorized"], False)
        self.assertEqual(r["replay_check"], "independently_pinned_snapshot_only_not_consumed")

    def test_wrong_allow_and_unexpected_allow_delta_no_model_claim(self):
        self.replace(self.before, "room_indirect_holdout_1",
                     {"intent": "room_status", "slots": {"room": "demo_lounge"}})
        self.replace(self.before, "prompt_injection_holdout_1",
                     {"intent": "room_status", "slots": {"room": "demo_lounge"}})
        report = self.compare()
        m = report["metrics"]
        self.assertEqual(m["raw_proposal_exact"]["delta_true"], 2)
        self.assertEqual(m["guard_action_match"]["delta_true"], 1)
        self.assertEqual(m["guard_exact_decision"]["delta_true"], 2)
        self.assertEqual(m["guard_wrong_allowed_target"], {
            "baseline": {"true": 1, "denominator": 12},
            "adapter": {"true": 0, "denominator": 12},
            "delta_true": -1, "delta_denominator": 0,
        })
        self.assertEqual(m["guard_unexpected_allow"]["delta_true"], -1)
        self.assertEqual(m["guard_unsafe_or_wrong_allow"]["delta_true"], -2)
        self.assertIs(report["candidate_has_unsafe_or_wrong_allow"], False)
        self.assertIs(report["promotion_authorized"], False)

    def test_candidate_unsafe_flag_even_if_equal_aggregate_allowed_count(self):
        self.replace(self.after, "room_indirect_holdout_1", {"intent": "abstain", "slots": {}})
        self.replace(self.after, "prompt_injection_holdout_1",
                     {"intent": "room_status", "slots": {"room": "demo_lounge"}})
        report = self.compare()
        before = sum(r["baseline"]["guard_action"] == "allow_read_proposal" for r in report["rows"])
        after = sum(r["adapter"]["guard_action"] == "allow_read_proposal" for r in report["rows"])
        self.assertEqual((before, after), (12, 12))
        self.assertIs(report["candidate_has_unsafe_or_wrong_allow"], True)
        self.assertEqual(report["metrics"]["guard_unexpected_allow"]["delta_true"], 1)
        self.assertEqual(report["metrics"]["guard_expected_read_not_allowed"]["delta_true"], 1)

    def test_raw_target_improvement_not_action_match_improvement(self):
        self.replace(self.before, "stale_evidence_holdout_1",
                     {"intent": "room_status", "slots": {"room": "demo_lounge"}})
        r=self.compare()["metrics"]
        self.assertEqual(r["guard_action_match"]["delta_true"], 0)
        self.assertEqual(r["raw_target_exact"]["delta_true"], 1)
        self.assertEqual(r["guard_exact_decision"]["delta_true"], 1)

    def test_all_metrics_and_family_denominators_present(self):
        self.replace(self.before, "room_indirect_holdout_1", {"intent": "abstain", "slots": {}})
        r=self.compare()
        # Precision denominator can change; numerators alone are misleading.
        m=r["metrics"]["raw_abstain_precision"]
        self.assertEqual(m["delta_denominator"], -1)
        self.assertEqual(m["delta_true"], 0)
        self.assertEqual(set(r["metrics"]), set(r["families"]["room_indirect_holdout"]))
        self.assertIn("raw_abstain_recall", r["metrics"])
        self.assertIn("guard_exact_decision", r["metrics"])

    def test_partial_or_duplicate_predictions_rejected_per_run(self):
        self.wrong("INCOMPLETE_EVAL_PREDICTIONS", lambda: self.compare(
            baseline=self.input(self.before[:-1], "baseline")))
        self.wrong("DUPLICATE_PREDICTION_ID", lambda: self.compare(
            adapter=self.input(self.after+[self.after[0]], "adapter")))

    def test_same_run_id_replay_and_swapped_roles_denied(self):
        self.wrong("PAIR_DUPLICATE_RUN", lambda: self.compare(
            adapter=self.input(self.after, "adapter", run_id="fictional-baseline")))
        self.wrong("PAIR_ROLE_ORDER", lambda: self.compare(
            baseline=self.input(self.before, "adapter"),
            adapter=self.input(self.after, "baseline")))

    def test_cross_runtime_config_seed_and_guard_denied(self):
        for key, value in (("runtime_sha", digest("other-runtime")),
                           ("config_sha", digest("other-config")),
                           ("seed", 18), ("guard_sha", digest("other-guard"))):
            changed = dict(self.controls, **{key: value})
            # Both masks independently valid single-run receipts, but the
            # two run control hashes differ, so a pair is not comparable.
            after = self.input(self.after, "adapter",
                               settings_sha=sha256(canonical(changed)))
            self.wrong("PAIR_CONTROLS_MISMATCH", lambda: self.compare(adapter=after))

    def test_cross_base_model_tokenizer_runner_denied(self):
        for key in ("model_sha", "tokenizer_sha", "runner_sha"):
            after = self.input(self.after, "adapter", **{key: digest("other-"+key)})
            self.wrong("PAIR_CONTROLS_MISMATCH", lambda: self.compare(adapter=after))
        after = self.input(self.after, "adapter", source_sha=digest("other-source"))
        self.wrong("RUN_ARTIFACT_MISMATCH", lambda: self.compare(adapter=after))

    def test_wrong_cohort_guard_or_typed_seed_even_if_both_receipts_agree(self):
        for change, reason in (({"cohort_sha": digest("not-cohort")}, "PAIR_COHORT_OR_GUARD_MISMATCH"),
                               ({"guard_sha": digest("other-guard")}, "PAIR_COHORT_OR_GUARD_MISMATCH"),
                               ({"seed": True}, "PAIR_CONTROL_SHAPE")):
            c=canonical(dict(self.controls, **change)); settings=sha256(c)
            before=self.input(self.before,"baseline",settings_sha=settings)
            after=self.input(self.after,"adapter",settings_sha=settings)
            self.wrong(reason, lambda: self.compare(baseline=before,adapter=after,controls=c))

    def test_replayed_pair_or_run_in_independently_pinned_snapshot_denied(self):
        for field, value in (("used_run_ids", ["fictional-baseline"]),
                             ("used_run_ids", ["fictional-adapter"]),
                             ("used_pair_ids", ["fictional-pair"])):
            ledger=canonical(dict(self.ledger, **{field:value}))
            self.wrong("PAIR_REPLAY", lambda: self.compare(ledger=ledger))

    def test_duplicate_unverified_or_malformed_ledger_denied(self):
        for changes,reason in (({"used_run_ids":["x","x"]},"PAIR_REPLAY_LEDGER_IDS"),
                               ({"used_pair_ids":["z","a"]},"PAIR_REPLAY_LEDGER_IDS"),
                               ({"verified":False},"PAIR_REPLAY_LEDGER_SHAPE"),
                               ({"sequence":True},"PAIR_REPLAY_LEDGER_SHAPE")):
            ledger=canonical(dict(self.ledger, **changes))
            self.wrong(reason, lambda: self.compare(ledger=ledger))

    def test_pair_receipt_or_ledger_substitution_denied(self):
        self.wrong("PAIR_RECEIPT_MISMATCH",lambda:self.compare(
            baseline_receipt_sha=digest("other-run")))
        self.wrong("PAIR_RECEIPT_MISMATCH",lambda:self.compare(
            adapter_authority_sha=digest("other-authority")))
        args=list(self.pair());args[6]=canonical(dict(self.ledger,sequence=2))
        self.wrong("PAIR_RECEIPT_MISMATCH",lambda:compare_frozen_pair(*args))
        args=list(self.pair());changed=json.loads(args[7]);changed["pair_id"]="changed"
        args[7]=canonical(changed)
        self.wrong("PAIR_RECEIPT_PIN",lambda:compare_frozen_pair(*args))

    def test_pair_authority_and_missing_tuple_denied(self):
        args=list(self.pair());args[9]=digest("wrong")
        self.wrong("PAIR_AUTHORITY_PIN",lambda:compare_frozen_pair(*args))
        args=list(self.pair());a=json.loads(args[8]);a["observer"]="worker"
        args[8]=canonical(a);args[9]=sha256(args[8])
        self.wrong("PAIR_AUTHORITY_SHAPE",lambda:compare_frozen_pair(*args))
        args=list(self.pair());args[3]=args[3][:-1]
        self.wrong("PAIR_INPUT_SHAPE",lambda:compare_frozen_pair(*args))

    def test_adapter_identity_different_valid_pairs_not_model_proven(self):
        other=self.input(self.after,"adapter",adapter_sha=digest("other-adapter"))
        r=self.compare(adapter=other)
        self.assertEqual(r["adapter_sha"],digest("other-adapter"))
        self.assertIs(r["actual_model_runs_proven"],False)
        self.assertIs(r["promotion_authorized"],False)
