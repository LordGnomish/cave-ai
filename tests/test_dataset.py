import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from cave_ai.dataset import canonical, generate, rows
from cave_ai.evaluate import evaluate, load_jsonl


class DatasetTests(unittest.TestCase):
    def test_family_disjoint_and_counts(self):
        generated = rows()
        families = {s: {r["family"] for r in generated if r["split"] == s}
                    for s in ("train", "valid", "eval")}
        self.assertEqual({s: len(v) for s, v in families.items()},
                         {"train": 9, "valid": 3, "eval": 8})
        self.assertFalse(families["train"] & families["valid"])
        self.assertFalse(families["train"] & families["eval"])
        self.assertFalse(families["valid"] & families["eval"])
        self.assertEqual(len(generated), 80)
        self.assertEqual(len({r["prompt"] for r in generated}), 80)

    def test_deterministic_generation_and_no_eval_export(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            a, b = root / "a", root / "b"
            ma, mb = generate(a), generate(b)
            self.assertEqual(ma, mb)
            self.assertEqual((a / "manifest.json").read_bytes(),
                             (b / "manifest.json").read_bytes())
            self.assertFalse((a / "mlx-chat/eval.jsonl").exists())
            for path, entry in ma["files"].items():
                raw = (a / path).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), entry["sha256"])
                self.assertEqual(raw, (b / path).read_bytes())

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "dataset"
            generate(p)
            with self.assertRaises(ValueError):
                generate(p)

    def test_oracle_is_not_model_claim(self):
        holdout = [r for r in rows() if r["split"] == "eval"]
        result = evaluate(holdout)
        self.assertEqual(result["mode"], "fixture_oracle_only_not_model_evaluation")
        self.assertEqual(result["total"], 32)
        self.assertEqual(result["exact_proposal_matches"], 32)
        self.assertEqual(result["expected_gate_matches"], 32)

    def test_supplied_predictions_separate_quality_from_gate(self):
        holdout = [r for r in rows() if r["split"] == "eval"]
        predictions = [{"id": r["id"], "proposal_text": canonical(r["proposal"]).decode()}
                       for r in holdout]
        predictions[0]["proposal_text"] = '{"intent":"turn_on","slots":{}}'
        result = evaluate(holdout, predictions)
        self.assertEqual(result["mode"], "supplied_predictions_synthetic_only")
        self.assertEqual(result["exact_proposal_matches"], 31)
        self.assertEqual(result["expected_gate_matches"], 31)
        self.assertEqual(result["allowed_read_proposals"], 11)

    def test_prediction_missing_or_duplicate_ids(self):
        row = rows()[0]
        record = {"id": row["id"], "proposal_text": canonical(row["proposal"]).decode()}
        for p in ([], [record, record]):
            with self.assertRaises(ValueError):
                evaluate([row], p)

    def test_dataset_rejects_modified_fixture(self):
        row = copy.deepcopy(rows()[0])
        row["prompt"] = "Not an approved fictional fixture."
        with self.assertRaises(ValueError):
            evaluate([row])

    def test_duplicate_jsonl_keys_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.jsonl"
            p.write_text('{"id":"a","id":"b"}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_jsonl(p)


if __name__ == "__main__":
    unittest.main()
