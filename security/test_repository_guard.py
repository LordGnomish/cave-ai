"""Self-tests for the local public-source guard; no real secret literals."""
import unittest
from check_repository import GuardError, check_dependency_policy, check_text, source_path

class GuardTests(unittest.TestCase):
    def test_denies_artifacts(self):
        for path in ("models/demo", "demo.gguf", ".env", "generated/eval.jsonl",
                     "weights/model.bin", "secrets.txt", "foo.pyc", "requirements.txt",
                     "uv.lock", "x.sqlite3", "../bad.py"):
            with self.subTest(path=path), self.assertRaises(GuardError):
                source_path(path)

    def test_normal_source_paths(self):
        for path in ("cave_ai/policy.py", ".github/workflows/security.yml",
                     "docs/PRIVACY.md", "pyproject.toml"):
            self.assertEqual(source_path(path).as_posix(), path)

    def test_synthetic_secret_pattern(self):
        fake = b"gh" + b"p_" + b"A" * 36
        self.assertIn("github-token", check_text("example.md", fake))
        key = b"-----BEGIN " + b"OPENSSH " + b"PRIVATE KEY-----"
        self.assertIn("private-key", check_text("example.md", key))

    def test_nonstdlib_import(self):
        self.assertIn("non-stdlib application import",
                      check_text("cave_ai/demo.py", b"import imaginary_dependency\n"))
        self.assertEqual(check_text("cave_ai/demo.py", b"import json\n"), [])

    def test_zero_dependencies(self):
        check_dependency_policy(b'[project]\nname="fixture"\ndependencies=[]\n')

    def test_dependency_changes_fail_closed(self):
        for raw in (
            b'[project]\nname="fixture"\ndependencies=["example"]\n',
            b'[project]\nname="fixture"\n',
            b'[project]\nname="fixture"\ndependencies=[]\n[project.optional-dependencies]\nfoo=["example"]\n',
            b'[project]\nname="fixture"\ndependencies=[]\n[build-system]\nrequires=["example"]\n',
        ):
            with self.subTest(raw=raw), self.assertRaises(GuardError):
                check_dependency_policy(raw)

if __name__ == "__main__":
    unittest.main()
