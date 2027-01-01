import tempfile
import unittest
from pathlib import Path

from repodoctor.scanner import scan_repository


class ScannerTests(unittest.TestCase):
    def make_repo(self, files):
        temp = tempfile.TemporaryDirectory()
        root = Path(temp.name)
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        self.addCleanup(temp.cleanup)
        return root

    def test_detects_missing_basics(self):
        root = self.make_repo({"app.py": "print('hello')\n"})
        result = scan_repository(root)
        rules = {f.rule_id for f in result.findings}
        self.assertIn("RD.DOCS.NO_README", rules)
        self.assertIn("RD.LEGAL.NO_LICENSE", rules)
        self.assertIn("RD.QUALITY.NO_TESTS", rules)
        self.assertIn("RD.CI.NO_WORKFLOW", rules)

    def test_detects_secret_pattern_without_disclosing_value(self):
        root = self.make_repo({
            "README.md": "# Demo",
            "LICENSE": "MIT",
            ".gitignore": ".env\n",
            "pyproject.toml": "[project]\nname='demo'\n",
            "tests/test_demo.py": "assert True\n",
            ".github/workflows/ci.yml": "name: CI\n",
            "src/config.py": "api_key = 'abcdefghijklmnop123456'\n",
        })
        result = scan_repository(root)
        finding = next(f for f in result.findings if f.rule_id == "RD.SECRET.ASSIGNMENT")
        self.assertEqual(finding.severity, "high")
        self.assertNotIn("abcdefghijklmnop123456", finding.message)

    def test_skips_venv_and_git(self):
        root = self.make_repo({
            "README.md": "# Demo",
            ".git/config": "api_key='abcdefghijklmnop123456'",
            ".venv/lib/secret.py": "api_key='abcdefghijklmnop123456'",
        })
        result = scan_repository(root)
        self.assertFalse(any(f.severity == "high" for f in result.findings))

    def test_rejects_non_directory(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "file.txt"
            path.write_text("x")
            with self.assertRaises(ValueError):
                scan_repository(path)


if __name__ == "__main__":
    unittest.main()
