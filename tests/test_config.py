import tempfile
import unittest
from pathlib import Path

from repodoctor.scanner import scan_repository


class ConfigTests(unittest.TestCase):
    def make_repo(self, files):
        temp = tempfile.TemporaryDirectory()
        root = Path(temp.name)
        for name, content in files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        self.addCleanup(temp.cleanup)
        return root

    def test_exclude_glob_prunes_generated_directory(self):
        root = self.make_repo({
            ".repodoctor.toml": '[scan]\nexclude = ["generated/**"]\n',
            "README.md": "# Sample\n",
            "generated/credentials.txt": "api_key = 'abcdefghijklmnop123456'\n",
        })
        result = scan_repository(root)
        self.assertFalse(any(f.path.startswith("generated/") for f in result.findings))
        self.assertFalse(any(f.rule_id == "RD.SECRET.ASSIGNMENT" for f in result.findings))

    def test_disabled_rule_is_not_reported(self):
        root = self.make_repo({
            ".repodoctor.toml": '[rules]\ndisable = ["RD.DOCS.NO_README"]\n',
            "app.py": "print('hello')\n",
        })
        result = scan_repository(root)
        self.assertNotIn("RD.DOCS.NO_README", {f.rule_id for f in result.findings})

    def test_unknown_rule_fails_with_actionable_error(self):
        root = self.make_repo({
            ".repodoctor.toml": '[rules]\ndisable = ["RD.DOES.NOT.EXIST"]\n',
        })
        with self.assertRaisesRegex(ValueError, "Unknown rule ID"):
            scan_repository(root)

    def test_file_limit_is_reported(self):
        root = self.make_repo({
            ".repodoctor.toml": "[scan]\nmax_files = 2\n",
            "a.txt": "a",
            "b.txt": "b",
        })
        result = scan_repository(root)
        self.assertTrue(result.scan_limit_reached)
        self.assertIn("RD.LIMIT.FILE_COUNT", {f.rule_id for f in result.findings})


if __name__ == "__main__":
    unittest.main()
