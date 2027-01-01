import tempfile
import unittest
from pathlib import Path
from repodoctor.cli import main


class CliTests(unittest.TestCase):
    def test_json_output(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "README.md").write_text("# Test", encoding="utf-8")
            output = root / "report.json"
            code = main([str(root), "--format", "json", "--output", str(output), "--fail-on", "never"])
            self.assertEqual(code, 0)
            self.assertIn('"tool": "RepoDoctor"', output.read_text(encoding="utf-8"))

    def test_invalid_threshold(self):
        self.assertEqual(main([".", "--large-file-mb", "0"]), 2)


if __name__ == "__main__":
    unittest.main()
