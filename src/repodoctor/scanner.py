from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules",
    "__pycache__", ".mypy_cache", ".pytest_cache", "dist", "build",
    "target", "vendor", ".tox", ".next", ".idea", ".vscode",
}
MANIFESTS = {
    "pyproject.toml": "Python", "setup.py": "Python", "requirements.txt": "Python",
    "package.json": "Node.js", "Cargo.toml": "Rust", "go.mod": "Go",
    "pom.xml": "Java", "build.gradle": "Java/Kotlin",
    "composer.json": "PHP", "Gemfile": "Ruby",
}
SECRET_PATTERNS = [
    ("RD.SECRET.ASSIGNMENT", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token|password)"
        r"\b\s*[:=]\s*['\"]?[A-Za-z0-9_./+=-]{16,}"
    )),
    ("RD.SECRET.PRIVATE_KEY", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    )),
]
ENV_NAME = re.compile(r"^\.env(?:\..+)?$")
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 20_000


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    message: str
    line: int | None = None

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class ScanResult:
    root: str
    files_scanned: int
    findings: list[Finding]

    def to_dict(self) -> dict:
        return {
            "tool": "RepoDoctor",
            "version": "0.1.0",
            "root": self.root,
            "files_scanned": self.files_scanned,
            "summary": {
                level: sum(1 for f in self.findings if f.severity == level)
                for level in ("high", "medium", "low")
            },
            "findings": [f.to_dict() for f in self.findings],
        }


def iter_files(root: Path, max_files: int = MAX_FILES) -> Iterable[Path]:
    count = 0
    for current, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = sorted(
            d for d in dirs
            if d not in SKIP_DIRS and not (Path(current) / d).is_symlink()
        )
        for name in sorted(names):
            path = Path(current) / name
            if path.is_symlink() or not path.is_file():
                continue
            yield path
            count += 1
            if count >= max_files:
                return


def scan_repository(target: str | Path, large_file_mb: int = 10) -> ScanResult:
    root = Path(target).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Target is not a directory: {target}")

    findings: list[Finding] = []
    files = list(iter_files(root))
    relative = {p.relative_to(root).as_posix() for p in files}
    names = {p.name for p in files}

    if not any(name in names for name in MANIFESTS):
        findings.append(Finding(
            "RD.PROJECT.NO_MANIFEST", "low", ".",
            "No recognized project manifest was found."
        ))
    else:
        languages = sorted({MANIFESTS[n] for n in names if n in MANIFESTS})
        findings.append(Finding(
            "RD.PROJECT.MANIFEST", "low", ".",
            "Detected project metadata: " + ", ".join(languages) + "."
        ))

    if not any(p.lower() == "readme.md" for p in names):
        findings.append(Finding(
            "RD.DOCS.NO_README", "medium", ".",
            "README.md is missing; users may not know how to install or run the project."
        ))
    if not any(p.lower() == "license" or p.lower().startswith("license.") for p in names):
        findings.append(Finding(
            "RD.LEGAL.NO_LICENSE", "medium", ".",
            "No LICENSE file was found. The repository's reuse terms may be unclear."
        ))
    if ".gitignore" not in names:
        findings.append(Finding(
            "RD.GIT.NO_GITIGNORE", "low", ".",
            "No .gitignore file was found."
        ))
    if not any(
        p.startswith("tests/") or p.startswith("test/") or
        Path(p).name.startswith("test_") for p in relative
    ):
        findings.append(Finding(
            "RD.QUALITY.NO_TESTS", "medium", ".",
            "No conventional test directory or test_*.py file was found."
        ))
    if not any(p.startswith(".github/workflows/") for p in relative):
        findings.append(Finding(
            "RD.CI.NO_WORKFLOW", "medium", ".",
            "No GitHub Actions workflow was found."
        ))

    threshold = large_file_mb * 1024 * 1024
    for path in files:
        rel = path.relative_to(root).as_posix()
        if ENV_NAME.match(path.name) and path.name != ".env.example":
            findings.append(Finding(
                "RD.SECRET.ENV_FILE", "high", rel,
                "A local environment file is present in the working tree; verify it is not tracked."
            ))
        try:
            size = path.stat().st_size
            if size > threshold:
                findings.append(Finding(
                    "RD.REPO.LARGE_FILE", "low", rel,
                    f"File is {size / (1024 * 1024):.1f} MiB; consider Git LFS or external artifact storage."
                ))
            if size > MAX_FILE_BYTES or path.suffix.lower() in {
                ".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".zip",
                ".gz", ".mp4", ".mov", ".woff", ".woff2", ".ttf", ".ico",
            }:
                continue
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        for line_no, line in enumerate(content.splitlines(), 1):
            for rule_id, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    findings.append(Finding(
                        rule_id, "high", rel,
                        "A line matches a common secret-like pattern. Review manually; the matched value is intentionally not shown.",
                        line_no,
                    ))
                    break

    unique = {(f.rule_id, f.path, f.line): f for f in findings}
    ordered = sorted(
        unique.values(),
        key=lambda f: ({"high": 0, "medium": 1, "low": 2}[f.severity], f.path, f.rule_id, f.line or 0),
    )
    return ScanResult(str(root), len(files), ordered)
