from __future__ import annotations

import fnmatch
import os
import re
import tomllib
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
        r"(?i)\\b(?:api[_-]?key|secret|access[_-]?token|auth[_-]?token|password)"
        r"\\b\\s*[:=]\\s*['\\"]?[A-Za-z0-9_./+=-]{16,}"
    )),
    ("RD.SECRET.PRIVATE_KEY", re.compile(
        r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    )),
]
ENV_NAME = re.compile(r"^\\.env(?:\\..+)?$")
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 20_000
KNOWN_RULES = {
    "RD.PROJECT.NO_MANIFEST", "RD.PROJECT.MANIFEST",
    "RD.DOCS.NO_README", "RD.LEGAL.NO_LICENSE", "RD.GIT.NO_GITIGNORE",
    "RD.QUALITY.NO_TESTS", "RD.CI.NO_WORKFLOW",
    "RD.SECRET.ENV_FILE", "RD.SECRET.ASSIGNMENT", "RD.SECRET.PRIVATE_KEY",
    "RD.REPO.LARGE_FILE", "RD.LIMIT.FILE_COUNT",
}


@dataclass(frozen=True)
class ScanConfig:
    exclude: tuple[str, ...] = ()
    disabled_rules: frozenset[str] = frozenset()
    max_files: int = MAX_FILES
    max_file_bytes: int = MAX_FILE_BYTES
    large_file_mb: int = 10
    config_file: str | None = None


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
    scan_limit_reached: bool = False
    config_file: str | None = None

    def to_dict(self) -> dict:
        return {
            "tool": "RepoDoctor",
            "version": "0.2.0",
            "root": self.root,
            "files_scanned": self.files_scanned,
            "scan_limit_reached": self.scan_limit_reached,
            "config_file": self.config_file,
            "summary": {
                level: sum(1 for f in self.findings if f.severity == level)
                for level in ("high", "medium", "low")
            },
            "findings": [f.to_dict() for f in self.findings],
        }


def _matches_exclude(relative_path: str, patterns: tuple[str, ...]) -> bool:
    for pattern in patterns:
        normalized = pattern.strip().replace("\\\\", "/").rstrip("/")
        if not normalized:
            continue
        if fnmatch.fnmatchcase(relative_path, normalized):
            return True
        # A trailing /** also excludes the directory itself, allowing os.walk to prune it.
        if normalized.endswith("/**"):
            base = normalized[:-3].rstrip("/")
            if relative_path == base or relative_path.startswith(base + "/"):
                return True
    return False


def load_config(root: Path, config_path: str | Path | None = None) -> ScanConfig:
    candidate = Path(config_path).expanduser() if config_path else root / ".repodoctor.toml"
    if not candidate.is_absolute():
        candidate = candidate.resolve()
    if not candidate.exists():
        if config_path is not None:
            raise ValueError(f"Config file does not exist: {candidate}")
        return ScanConfig()

    try:
        data = tomllib.loads(candidate.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise ValueError(f"Cannot read config file {candidate}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError("Config root must be a TOML table.")
    unknown_sections = set(data) - {"scan", "rules"}
    if unknown_sections:
        raise ValueError("Unknown config section(s): " + ", ".join(sorted(unknown_sections)))

    scan = data.get("scan", {})
    rules = data.get("rules", {})
    if not isinstance(scan, dict) or not isinstance(rules, dict):
        raise ValueError("The [scan] and [rules] sections must be TOML tables.")
    unknown_scan = set(scan) - {"exclude", "max_files", "max_file_bytes", "large_file_mb"}
    unknown_rules = set(rules) - {"disable"}
    if unknown_scan or unknown_rules:
        parts = []
        if unknown_scan:
            parts.append("unknown [scan] key(s): " + ", ".join(sorted(unknown_scan)))
        if unknown_rules:
            parts.append("unknown [rules] key(s): " + ", ".join(sorted(unknown_rules)))
        raise ValueError("; ".join(parts))

    exclude = scan.get("exclude", [])
    disabled = rules.get("disable", [])
    if not isinstance(exclude, list) or not all(isinstance(x, str) and x.strip() for x in exclude):
        raise ValueError("[scan].exclude must be an array of non-empty strings.")
    if not isinstance(disabled, list) or not all(isinstance(x, str) for x in disabled):
        raise ValueError("[rules].disable must be an array of rule IDs.")
    unknown_rules = set(disabled) - KNOWN_RULES
    if unknown_rules:
        raise ValueError("Unknown rule ID(s): " + ", ".join(sorted(unknown_rules)))

    max_files = scan.get("max_files", MAX_FILES)
    max_file_bytes = scan.get("max_file_bytes", MAX_FILE_BYTES)
    large_file_mb = scan.get("large_file_mb", 10)
    for name, value, minimum, maximum in (
        ("max_files", max_files, 1, 100_000),
        ("max_file_bytes", max_file_bytes, 1, 20 * 1024 * 1024),
        ("large_file_mb", large_file_mb, 1, 1024),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
            raise ValueError(f"[scan].{name} must be an integer from {minimum} to {maximum}.")

    return ScanConfig(
        exclude=tuple(exclude),
        disabled_rules=frozenset(disabled),
        max_files=max_files,
        max_file_bytes=max_file_bytes,
        large_file_mb=large_file_mb,
        config_file=str(candidate),
    )


def collect_files(root: Path, config: ScanConfig) -> tuple[list[Path], bool]:
    files: list[Path] = []
    limit_reached = False
    for current, dirs, names in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirs[:] = sorted(
            directory for directory in dirs
            if directory not in SKIP_DIRS
            and not (current_path / directory).is_symlink()
            and not _matches_exclude(
                (current_path / directory).relative_to(root).as_posix(), config.exclude
            )
        )
        for name in sorted(names):
            path = current_path / name
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(root).as_posix()
            if _matches_exclude(relative, config.exclude):
                continue
            if len(files) >= config.max_files:
                limit_reached = True
                break
            files.append(path)
        if limit_reached:
            break
    return files, limit_reached


def scan_repository(
    target: str | Path,
    large_file_mb: int | None = None,
    config_path: str | Path | None = None,
) -> ScanResult:
    root = Path(target).expanduser().resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Target is not a directory: {target}")

    config = load_config(root, config_path)
    if large_file_mb is not None:
        if isinstance(large_file_mb, bool) or large_file_mb < 1:
            raise ValueError("large_file_mb must be at least 1.")
        config = ScanConfig(
            exclude=config.exclude,
            disabled_rules=config.disabled_rules,
            max_files=config.max_files,
            max_file_bytes=config.max_file_bytes,
            large_file_mb=large_file_mb,
            config_file=config.config_file,
        )

    findings: list[Finding] = []
    files, limit_reached = collect_files(root, config)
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

    if not any(name.lower() == "readme.md" for name in names):
        findings.append(Finding(
            "RD.DOCS.NO_README", "medium", ".",
            "README.md is missing; users may not know how to install or run the project."
        ))
    if not any(name.lower() == "license" or name.lower().startswith("license.") for name in names):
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
        path.startswith("tests/") or path.startswith("test/") or
        Path(path).name.startswith("test_") for path in relative
    ):
        findings.append(Finding(
            "RD.QUALITY.NO_TESTS", "medium", ".",
            "No conventional test directory or test_*.py file was found."
        ))
    if not any(path.startswith(".github/workflows/") for path in relative):
        findings.append(Finding(
            "RD.CI.NO_WORKFLOW", "medium", ".",
            "No GitHub Actions workflow was found."
        ))
    if limit_reached:
        findings.append(Finding(
            "RD.LIMIT.FILE_COUNT", "low", ".",
            f"Scanning stopped after {config.max_files} files. Increase [scan].max_files or exclude generated directories."
        ))

    threshold = config.large_file_mb * 1024 * 1024
    for path in files:
        relative_path = path.relative_to(root).as_posix()
        if ENV_NAME.match(path.name) and path.name != ".env.example":
            findings.append(Finding(
                "RD.SECRET.ENV_FILE", "high", relative_path,
                "A local environment file is present in the working tree; verify it is not tracked."
            ))
        try:
            size = path.stat().st_size
            if size > threshold:
                findings.append(Finding(
                    "RD.REPO.LARGE_FILE", "low", relative_path,
                    f"File is {size / (1024 * 1024):.1f} MiB; consider Git LFS or external artifact storage."
                ))
            if size > config.max_file_bytes or path.suffix.lower() in {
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
                        rule_id, "high", relative_path,
                        "A line matches a common secret-like pattern. Review manually; the matched value is intentionally not shown.",
                        line_no,
                    ))
                    break

    findings = [finding for finding in findings if finding.rule_id not in config.disabled_rules]
    unique = {(f.rule_id, f.path, f.line): f for f in findings}
    ordered = sorted(
        unique.values(),
        key=lambda f: ({"high": 0, "medium": 1, "low": 2}[f.severity], f.path, f.rule_id, f.line or 0),
    )
    return ScanResult(
        str(root), len(files), ordered, limit_reached, config.config_file
    )
