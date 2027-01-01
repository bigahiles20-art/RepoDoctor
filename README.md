# RepoDoctor

**A local-first, read-only health check for software repositories.**

RepoDoctor inspects a project and produces an actionable report about repository hygiene, project metadata, tests, CI, dependency manifests, oversized files, and common accidental-secret patterns. It does not modify files, install dependencies, execute project code, or send data over the network.

> Early release: a deterministic repository hygiene checker, not a full security scanner or a substitute for language-specific tooling.

## Requirements

- Python 3.11+
- No runtime dependencies

## Install

```bash
python -m pip install .
```

For development, use an environment with setuptools available:

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
```

## Usage

```bash
repodoctor .
repodoctor ./my-project --format json --output report.json
repodoctor . --format sarif --output repodoctor.sarif
repodoctor . --fail-on high
```

Without installation:

```bash
python -m repodoctor .
```

## Checks in v0.1

- Project manifests for Python, Node.js, Rust, Go, Java, PHP, and Ruby.
- README and license presence.
- Test directory and GitHub Actions workflow presence.
- `.gitignore` and local `.env` files.
- Large files (default threshold: 10 MiB).
- Heuristic patterns for common exposed secrets and private keys.

RepoDoctor reports paths and rule identifiers, never matched secret values.

## Output formats

- `text`: terminal-friendly report.
- `json`: machine-readable report.
- `sarif`: SARIF 2.1.0 for compatible code-scanning workflows.

Exit codes: `0` no finding met the selected failure threshold, `1` threshold met, `2` invalid arguments or scan error.

## Safety and scope

RepoDoctor is read-only. It does not follow directory symlinks, inspect files inside `.git`, traverse common virtual environments or dependency caches, execute scripts, or make network requests. It limits file size and scan count.

Secret detection is heuristic and can produce false positives and false negatives. A clean report does **not** prove that a repository is secure. Use dedicated secret scanners, dependency vulnerability scanners, SAST, and code review for production security assurance.

## License

MIT. See [LICENSE](LICENSE).
