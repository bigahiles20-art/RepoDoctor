# RepoDoctor

**Local-first repository health checks. Read-only by design.**

RepoDoctor is a lightweight command-line tool that audits software repositories for maintainability and delivery hygiene. It checks project metadata, documentation, tests, CI configuration, large files, local environment files, and common secret-like patterns. Reports are available as terminal text, JSON, or SARIF 2.1.0.

Unlike tools that require a hosted service, RepoDoctor runs locally, makes no network requests, does not execute project code, and never modifies the inspected repository.

## Why RepoDoctor?

Before a repository is handed to another developer, published, or included in a production workflow, teams need a quick and repeatable way to find basic delivery gaps. RepoDoctor turns common review questions into deterministic checks with stable rule IDs and machine-readable output.

## Requirements

- Python 3.11+
- Runtime uses only the Python standard library.

## Install

~~~bash
python -m pip install .
~~~

For development:

~~~bash
python -m pip install -e .
python -m unittest discover -s tests -v
~~~

## Usage

~~~bash
repodoctor .
repodoctor . --format json --output report.json
repodoctor . --format sarif --output repodoctor.sarif
repodoctor . --fail-on medium
~~~

RepoDoctor returns:
- **0** when no finding reaches the selected failure threshold.
- **1** when at least one finding reaches the threshold.
- **2** for invalid arguments or scan errors.

## Configuration

RepoDoctor automatically reads **.repodoctor.toml** from the target repository root. You can also provide a file explicitly:

~~~bash
repodoctor ./my-project --config ./policy.toml
~~~

Example:

~~~toml
[scan]
exclude = ["generated/**", "artifacts/**", "vendor/**"]
max_files = 20000
max_file_bytes = 2097152
large_file_mb = 10

[rules]
disable = ["RD.GIT.NO_GITIGNORE"]
~~~

Supported settings:

| Setting | Meaning | Default |
|---|---|---:|
| scan.exclude | Glob patterns excluded from scanning | [] |
| scan.max_files | Maximum files inspected (1–100,000) | 20000 |
| scan.max_file_bytes | Maximum text-file size inspected (1–20 MiB) | 2097152 |
| scan.large_file_mb | Large-file warning threshold (1–1,024 MiB) | 10 |
| rules.disable | Exact rule IDs to disable | [] |

Unknown sections, settings, and rule IDs are rejected with an actionable error instead of being silently ignored. A file-count limit is reported so truncated scans remain visible.

The command-line --large-file-mb option overrides the configuration value.

## Checks in v0.2

- Recognized project manifests for Python, Node.js, Rust, Go, Java, PHP, and Ruby.
- README and license presence.
- Test directory and GitHub Actions workflow presence.
- .gitignore presence.
- Local .env files in the working tree.
- Oversized files.
- Heuristic patterns for common exposed secrets and private-key headers.
- Configurable path exclusions, rule disabling, and scan limits.

Every finding includes a stable rule ID, severity, path, and (where applicable) line number.

## Safety and scope

RepoDoctor is read-only. It does not follow directory symlinks, inspect files inside .git, traverse common virtual environments or dependency caches, execute scripts, or make network requests. It limits the number and size of files it inspects.

Secret detection is heuristic and can produce false positives and false negatives. The presence of an .env file is a review signal; RepoDoctor does not inspect Git's index to determine whether that file is committed. A clean report does **not** prove that a repository is secure. Use dedicated secret scanners, dependency vulnerability scanners, SAST, and code review for production security assurance.

## Roadmap

- [ ] Lockfile and dependency-manifest consistency checks
- [ ] Language-aware project checks
- [ ] Git-tracked secret detection with safe Git metadata handling
- [ ] SARIF rule descriptions and help URIs
- [ ] Reusable GitHub Action

## License

MIT. See LICENSE.
