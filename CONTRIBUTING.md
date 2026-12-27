# Contributing to ScopeGate

Start with [the quickstart](README.md#quickstart) and read [the security model](SECURITY.md). Use a Linux x86-64 environment and the pinned Gitleaks release for integration tests. Run the following in the activated environment at the project root.

```bash
python -I scripts/install_scanner.py
python -I -m pytest -q --tb=no -rs
uv pip install build twine
python -m build
python -m twine check --strict dist/*
```

Use only synthetic snapshots, generated credentials and disposable reports. Keep protected inputs out of Git, issues, terminal logs and screenshots. Read the [private reporting instructions](SECURITY.md#reporting-a-vulnerability) before sharing a suspected vulnerability.

Submit a focused change with a regression test and describe the expected gate result. Include the test environment, commands run and any skipped checks. Update user-facing docs when a CLI, schema, trust assumption or exit code changes. Avoid relaxing an approval requirement, swallowing scanner warnings or broadly excluding test files to pass a scan.

For scanner upgrades, review the upstream release, verify the archive checksum independently and update the scanner version and installer digest together. Recheck the live scanner's output, diagnostics, flags and exit codes against the integration tests.
