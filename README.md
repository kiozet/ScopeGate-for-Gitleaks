# ScopeGate for Gitleaks

ScopeGate lets AppSec approve a specific Gitleaks finding until a deadline. A changed credential, file path, rule or project stays visible. The CLI emits a sanitized JSON decision for CI and keeps the raw finding out of the exception registry.

## Quickstart

From the source checkout on Linux x86-64 with [uv](https://docs.astral.sh/uv/), run the synthetic offline demo. No scanner, account or production keys are required.

```bash
umask 077
uv venv --python 3.12 .venv
source .venv/bin/activate
uv pip install -e '.[dev]'
python -I tests/fixtures/offline_demo.py
```

**Exit 1 is expected.** One approval matches. Three findings still need attention. An excerpt of the JSON result follows.

```json
{
  "status": "findings",
  "repository": {"id": 42},
  "summary": {
    "total_findings": 4,
    "active_count": 3,
    "suppressed_count": 1,
    "expired_policy_count": 1
  }
}
```

| Exit | Gate result |
|---|---|
| 0 | No active findings |
| 1 | At least one active finding |
| 2 | Invalid input, configuration, policy or scan failure |

## When to use ScopeGate

| Need | Approach |
|---|---|
| Tune detection rules, use a baseline or ignore individual findings | Native Gitleaks configuration and ignore mechanisms |
| Require a project-specific approval, reviewer, justification and expiry | ScopeGate with a protected registry |
| Investigate commit history | Use Gitleaks directly. ScopeGate live scans cover a directory snapshot only. |

ScopeGate still relies on Gitleaks for detection. Its live command disables inline allow comments and rejects a root `.gitleaksignore`. The trusted scanner profile determines what the gate can see.

```mermaid
flowchart LR
    S[Immutable snapshot] --> G[Gitleaks dir]
    G --> R[Private JSON report]
    R --> M[ScopeGate matcher]
    C[Trusted project and scope] --> M
    P[Reviewed registry] --> M
    K[Protected HMAC key] --> M
    M --> D[Sanitized JSON and exit code]
    R --> Y[Inactive YAML candidate]
    Y --> A[AppSec review]
    A --> P
```

## Live scanner and tests

The distribution is `gitleaks-exceptions`. The install provides `scopegate-scan`, `scopegate-apply` and `scopegate-candidate`. Run these commands inside the activated environment to install Gitleaks 8.30.1 and run the full suite.

```bash
python -I scripts/install_scanner.py
.tools/gitleaks version
python -I -m pytest -q --tb=no -rs
```

The [installer](scripts/install_scanner.py) verifies the Linux x64 archive against its pinned SHA-256 before installing the executable and upstream license under `.tools`. Pass `--archive PATH` for a previously downloaded archive. The wrapper separately checks the scanner version at runtime. Check for skipped integration tests if the scanner is unavailable.

## Docker

Build for Linux x86-64. The build downloads dependencies and the verified scanner. The default command runs the same offline demo as an unprivileged user and returns 1 for the active findings.

```bash
docker build -t scopegate:local .
docker run --rm --network none --read-only --cap-drop ALL \
  --security-opt no-new-privileges --tmpfs /tmp:mode=1777 scopegate:local
docker run --rm --network none scopegate:local scopegate-scan --help
```

Override the command with any installed CLI. For live runs use `--binary /usr/local/bin/gitleaks --config-root /app/configs --profile default`. Mount the protected registry and snapshot separately as read-only directories readable by UID 65532. Supply keys through a protected runtime environment and provide a writable private temporary filesystem. Keep the bundled example registry out of production.

## Offline walkthrough

```bash
python -I tests/fixtures/offline_demo.py
```

Expect **exit 1**. The demo creates a private JSON fixture under `.tools`, derives a public test-only key in memory, invokes the offline CLI and removes the fixture. Only sanitized JSON reaches stdout. Its registry is [exceptions/](exceptions/). Never deploy this registry or reuse its deterministic inputs.

The example scans project 42 in staging, service, api. It exercises all four scopes. The demonstration approval expires on 2099-01-01 UTC.

| Registry file | Example result |
|---|---|
| `global.yaml` | The approval for project 99 cannot suppress project 42 |
| `staging/global-environment.yaml` | Pending review, still active |
| `staging/service/product-type.yaml` | Expired approval, still active |
| `staging/service/api/product.yaml` | Current matching approval, suppressed |

The summary should show four total, three active, one suppressed and one expired policy. To exercise a real scanner locally, run `python -I examples/gitlab-ci/demo.py clean`. The `active` and `error` variants demonstrate exits 1 and 2.

## Using the CLIs

Only a protected caller should supply the following inputs. Inject `GITLEAKS_EXCEPTION_HMAC_KEY` as canonical standard base64 for 32 random bytes and `GITLEAKS_EXCEPTION_HMAC_KEY_ID` as its identifier. Keep key values and raw findings out of arguments, logs, Git and artifacts. Set `REGISTRY` to a trusted release, `SNAPSHOT` to a separate immutable checkout and `REPORT` to a private, trusted Gitleaks JSON array for offline operations. Use absolute paths. Replace the example context below with the authenticated target project's metadata.

```bash
context=(--repository-id 42 --repository-name offline-example
         --environment staging --product-type service --product api)
```

For a live scan, use the default detection rules. The custom profile is exclusively for the synthetic probe.

```bash
scopegate-scan "${context[@]}" --registry "$REGISTRY" \
  --binary "$PWD/.tools/gitleaks" --config-root "$PWD/configs" \
  --profile default --checkout "$SNAPSHOT"
```

To process a protected raw report, each array item must supply nonempty string fields `RuleID`, `File` and `Secret`. The gate's sanitized output cannot serve as this input.

```bash
scopegate-apply "${context[@]}" --registry "$REGISTRY" --report "$REPORT"
```

To propose the first row in original report order, provide a non-sensitive reason and a Jira ID or absolute HTTP(S) pipeline URL. The command emits a product-scoped YAML document with `approved: false` on success (exit 0) or a sanitized JSON error (exit 2). Use `--exception-id` for a chosen ID or omit it for a UUID. Use `--pipeline-url` for a pipeline reference.

```bash
scopegate-candidate "${context[@]}" --report "$REPORT" \
  --index 0 --reason 'Reviewed synthetic fixture' --jira-id DEMO-5
```

AppSec must independently verify the reference, scope, justification and identity before merging into the appropriate repository block. Require an approver and quoted UTC approval and expiry timestamps. The approval window includes its start and excludes its end. Remove revoked records through protected review. For rotation, regenerate digests in custody and release the new key and registry together.

## Boundaries

The wrapper scans the current directory snapshot with decoding and archive expansion disabled. It cannot verify GitLab identity, commit binding, registry signatures or mandatory merge enforcement. Protect the runner, key delivery, artifacts and temporary storage. The 10 MiB report cap, 1 MiB per policy file and 64 KiB scanner diagnostic cap are validation limits. Use runner quotas and deadlines to bound resource consumption during capture.

See [Architecture](ARCHITECTURE.md) for exact matching and report contracts, [Security](SECURITY.md) for deployment controls and [GitLab integration](examples/gitlab-ci/README.md) for the protected job.

See [Contributing](CONTRIBUTING.md) to propose changes and [Changelog](CHANGELOG.md) for release notes.

## License

ScopeGate is available under the [Apache License 2.0](LICENSE). It is an independent project. The [Gitleaks scanner](https://github.com/gitleaks/gitleaks) is distributed under its own MIT license. The container includes that license at `/usr/local/share/licenses/gitleaks/LICENSE`.
