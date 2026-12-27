# Protected GitLab gate

This example runs in a separate AppSec control project on a dedicated Linux runner. The target project supplies only a snapshot for scanning. Its CI files, policy files and scripts have no role in the gate.

## Reproduce locally

From the workspace root, use an isolated Python 3.12 environment with this project installed and the checksum-verified Gitleaks 8.30.1 executable at `.tools/gitleaks`. The commands below use the environment from the root quickstart. For a new environment, install the project with `uv pip install .` inside the environment and substitute its interpreter.

Run each command separately because the last two intentionally return nonzero.

```sh
.venv/bin/python -I examples/gitlab-ci/demo.py clean
.venv/bin/python -I examples/gitlab-ci/demo.py active
.venv/bin/python -I examples/gitlab-ci/demo.py error
```

| Case | Expected exit | Result |
|---|---|---|
| clean | 0 | Empty report |
| active | 1 | One synthetic finding in probe.txt |
| error | 2 | Scanner rejects a root ignore file |

The demo generates an ephemeral key, empty registry and read-only synthetic snapshot under `.tools`. It runs the single shell block from [the job definition](.gitlab-ci.yml) with a temporary working directory and the trusted project root as `CI_PROJECT_DIR`. It checks the captured output for disclosure before printing sanitized JSON and removes the temporary tree. Exit 3 indicates a local harness failure. The harness checks shell behavior only. It does not exercise GitLab scheduling, artifact access, protected variables or merge enforcement.

## Production setup

1. Install the job definition in a protected AppSec repository containing the reviewed wrapper scripts and configs. Restrict pipeline edits, runner use and variable overrides to trusted administrators. Use fresh, isolated job workspaces without inherited caches, artifacts, shell tracing or contributor-controlled hooks. The runner tag alone grants no assurance.
2. Provision absolute paths `APPSEC_PYTHON` and `APPSEC_GITLEAKS` to the isolated installed release and verified binary. Mount an independently reviewed, immutable registry release at `APPSEC_REGISTRY`. Use a private `TMPDIR` outside the snapshot. Leave `APPSEC_PROFILE` unset for the default rules. The demo selects `custom`, which detects only its synthetic probe and is unsuitable for production.
3. Inject `GITLEAKS_EXCEPTION_HMAC_KEY` and `GITLEAKS_EXCEPTION_HMAC_KEY_ID` through protected runner secrets. Mask the key and restrict access to the control job. The key must contain canonical standard base64 encoding of 32 random bytes. Never put it in repository files, command arguments or logs.
4. Have the trusted orchestrator authenticate the target project and commit, prepare its immutable read-only snapshot at `TARGET_SNAPSHOT`, and bind it to `TARGET_PROJECT_ID`, `TARGET_PROJECT_NAME`, `TARGET_ENVIRONMENT`, `TARGET_PRODUCT_TYPE` and `TARGET_PRODUCT`. Obtain these from verified metadata and protected mappings. The control project's own project ID identifies a different repository. Reject contributor-supplied paths, variables and forwarded pipeline overrides.
5. Require a successful gate for the exact target project and commit before merge. Invalidate stale results on every update. Block missing, skipped, canceled or failed gates. The shell passes through the wrapper status directly. Only `gate.json` is listed for artifact collection. Limit artifact readers because paths and approval details may be sensitive. Destroy the job workspace even after interruption or cleanup errors.

Verify the protected runner, authenticated target binding, status propagation, artifact restrictions and mandatory merge checks in the enterprise GitLab deployment before rollout.
