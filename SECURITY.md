# Security model

## Reporting a vulnerability

Please use the repository’s private vulnerability reporting option if available. Otherwise, contact a maintainer privately through a verified channel listed on their profile. If no private channel is available, open a public issue requesting a secure contact method without disclosing the vulnerability.

Include affected versions, the security boundary involved and a minimal synthetic reproducer. Never attach actual findings, keys, raw logs, production snapshots or private registry data.

## Trust boundaries

The checkout is hostile input. The protected invoking service owns repository identity, checkout selection, scope, configuration, key retrieval, policy release and gate status. The scan worker reads a fresh immutable snapshot, with no repository code execution or shared account with contributor jobs. The registry is an AppSec-owned artifact. Use approved review, immutable releases and protected mounts, with logs of policy releases and approval changes. A Boolean in a repository file provides no authorization.

| Threat | Control |
|---|---|
| Malicious contributor or untrusted process input | Invoke the verified binary directly, use a trusted profile and empty ignore file, disable inline ignore directives, and reject any root ignore file. Do not inherit Gitleaks config variables or the HMAC key in its environment. |
| Unauthorized approval or registry tampering | AppSec owns the registry and review workflow. Offline and candidate inputs are restricted to trusted operators. Findings and regular job artifacts cannot grant approval. |
| Identity spoofing, scope manipulation or cross-project suppression | Protected GitLab metadata binds project ID, scan target and scope. All exceptions require an exact positive repository ID. Validate all scope input and the file's declared scope. |
| Path traversal, symlink escape or policy substitution | Accept canonical Linux relative policy paths. Use no-follow descriptor-relative opens in the registry. The scan target must remain read-only to contributors during execution. |
| Malicious YAML and conflicting exception definitions | Parse safe YAML with strict type and field checks, duplicate rejection and bounded input. Reject ambiguity across all loaded files. |
| Manipulated report, scanner failure or exit-code manipulation | Consume a private machine report, verify schema and handshake with the scanner status, fail closed on malformed or incomplete input, and propagate the gate exit code directly. |
| Secret or key disclosure through logs, artifacts or candidates | Structured allowlist, fixed error codes, secret-bearing metadata guard, private diagnostics and raw report storage, no plaintext arguments, no raw artifact upload and no keys in scanner children. |
| Key and raw-finding custody | Retrieve keys through protected secrets storage, control runner access, restrict core dumps and process inspection, and clean private workspaces at job teardown. |

Residual risks include a compromised control plane, registry signer, runner or scanner supply chain, process memory and abrupt termination, resource exhaustion, metadata viewers correlating paths and approval details, and limitations of the pinned scanner's detection rules. Snapshot mode does not inspect historical commits or archive members. A trusted AppSec configuration can change detection coverage and belongs under review. Protect offline processing from report substitution. A live GitLab installation must validate authenticated target binding, mandatory merge enforcement and runner isolation before roll-out.

## Runner storage and validation

Mount the registry and checkout as disjoint directory trees. Live mode rejects overlap in either direction. Use a protected temporary directory outside the checkout. The scanner resolves the temporary parent before allocating private directories and refuses a parent inside the checkout. Each capture uses a directory with mode 0700 and files with mode 0600 or stricter. Cleanup runs on success, scanner errors and timeouts. A cleanup failure fails the gate and requires the runner to destroy the job workspace. Do not rely on path comparisons to detect bind mount aliases or on application cleanup after a forced process termination.

Policy collection tags must match their YAML node types. Identifiers and approvers must contain non-whitespace text. Pipeline references must be absolute HTTP or HTTPS URLs without embedded credentials. The wrapper does not fetch them or verify that they refer to an authorized project. AppSec must review the destination. Approval timestamps support up to six fractional digits to preserve the exact boundary.

The report parser checks Unicode validity across all finding identities before selection. The gate checks emitted repository IDs and textual metadata against observed secrets and configured key material. Arbitrary scanner fields, including Match and commit context, are excluded. Only use non-sensitive text for command arguments, including candidate reasons and references. Even rejected arguments may be visible in process listings or shell history.
