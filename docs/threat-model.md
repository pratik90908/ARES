# Threat model

## Assets and boundaries

ARES protects the operator host, credentials, engagement scope, evidence integrity, and agent context. Agent requests, workflow files, scanned content, DNS/HTTP responses, scanner output, binaries, container images, SSH hosts, and report consumers cross trust boundaries.

## Principal threats and controls

| Threat | Current control | Residual risk |
|---|---|---|
| Command injection | Closed typed inputs, adapter-owned direct argv, no shell | A vulnerable external tool may interpret a value as an option |
| Scope/redirect escape | Canonical scope check during planning and immediately before launch; discovered output is rechecked | Tools that make their own redirects need adapter-specific network controls |
| DNS rebinding | IP answers must be revalidated before downstream use | A tool resolving internally can race unless sandbox networking is used |
| Path traversal/symlinks | Internal storage root, generated content hashes, isolated run directories, atomic rename | Local users with write access may race platform filesystem behavior |
| Malicious output/prompt injection | Raw output is evidence only; parsers use closed records; capsules are bounded and redacted | Semantic strings may still contain adversarial prose and require tagging in later adapters |
| Secret leakage | Raw evidence is not returned by operations; compact errors are redacted | Original evidence can contain secrets and currently relies on local file permissions |
| Evidence tampering | SHA-256 addresses and hashes in receipts | No signing or external timestamping in MVP |
| Dependency substitution | No automatic install; health/version receipts | PATH can still select a malicious local binary |
| Compromised images/SSH | Backends are not enabled in the initial slice | Future runners must pin digests and host keys |
| Host compromise by tools | Timeout, cancellation, isolated working directory, environment allowlist | Local processes are not a security sandbox; Docker isolation remains roadmap work |
| Untrusted workflows | Planned strict schema and DAG validation | Workflow execution is not enabled in the initial slice |

Destructive risk is denied by the supplied policies. Authorization and the correctness of the scope manifest remain operator responsibilities.
