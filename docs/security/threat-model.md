# Threat model

The trusted boundary contains the checked compiler/engine, authenticated std,
explicit project lock, worker admission policy and reviewed release workflow.
Actors include package authors, upstream publishers, project consumers, local
users, GitHub contributors, maintainers and compromised build/dependency services.

| Surface | Adversary input and mitigation | Remaining verification |
| --- | --- | --- |
| Language/configuration | Untrusted srx, YAML and TOML; bounded parsing/evaluation, typed fields, explicit defaults, immutable edits and authenticated text assets | Fuzzing supplements deterministic regression cases |
| Sources | Malicious archive, redirects, replaced upstream bytes; exact digests/signatures, bounded archive inventory and explicit origin grants | Pins prove bytes, not benign behavior |
| Worker and host | Arbitrary build programs; typed paths, selected inputs, confinement, descriptor admission, deadlines and cancellation | Full Linux kernel/VM lanes qualify isolation; host interface observation is not permission proof |
| Store and transport | Corrupt blobs, bundles and receipts; content addressing, verified imports, authenticated closure and offline execution checks | Existing cached bytes require explicit operator withdrawal/removal |
| Configuration | Unknown external fields; typed edits preserve comments and use explicit file writes | No secret interpolation into public configuration |
| Services credentials | Untrusted names cannot select arbitrary host paths. Root grants each name to one systemd unit; apply checks ownership, type and size before unit effects. Names and paths, never values, enter plans and activation evidence. The launcher hands only the selected files to the isolated payload. | Qualify on a real system manager. The administrator is trusted to keep grants stable; rollback does not restore previous bytes. |
| CI and release | Malicious PR, artifact substitution or token theft; read-only build jobs, exact source revision, verified artifacts, final OIDC publication, byte-bound SBOM/provenance | Independent human review remains a gap with one write maintainer |
| Recovery | Compromised account, signing workflow or release; MFA, no bypass, revoke credentials, preserve evidence, publish advisory and verify replacement bytes | Automation cannot revoke bytes already installed or cached by users |

Service credentials are runtime inputs, not build inputs. SRX does not
persist their values in the Store, locks, plans, logs, journals or evidence.
The host-directory provider assumes a trusted administrator and delegated host
account. A privileged host observer, another process with access to that
account outside the sandbox, and the authorized application itself are not
made untrusted by this mechanism. The application must not log or publish
credentials it reads. The administrator remains responsible for protecting the
source directory and host swap, dumps and backups.

K3s examples prepare packages and configuration. They do not provision machines,
start privileged clusters or promise RKE2 compatibility. The runtime ryro-bot is
outside this change; an updater App only opens normal catalog PRs.
