# Testing srx

Use the toolchain pinned in `rust-toolchain.toml`. A fresh checkout starts with
`cargo xtask check`: Rust/srx formatting and locked compilation. It does not edit
sources or locks and needs neither root privileges nor a VM. `cargo xtask fmt`
formats maintained sources explicitly.

`cargo xtask test --suite portable` covers the language, CLI, diagnostics, public
bindings, profiles, usability, formatter, LSP and harness contract. Native engine
tests use `cargo test --locked -p syrox-engine --lib`; local IPC/namespace tests need
an environment that permits their kernel operations. Restricted sandboxes cannot
substitute for the native VM lane. The compiler and typed YAML/TOML regression
suites cover invalid syntax/types, defaults, external keys, partial patches,
immutable documents, comments and authenticated text assets.

The [editor compatibility checks](editor-compatibility.md#rerun-the-checks)
use the same fixture as the portable stdio test but run it through the real
integrations. Release verification requires the separate `--hosts` run.

Prepare the VM using the existing explicit `cargo test -p syrox --test vm --
--prepare ...` arguments from the CI workflow and VM harness help. Then use
`cargo xtask test --suite native` or `--suite acceptance`. These use the pinned
Linux kernel, explicit userspace image/runtime/firmware hashes and authenticated
CLI/worker candidates. KVM is required; do not treat unavailable KVM as a passing run.
CI runs native and minimum-environment suites for relevant changes and weekly.

Both acceptance lanes also exercise the runnable blocks of
[Install Syrox](install.md) and [First ten minutes](first-ten-minutes.md).
The VM starts without an installed CLI and uses the unsigned candidate from
that run. CI compares the installed CLI and worker with the checked payload,
then builds and runs Hello, checks nginx over HTTP, stops it and uninstalls the
CLI. Logs are retained as `onboarding.log`. GitHub attestations are checked
separately by the release workflow; a candidate test is not release evidence.

Acceptance also runs a system Services credential qualification in the
disposable guest. Rebuild the pinned guest image if it predates the `polkitd`
fixture dependency. The root test grants only its two units to the delegated
`syrox` account, then uses the candidate CLI as that account. It checks that the
reader receives the binary credential read-only, a sibling unit with the same
UID cannot open it, and an apply with a missing grant leaves both running
invocations and the recorded selection unchanged. It checks the fixture's
plans, locks, Store, retained state, units and command streams for the synthetic
value. The unit journal is checked in memory, not exported; the value-free
result is recorded in `services-credentials.log` and `report.json`.

Only explicitly whitelisted prose changes skip VM builds. The README and
onboarding pages run the acceptance lanes even for prose-only changes. Unknown
paths, code, std, contracts, dependencies, lock files and workflows run the
full lane. Daily Cargo audits run independently. The required `verify` aggregate
waits for dependency, workflow, portable and VM checks, including merge groups.
The old `success` context is transitional until GitHub required rules use `verify`.

Use `cargo xtask security audit`, `cargo xtask security exceptions`, and
`cargo xtask security workflows` for dependency, expiry and workflow policy checks.
The workflow linter requires authenticated actionlint and ShellCheck on PATH.
Security failures and analysis failures block integration. Fuzz campaigns complement
regressions and do not establish that an input parser is free of vulnerabilities.
