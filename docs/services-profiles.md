# Installation profiles

Projects and scripts using the former `Os` type or `srx os` commands must follow
the [Services migration](migrations/services.md). Existing profile locations and
installation identities remain valid.

Configure a named installation once, then select it with `--profile`:

```sh
srx project lock .
srx services init .#os --name web --user --config ./build.toml
srx services apply --profile web
srx services status --profile web
srx services logs nginx --profile web --follow
srx services stop --profile web
```

`init` writes configuration and initializes installation metadata. It does not
build packages, create a Store, publish units, or start services. Its JSON report
explicitly says `applied: false` and `manager_verified: false`. User scope is the
default. System scope requires `--system --units PATH` and the existing delegated
non-root execution identity; changing credentials with sudo is unsupported.

Profiles are schema-versioned JSON files at
`$XDG_CONFIG_HOME/syrox/os/NAME.json` (default `~/.config/syrox/os/NAME.json`). The
file must be owned mode 0600 and its containing directory owned mode 0700.
Existing profiles are never overwritten by `init`. Symlink traversal, unknown
fields, credential changes and overlapping installation/Store/units/work paths
are rejected. Existing unit directories may be mode 0755.

Installation and work directories default to
`$XDG_STATE_HOME/syrox/os/NAME/{installation,work}` (default
`~/.local/state/syrox/os/NAME/`). The Store comes from the normal user
configuration. Units default to `$XDG_CONFIG_HOME/systemd/user`. `init` accepts
`--installation`, `--cwd`, `--store`, `--units`, `--config` and
`--systemd-user-bus` overrides. Paths are recorded as absolute paths. Apply checks
the chosen manager's actual `UnitPath` before package realization and again
before unit publication. A temporary XDG configuration directory is not
automatically added to an already running manager's search path.

Every profile is bound to the installation's generated identity. Moving aside
the installation and creating a new installation at the same path does not
retarget the profile. Apply compares both the previously selected generation and
operation under the installation execution lock. A concurrent selection causes
an error, preserving retained candidates and evidence.

After editing `main.srx`, ordinary profile apply refreshes only that root file's
lock entry. Existing dependency, asset and standard-library pins must still
match. It executes the same checked snapshot used to update the lock.
`--locked` disables this refresh; `--offline` prevents acquisition while realizing
packages. Updating dependencies remains an explicit `srx project lock .` action.

Additional operations:

```sh
srx services status --profile web --recorded --json
srx services list --profile web --json
srx services rollback RETAINED_PIN --profile web
srx services recover --profile web
srx services recover OPERATION --profile web --new-boot
srx services recover OPERATION --profile web --manager-changed
```

Default status combines journal evidence with bounded live unit observations and
returns a nonzero exit code on unavailable or mismatched observations. It does
not assert application readiness or an atomic system-wide snapshot. `--recorded`
reads journal evidence without connecting to the manager. Existing commands with
explicit installation, Store, credentials and manager flags remain available.

Stop selects a retained empty generation through the normal coordinator. It
revokes recorded start authority and stops only the recorded invocation. It does
not evaluate project source, discard retained generations or delete service
data. Pending effects require recovery before another apply, rollback or stop.
Stopping one service independently is not part of this interface.

Logs require the optional host program `journalctl`. Arguments are passed
directly, without a shell, and constrain unit, UID, boot and recorded invocation
for application and manager records. `--follow` follows those recorded
invocations; rerun it after a new apply to follow new invocations. Cancelling the
reader does not stop the service. Journal permissions remain enforced by the
host.

## Host credentials for system Services

Declare a name with `Service.secrets`, then use
`std::CommandArgument::SecretFile("token")` in the arguments or environment of
the command selected by a `ServiceProcess`. The argument or environment entry
contains the **path**, not the value. A command can also open `token` under
`$CREDENTIALS_DIRECTORY` inside the service sandbox after requesting the name
through `SecretFile`. Only names used by that process's command are delivered.
Commands that use a credential cannot be exported as public commands or run as
configuration validators.

Planning and builds do not look up the source. This provider requires a system
manager profile and the existing delegated non-root execution identity. Before
changing any running unit, apply checks for an administrator-provisioned file
at `/etc/syrox/credentials/<unit>.service/<name>`. If a grant is missing or
inadmissible, the preflight diagnostic identifies the expected path and the
running generation is left alone.

All path components must be root-owned, without group or other write access,
and usable by the delegated identity for traversal. A per-unit directory can
use mode `0711`. The source must be a root-owned, singly linked, regular
mode-`0400` file; symbolic links are refused. Files contain raw bytes, with no
text or newline conversion: 1 byte to 64 KiB each, up to 512 KiB in
total per unit. Systemd loads each grant with `LoadCredential=` into the unit's
private credential directory; the launcher passes only those files into the
payload's sandbox. The unit file and observations contain source **paths**
only. The administrator's original file is plaintext; `srx` does not persist
another plaintext copy or pass the value to builds.

Treat a provisioned file as immutable while its reference is in use, including
across automatic restarts and apply recovery. This first provider does not pin
the file's version, monitor replacements, or restore past bytes on rollback.
To select a different value explicitly, provision a new name and change the
command's reference. Encrypted providers and automatic rotation are separate
work. This host provider applies only to system-manager Services. Managed
Shell has an explicit opt-in for private secret files. See the
[Shell contract and migration](migrations/services.md#managed-shell-secret-files).


## Linux requirements and qualification

Readiness depends on the requested operation:

| Operation | Requirements |
| --- | --- |
| Check, format, plan, recorded status | No manager or build toolchain |
| Import a local verified runtime bundle | Compatible target, verified runtime closure, writable Store |
| Run a selected command | Compatible kernel/architecture and retained runtime closure |
| Apply services | Selected systemd manager, required D-Bus interfaces, real unit search directory and execution authority |
| Build from source | The selected profile's compiler/tools, source permissions and isolation capabilities |

Build settings belong in the configuration supplied to `init --config`.
For local verified bundles, choose an [artifact policy](artifacts.md); importing
runtime outputs does not require a host compiler.

Service supervision uses the engine's versioned host interface contract.
Systemd 250 is the upstream supervision baseline and 254 the managed baseline;
actual required D-Bus signatures/properties determine compatibility, allowing
compatible backports. System Services with credentials additionally require the
`service-credentials` properties in the interface contract. Source-build
isolation additionally checks Landlock ABI 6, namespaces, cgroups and the
required descriptor/process APIs. `srx host inspect`
reports capabilities; it does not certify every later operation.

The catalog's Debian and Ubuntu 24.04 qualification VMs use an authenticated
Linux 6.12.109 kernel and explicitly provisioned tooling. They are not evidence
that every stock distribution kernel is sufficient. Existing GNU/musl bundles
and evidence remain bound to their exact release snapshot. ARM64 packages and
non-systemd service managers are not qualified. A user profile does not enable
linger, boot startup or login persistence implicitly.
