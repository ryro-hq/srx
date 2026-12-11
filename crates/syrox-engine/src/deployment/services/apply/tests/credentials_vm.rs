//! Real system-manager qualification. Only the disposable VM can provision
//! grants and manager delegation; the application under test always runs as syrox.
use super::*;
use crate::deployment::services::{LauncherIdentity, PreparedGeneration, credentials};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{
    FileExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _, chown,
};
use std::path::Path;
use std::process::{Command, Output};

const EVIDENCE: &str = "/evidence";
const UNITS: &str = "/run/systemd/system.attached";
const USER: &str = "syrox";
const ID: u32 = 1000;
const PREFIX: &str = "deployment::services::apply::preparation::credentials_vm";
const READER: &str = "probe/reader";
const NEIGHBOR: &str = "probe/sibling";
const SRX: &str = "/evidence/libtests/fixtures/srx";
const WORKER: &str = "/evidence/libtests/fixtures/syrox-worker";
const PROBE: &str = "/evidence/prepared-payloads/services-credential-probe";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cases {
    installation: String,
    working: String,
    missing: String,
    empty: String,
}

fn disposable_vm() {
    assert_eq!(
        std::env::var("SYROX_VM_SERVICE_CREDENTIALS").as_deref(),
        Ok("1"),
        "explicit VM gate only"
    );
    assert!(Path::new("/sources/Cargo.lock").is_file());
    assert_eq!(
        fs::read_to_string("/proc/1/comm").unwrap().trim(),
        "systemd"
    );
}

fn as_syrox(binary: &Path) -> Command {
    let mut command = Command::new("/usr/sbin/runuser");
    command.args(["-u", USER, "--"]).arg(binary);
    command
}

fn contains_marker(bytes: &[u8], marker: &[u8]) -> bool {
    assert!(!marker.is_empty());
    bytes
        .windows(marker.len())
        .any(|window| window == marker)
}

fn check_bytes(bytes: &[u8], secret: &[u8], surface: &str) {
    // The printable prefix also detects escaped or lossy output of the
    // binary test credential, without emitting the bytes when an audit fails.
    let marker = secret.split(|byte| *byte == 0).next().unwrap();
    assert!(
        !contains_marker(bytes, marker),
        "synthetic credential escaped into {surface}"
    );
}

#[test]
#[should_panic(expected = "synthetic credential escaped into journal")]
fn journal_audit_rejects_a_credential_in_a_binary_field() {
    let secret = b"synthetic-marker\0\xff\n";
    check_bytes(
        b"\xffprefix synthetic-marker\0\xff\n",
        secret,
        "journal",
    );
}

fn checked_output(command: &mut Command, secret: &[u8], step: &str) -> Output {
    let output = command.output().unwrap();
    check_bytes(&output.stdout, secret, step);
    check_bytes(&output.stderr, secret, step);
    output
}

fn success(output: Output, step: &str) -> Vec<u8> {
    // Callers that operate after provisioning first check both streams.
    assert!(
        output.status.success(),
        "{step}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn scan_directory(path: &Path, secret: &[u8], remaining: &mut u64) {
    for entry in fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            scan_directory(&entry.path(), secret, remaining);
        } else if kind.is_file() {
            let mut file = File::open(entry.path()).unwrap();
            let mut window = vec![0; 64 * 1024];
            let mut prefix = 0;
            loop {
                let count = file.read(&mut window[prefix..]).unwrap();
                if count == 0 {
                    break;
                }
                *remaining = remaining
                    .checked_sub(count as u64)
                    .expect("VM audit byte limit");
                let end = prefix + count;
                check_bytes(&window[..end], secret, "a retained fixture file");
                prefix = (secret.len() - 1).min(end);
                window.copy_within(end - prefix..end, 0);
            }
        }
    }
}

fn install_grant(unit: &SystemdUnitName, secret: &[u8]) {
    let grant = PathBuf::from(credentials::host_source(unit, "token"));
    let parent = grant.parent().unwrap();
    fs::create_dir_all(parent.parent().unwrap()).unwrap();
    fs::create_dir(parent).unwrap();
    fs::set_permissions(parent, fs::Permissions::from_mode(0o711)).unwrap();
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o400)
        .open(grant)
        .unwrap()
        .write_all(secret)
        .unwrap();
}

fn delegate(reader: &SystemdUnitName, neighbor: &SystemdUnitName, secret: &[u8]) {
    // This search path is normally unused in the pinned guest. Never change
    // permissions on an existing systemd search path.
    fs::create_dir(UNITS).unwrap();
    chown(UNITS, Some(ID), Some(ID)).unwrap();
    let rule = format!(
        r#"polkit.addRule(function(action, subject) {{
    if (subject.user !== "{USER}") return;
    if (action.id === "org.freedesktop.systemd1.reload-daemon") return polkit.Result.YES;
    if (action.id !== "org.freedesktop.systemd1.manage-units") return;
    var unit = action.lookup("unit");
    var verb = action.lookup("verb");
    if ((unit === "{}" || unit === "{}") &&
        (verb === "start" || verb === "stop" || verb === "ref")) return polkit.Result.YES;
}});
"#,
        reader.as_str(),
        neighbor.as_str(),
    );
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o644)
        .open("/etc/polkit-1/rules.d/49-syrox-credential-qualification.rules")
        .unwrap()
        .write_all(rule.as_bytes())
        .unwrap();
    for args in [
        &["restart", "polkit.service"][..],
        &["daemon-reload"][..],
    ] {
        success(
            checked_output(
                Command::new("/usr/bin/systemctl").args(args),
                secret,
                "manager setup",
            ),
            "manager setup",
        );
    }
}

fn apply_command(workspace: &Path, candidate: &str, expected: Option<&str>) -> Command {
    let mut command = as_syrox(Path::new(SRX));
    command
        .current_dir(workspace)
        .args([
            "services",
            "apply",
            candidate,
            "--installation",
        ])
        .arg(workspace.join("installation"))
        .arg("--store")
        .arg(workspace.join("store"))
        .arg("--cwd")
        .arg(workspace.join("cwd"))
        .args([
            "--units",
            UNITS,
            "--systemd-system",
            "--uid",
        ])
        .arg(ID.to_string())
        .arg("--gid")
        .arg(ID.to_string())
        .arg("--json");
    if let Some(pin) = expected {
        command.args(["--expected", pin]);
    } else {
        command.arg("--initial");
    }
    command
}

fn apply(workspace: &Path, candidate: &str, expected: Option<&str>, secret: &[u8]) -> Output {
    checked_output(
        &mut apply_command(workspace, candidate, expected),
        secret,
        "services apply",
    )
}

fn start_diagnostics(unit: &SystemdUnitName, secret: &[u8]) {
    let status = checked_output(
        Command::new("/usr/bin/systemctl").args([
            "show",
            "--property=ExecMainCode,ExecMainStatus,Result",
            unit.as_str(),
        ]),
        secret,
        "systemd start status",
    );
    for line in String::from_utf8_lossy(&status.stdout).lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if (matches!(key, "ExecMainCode" | "ExecMainStatus") && value.parse::<u32>().is_ok())
            || (key == "Result"
                && matches!(
                    value,
                    "success" | "resources" | "protocol" | "timeout" | "exit-code" | "signal"
                ))
        {
            eprintln!("{key}={value}");
        }
    }
    // Flush pending service messages before taking the bounded in-guest sample.
    checked_output(
        Command::new("/usr/bin/journalctl").arg("--sync"),
        secret,
        "flush start journal",
    );
    let journal = checked_output(
        Command::new("/usr/bin/journalctl").args([
            "--boot",
            "--no-pager",
            "--output=cat",
            "--lines=50",
            "--unit",
            unit.as_str(),
        ]),
        secret,
        "systemd start journal",
    );
    for stage in journal_stages(&String::from_utf8_lossy(&journal.stdout)) {
        eprintln!("reader start: {stage}");
    }
}

fn journal_stages(messages: &str) -> BTreeSet<&'static str> {
    // Never copy journal messages to the run log; report only known stage labels.
    const STAGES: &[(&str, &str)] = &[
        ("step CREDENTIALS", "systemd credential setup"),
        ("step NAMESPACE", "systemd mount namespace setup"),
        (
            "missing systemd credential directory",
            "credential directory absent",
        ),
        (
            "systemd credentials are missing, invalid, or oversized",
            "credential capture",
        ),
        (
            "validate runtime descriptors",
            "runtime descriptor validation",
        ),
        (
            "invalid or oversized systemd reply",
            "systemd unit contract",
        ),
        ("systemd IPC failed", "systemd bus"),
        (
            "Services worker evidence failed",
            "retained launch evidence",
        ),
        ("Services start denied", "launch admission denied"),
        (
            "managed namespace init failed",
            "native namespace setup",
        ),
        (
            "sandbox credential setup",
            "sandbox credential setup",
        ),
        ("Services worker I/O failed", "launcher I/O"),
        ("Permission denied", "permission denied"),
        (
            "Operation not permitted",
            "operation not permitted",
        ),
        ("Invalid argument", "invalid argument"),
        ("No such file or directory", "file not found"),
        (
            "credential directory not forwarded",
            "payload credential environment",
        ),
        (
            "unexpected credential argument path",
            "payload credential path",
        ),
        (
            "credential differs or is writable",
            "payload credential content or mode",
        ),
    ];
    STAGES
        .iter()
        .filter_map(|&(message, stage)| messages.contains(message).then_some(stage))
        .collect()
}

fn require_successful_apply(output: &Output, step: &str, reader: &SystemdUnitName, secret: &[u8]) {
    // Partial applications report the failed resource stage on stdout as JSON.
    // Both streams have already passed the credential scan.
    if !output.status.success() {
        start_diagnostics(reader, secret);
    }
    assert!(
        output.status.success(),
        "{step}: {}\n{}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
}

fn observation(unit: &SystemdUnitName, secret: &[u8]) -> String {
    let output = checked_output(
        Command::new("/usr/bin/systemctl").args([
            "show",
            "--property=ActiveState,InvocationID,MainPID",
            unit.as_str(),
        ]),
        secret,
        "observe unit",
    );
    String::from_utf8(success(output, "observe unit")).unwrap()
}

fn assert_running(observation: &str) {
    assert!(
        observation
            .lines()
            .any(|line| line == "ActiveState=active")
    );
    assert!(observation.lines().any(|line| {
        line.strip_prefix("MainPID=")
            .and_then(|pid| pid.parse::<u32>().ok())
            .is_some_and(|pid| pid != 0)
    }));
    assert!(observation.lines().any(|line| {
        line.strip_prefix("InvocationID=")
            .is_some_and(|id| id.len() == 32 && id.bytes().any(|b| b != b'0'))
    }));
}

fn witnesses(cwd: &Path) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut pending = ["reader-ok", "neighbor-ok"]
        .into_iter()
        .collect::<Vec<_>>();
    while !pending.is_empty() {
        pending.retain(|name| {
            let path = cwd.join(name);
            let Ok(metadata) = fs::metadata(&path) else {
                return true;
            };
            assert_eq!((metadata.uid(), metadata.gid()), (ID, ID));
            let marker = fs::read(path).unwrap();
            assert_eq!(marker.len(), b"verified".len());
            assert!(marker.starts_with(b"verified"));
            false
        });
        assert!(
            Instant::now() < deadline,
            "payload did not confirm its credential scope"
        );
        if !pending.is_empty() {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn recorded(workspace: &Path, secret: &[u8]) -> Vec<u8> {
    success(
        checked_output(
            as_syrox(Path::new(SRX))
                .current_dir(workspace)
                .args(["services", "status", "--installation"])
                .arg(workspace.join("installation"))
                .args(["--recorded", "--json"]),
            secret,
            "recorded Services state",
        ),
        "recorded Services state",
    )
}

fn verify_journal(reader: &SystemdUnitName, neighbor: &SystemdUnitName, secret: &[u8]) {
    success(
        checked_output(
            Command::new("/usr/bin/journalctl").arg("--sync"),
            secret,
            "sync journal",
        ),
        "sync journal",
    );
    for (unit, marker) in [
        (reader, "service-credential-reader-confirmed"),
        (neighbor, "service-credential-neighbor-confirmed"),
    ] {
        // Export keeps binary MESSAGE fields intact. Inspect the bytes in the
        // guest and keep journal output out of assertion diagnostics.
        let journal = checked_output(
            Command::new("/usr/bin/journalctl").args([
                "--boot",
                "--no-pager",
                "--output=export",
                "--unit",
                unit.as_str(),
            ]),
            secret,
            "systemd journal",
        );
        assert!(
            journal.status.success(),
            "unit journal export failed"
        );
        assert!(
            contains_marker(&journal.stdout, marker.as_bytes()),
            "witness missing from journal"
        );
    }
}

fn exercise(
    workspace: &Path,
    cases: &Cases,
    reader: &SystemdUnitName,
    neighbor: &SystemdUnitName,
    secret: &[u8],
) {
    require_successful_apply(
        &apply(workspace, &cases.working, None, secret),
        "initial apply",
        reader,
        secret,
    );
    witnesses(&workspace.join("cwd"));
    let before = [
        observation(reader, secret),
        observation(neighbor, secret),
    ];
    for unit in &before {
        assert_running(unit);
    }
    let selection = recorded(workspace, secret);
    let report = apply(
        workspace,
        &cases.missing,
        Some(&cases.working),
        secret,
    );
    assert!(
        !report.status.success(),
        "apply admitted a missing credential"
    );
    assert!(String::from_utf8_lossy(&report.stderr).contains("credential preflight"));
    assert!(
        String::from_utf8_lossy(&report.stderr)
            .contains(&credentials::host_source(reader, "missing"))
    );
    assert_eq!(
        before,
        [
            observation(reader, secret),
            observation(neighbor, secret)
        ]
    );
    assert!(
        selection == recorded(workspace, secret),
        "failed preflight changed recorded state"
    );
    require_successful_apply(
        &apply(
            workspace,
            &cases.empty,
            Some(&cases.working),
            secret,
        ),
        "stop by applying empty generation",
        reader,
        secret,
    );
    verify_journal(reader, neighbor, secret);
    let mut budget = 256 * 1024 * 1024;
    scan_directory(workspace, secret, &mut budget);
    scan_directory(Path::new(UNITS), secret, &mut budget);
}

#[test]
fn journal_diagnostics_report_labels_without_forwarding_messages() {
    assert_eq!(
        journal_stages(
            "unknown payload output\nunit: Failed at step CREDENTIALS spawning /private/worker: Permission denied\n"
        ),
        BTreeSet::from([
            "permission denied",
            "systemd credential setup"
        ])
    );
}

#[test]
fn vm_fixture_supplies_absolute_execution_paths() {
    let workspace = Path::new("/work/credential-fixture");
    let command = apply_command(workspace, "candidate", None);
    let args = command.get_args().collect::<Vec<_>>();
    for (flag, path) in [
        ("--installation", workspace.join("installation")),
        ("--store", workspace.join("store")),
        ("--cwd", workspace.join("cwd")),
        ("--units", PathBuf::from(UNITS)),
    ] {
        let pair = args
            .windows(2)
            .find(|pair| pair[0] == flag)
            .unwrap();
        assert_eq!(Path::new(pair[1]), path);
    }
}

#[test]
#[ignore = "requires the pinned disposable VM and its root-only systemd Services qualification phase"]
fn host_directory_credentials_reach_only_consumers() {
    disposable_vm();
    assert_eq!(linux_fd::effective_uid(), 0);
    let pins: BTreeMap<String, String> =
        serde_json::from_slice(&fs::read(Path::new(EVIDENCE).join("prepared-pins.json")).unwrap())
            .unwrap();
    for path in [SRX, WORKER, PROBE] {
        assert_eq!(
            ContentDigest::sha256(&fs::read(path).unwrap()).to_string(),
            pins[path]
        );
    }
    let workspace = tempfile::Builder::new()
        .prefix("credentials-")
        .tempdir_in("/work")
        .unwrap();
    chown(workspace.path(), Some(ID), Some(ID)).unwrap();
    let child = format!("{PREFIX}::prepare_service_fixtures");
    let exe = std::env::current_exe().unwrap();
    let output = Command::new("/usr/sbin/runuser")
        .args([
            "-u",
            USER,
            "--",
            "/usr/bin/env",
            "SYROX_VM_SERVICE_CREDENTIALS=1",
        ])
        .arg(format!("TMPDIR={}", workspace.path().display()))
        .arg(exe)
        .args([
            &child,
            "--exact",
            "--ignored",
            "--test-threads=1",
        ])
        .current_dir(workspace.path())
        .output()
        .unwrap();
    let stdout = success(output, "prepare credential fixtures");
    assert!(String::from_utf8_lossy(&stdout).contains("1 passed; 0 failed; 0 ignored"));
    let cases: Cases =
        serde_json::from_slice(&fs::read(workspace.path().join("cases.json")).unwrap()).unwrap();
    let reader = unit_name(&cases.installation, READER).unwrap();
    let neighbor = unit_name(&cases.installation, NEIGHBOR).unwrap();
    let secret = success(
        Command::new(PROBE)
            .args(["generate", &cases.installation])
            .output()
            .unwrap(),
        "generate synthetic credential",
    );
    assert_eq!(secret.len(), 35);
    install_grant(&reader, &secret);
    delegate(&reader, &neighbor, &secret);
    exercise(
        workspace.path(),
        &cases,
        &reader,
        &neighbor,
        &secret,
    );
}

#[test]
#[ignore = "internal non-root fixture constructor, invoked only by the systemd Services qualification test"]
fn prepare_service_fixtures() {
    disposable_vm();
    assert_eq!(linux_fd::effective_uid(), ID);
    let workspace = std::env::current_dir().unwrap();
    let cases = prepare_cases(
        &workspace,
        Path::new(WORKER),
        &fs::read(PROBE).unwrap(),
    );
    fs::write("cases.json", serde_json::to_vec(&cases).unwrap()).unwrap();
}

fn prepare_cases(workspace: &Path, worker: &Path, payload: &[u8]) -> Cases {
    fs::create_dir(workspace.join("cwd")).unwrap();
    fs::create_dir(workspace.join("installation")).unwrap();
    fs::set_permissions(
        workspace.join("installation"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    let cancel = Cancellation::default();
    let deadline = Instant::now() + Duration::from_secs(30);
    let installation =
        GenerationInstallation::initialize(&workspace.join("installation"), &cancel, deadline)
            .unwrap();
    let launcher = LauncherIdentity::new(
        ContentDigest::sha256(&fs::read(worker).unwrap()),
        1,
    )
    .unwrap();
    let stage = |credential: &str| {
        let reader = unit_name(installation.id(), READER).unwrap();
        let args = format!(
            r#"std::CommandArgument::Literal("reader"), std::CommandArgument::SecretFile("{credential}"), std::CommandArgument::Literal("{}")"#,
            installation.id()
        );
        let neighbor_command = format!(
            r#"
        }}, std::ServiceCommand {{
            name = "neighbor"; command = std::recipe_command(first, "run");
            arguments = [std::CommandArgument::Literal("neighbor"), std::CommandArgument::Literal("{}")];
        }}];
        processes = [std::ServiceProcess {{ id = "reader"; command = "serve"; }},
                     std::ServiceProcess {{ id = "sibling"; command = "neighbor"; }}];
        "#,
            reader.as_str()
        );
        let store_path = workspace.join("store");
        let (project, prepared) =
            crate::deployment::manifest::tests::prepared_service_payload_fixture_with_source(
                payload,
                &args,
                "Services",
                Some(&store_path),
                |source| {
                    source
                        .replace(
                            r#"id = "probe";"#,
                            &format!(r#"id = "probe"; secrets = ["{credential}"];"#),
                        )
                        .replace(
                            r#"}];
        processes = [std::ServiceProcess { id = "worker"; command = "serve"; }];"#,
                            &neighbor_command,
                        )
                },
            );
        let configuration = crate::project::CheckConfiguration {
            standard_library: Some(crate::project::AuthenticatedStandardLibrary::bundled()),
            ..crate::project::CheckConfiguration::default()
        };
        let plan =
            crate::project::plan_project_consumer_with(project.path(), &configuration, "shell")
                .unwrap()
                .to_string();
        assert!(plan.contains(credential));
        let evidence = workspace.join(format!("project-{credential}"));
        fs::create_dir(&evidence).unwrap();
        fs::write(evidence.join("plan.txt"), plan).unwrap();
        fs::copy(
            project.path().join("Syrox.lock"),
            evidence.join("Syrox.lock"),
        )
        .unwrap();
        let store = Store::open(&store_path).unwrap();
        let prepared = PreparedGeneration::freeze(prepared, launcher.clone()).unwrap();
        installation
            .prepare(&prepared, &store, worker, &cancel, deadline)
            .unwrap()
            .digest()
            .to_string()
    };
    let working = stage("token");
    let missing = stage("missing");
    let store = Store::open(&workspace.join("store")).unwrap();
    let empty = installation
        .prepare_empty(launcher, &store, worker, &cancel, deadline)
        .unwrap()
        .digest()
        .to_string();
    Cases {
        installation: installation.id().into(),
        working,
        missing,
        empty,
    }
}

#[test]
fn vm_fixture_plans_and_retains_two_units_without_resolving_host_sources() {
    let directory = tempfile::tempdir().unwrap();
    let worker = directory.path().join("worker");
    fs::write(&worker, b"retained inert fixture; never executed").unwrap();
    let cases = prepare_cases(
        directory.path(),
        &worker,
        &crate::runtime::tests::elf(2, None, &[], None, None),
    );
    assert_ne!(cases.working, cases.missing);
    assert_ne!(cases.working, cases.empty);
    let row = |pin: &str| {
        let cancel = Cancellation::default();
        let deadline = Instant::now() + Duration::from_secs(30);
        let root = GenerationInstallation::open_existing(
            &directory.path().join("installation"),
            &cancel,
            deadline,
        )
        .unwrap();
        let store = Store::open(&directory.path().join("store")).unwrap();
        root.open(&store, pin.parse().unwrap(), &cancel, deadline)
            .unwrap()
    };
    let working = row(&cases.working);
    let manifest = working.manifest();
    assert_eq!(manifest.processes.len(), 2);
    assert_eq!(
        manifest.process_credentials(READER),
        BTreeSet::from(["token".into()])
    );
    assert!(manifest.process_credentials(NEIGHBOR).is_empty());
    let missing = row(&cases.missing);
    assert_eq!(
        missing.manifest().process_credentials(READER),
        BTreeSet::from(["missing".into()])
    );
}

#[test]
#[should_panic(expected = "synthetic credential escaped")]
fn evidence_scan_detects_a_credential_split_across_reads() {
    let directory = tempfile::tempdir().unwrap();
    let file = File::create(directory.path().join("evidence")).unwrap();
    let secret = b"synthetic credential split over two reads";
    file.set_len(65_534).unwrap();
    file.write_all_at(secret, 65_534).unwrap();
    scan_directory(directory.path(), secret, &mut 128_000);
}
