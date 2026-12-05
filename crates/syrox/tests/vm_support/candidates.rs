//! Prepare release candidates before VM startup in a pinned container using host resources.
use super::{
    Result, artifacts, common,
    config::Config,
    process::{self, Control},
    snapshot,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

pub fn targets(selected: &[common::Gate]) -> BTreeSet<(String, String)> {
    selected
        .iter()
        .map(|gate| (gate.package.clone(), gate.target.clone()))
        .chain([
            ("syrox-engine".into(), "lib".into()),
            ("syrox".into(), "vm_guest".into()),
        ])
        .collect()
}

pub fn prepare(
    config: &Config,
    evidence: &Path,
    vendor: &Path,
    compilation: &Path,
    control: &Control,
) -> Result<Value> {
    let selected: Vec<common::Gate> =
        serde_json::from_slice(&fs::read(evidence.join("selected.json"))?)?;
    let build_jobs = super::resources::build_jobs()?;
    let native = config.profile == super::config::Profile::Native;
    let mut targets = targets(&selected);
    if native {
        targets.extend([
            ("syrox-lang".into(), "lib".into()),
            ("syrox".into(), "srx".into()),
            ("syrox".into(), "syrox-worker".into()),
            ("syrox".into(), "cli".into()),
            ("syrox".into(), "vm_harness".into()),
        ]);
    }
    let external = config
        .candidate_bundle
        .as_ref()
        .map(|directory| {
            super::candidate_bundle::load(
                directory,
                &serde_json::from_value::<BTreeMap<String, String>>(
                    serde_json::from_slice::<Value>(&fs::read(
                        evidence.join("source-manifest.json"),
                    )?)?["files"]
                        .clone(),
                )?,
                env!("CARGO_PKG_RUST_VERSION"),
            )
        })
        .transpose()?;
    let source_manifest: Value =
        serde_json::from_slice(&fs::read(evidence.join("source-manifest.json"))?)?;
    let source_pins = serde_json::from_value(source_manifest["files"].clone())?;
    super::source_times::reuse(
        compilation,
        &evidence.join("sources"),
        &source_pins,
    )?;
    let image = config
        .preparation_image
        .as_deref()
        .unwrap_or(&config.image);
    let inspection = process::command(
        Command::new("docker").args(["image", "inspect", image]),
        &evidence.join("preparation-image.json"),
        Duration::from_secs(30),
        control,
    )?;
    let inspection: Value = serde_json::from_str(&inspection)?;
    let image_id = inspection[0]["Id"]
        .as_str()
        .ok_or("preparation image ID unavailable")?;
    let mut script = String::from(
        r#"set -euxo pipefail
trap 'cat /sys/fs/cgroup/cpu.stat > /evidence/preparation-cpu-final.txt; cat /sys/fs/cgroup/memory.peak > /evidence/preparation-memory-peak.txt' EXIT
cat /sys/fs/cgroup/cpu.stat > /evidence/preparation-cpu-initial.txt
cat /sys/fs/cgroup/cpu.max /sys/fs/cgroup/memory.max /sys/fs/cgroup/memory.swap.max > /evidence/preparation-effective-limits.txt
export PATH=/opt/rust/bin:/usr/local/cargo/bin:/usr/bin:/bin
export CARGO_HOME=/tmp/cargo CARGO_TARGET_DIR=/target CARGO_INCREMENTAL=0
export RUST_TEST_THREADS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0
export RUSTFLAGS='-C target-feature=+crt-static' LZMA_API_STATIC=1
mkdir -p "$CARGO_HOME"
cat > "$CARGO_HOME/config.toml" <<'CONFIG'
[source.crates-io]
replace-with = "vendored"
[source.vendored]
directory = "/vendor"
CONFIG
cd /work/src
rustc --version --verbose > /evidence/preparation-toolchain.log
test "$(rustc --version | cut -d' ' -f2)" = "$(sed -n 's/channel = "\(.*\)"/\1/p' rust-toolchain.toml)"
sha256sum "$(command -v rustc)" "$(command -v gcc)" >> /evidence/preparation-toolchain.log
"#,
    );
    writeln!(script, "export CARGO_BUILD_JOBS={build_jobs}")?;
    if external.is_none() {
        script.push_str("cargo build --release --locked --offline -p syrox --bins --target x86_64-unknown-linux-gnu --message-format=json > /evidence/release-build.jsonl\n");
    }
    let mut build = String::from(
        "cargo test --locked --offline --no-default-features --no-run --target x86_64-unknown-linux-gnu --features vm-guest -p syrox -p syrox-engine --lib",
    );
    if native {
        build = "cargo test --workspace --locked --offline --no-default-features --no-run --target x86_64-unknown-linux-gnu --features vm-guest".into();
    } else {
        for (package, target) in &targets {
            if !["syrox", "syrox-engine"].contains(&package.as_str())
                || ![
                    "lib",
                    "vm_guest",
                    "build",
                    "shell",
                    "usability",
                ]
                .contains(&target.as_str())
            {
                return Err("unregistered preparation target".into());
            }
            if target != "lib" {
                write!(build, " --test {target}")?;
            }
        }
    }
    writeln!(
        script,
        "{build} --message-format=json > /evidence/candidate-build.jsonl"
    )?;
    script.push_str(r#"mkdir -p /evidence/prepared-payloads
for name in session-payload path-payload; do
    gcc -std=c11 -static -no-pie -O2 -Wall -Wextra -Werror "tests/fixtures/$name.c" -o "/evidence/prepared-payloads/$name"
done
gcc -std=c11 -O2 -Wall -Wextra -Werror crates/syrox/tests/vm_support/capabilities.c -o /evidence/prepared-payloads/capabilities
rustc --edition=2024 -D warnings -C opt-level=2 -C strip=debuginfo -C target-feature=+crt-static tests/fixtures/services-credential-probe.rs -o /evidence/prepared-payloads/services-credential-probe
"#);
    fs::write(evidence.join("prepare-candidates.sh"), script)?;
    let name = format!("syrox-prep-{}", super::host::run_id()?);
    // Bind mounts keep host ownership. Use the evidence owner rather than the
    // guest's fixed UID so private preparation also works on hosted CI runners.
    let owner = fs::metadata(evidence)?;
    let container_user = format!("--user={}:{}", owner.uid(), owner.gid());
    let mut command = Command::new("docker");
    command.args([
        "create",
        "--name",
        &name,
        "--network=none",
        "--pids-limit=256",
        &container_user,
        "--entrypoint=/bin/bash",
        "--tmpfs=/tmp:rw,nosuid,nodev,size=512m",
    ]);
    for (source, destination, readonly) in [
        (evidence.join("sources"), "/work/src", true),
        (evidence.to_path_buf(), "/evidence", false),
        (vendor.to_path_buf(), "/vendor", true),
        (compilation.to_path_buf(), "/target", false),
    ] {
        command.arg("--mount").arg(format!(
            "type=bind,src={},dst={destination}{}",
            source.display(),
            if readonly {
                ",readonly"
            } else {
                ""
            }
        ));
    }
    command
        .arg(image_id)
        .arg("/evidence/prepare-candidates.sh");
    let outcome: Result<Value> = (|| {
        process::command(
            &mut command,
            &evidence.join("preparation-create.log"),
            Duration::from_secs(30),
            control,
        )?;
        let info = process::command(
            Command::new("docker").args(["inspect", &name]),
            &evidence.join("preparation-config.json"),
            Duration::from_secs(30),
            control,
        )?;
        let info: Value = serde_json::from_str(&info)?;
        let host = &info[0]["HostConfig"];
        process::command(
            Command::new("docker").args(["start", "--attach", &name]),
            &evidence.join("preparation.log"),
            Duration::from_hours(2),
            control,
        )?;
        let state = process::command(
            Command::new("docker").args(["inspect", &name]),
            &evidence.join("preparation-final.json"),
            Duration::from_secs(30),
            control,
        )?;
        let state: Value = serde_json::from_str(&state)?;
        if state[0]["State"]["ExitCode"] != 0 || state[0]["State"]["OOMKilled"] != false {
            return Err("preparation failed or was OOM-killed; inspect preparation.log".into());
        }
        let mut compiled = artifacts::artifacts(&process::read_log(
            &evidence.join("candidate-build.jsonl"),
        )?)?;
        for path in compiled.values_mut() {
            *path = compilation.join(path.strip_prefix("/target")?);
        }
        let release = if let Some(bundle) = &external {
            bundle.paths.clone()
        } else {
            artifacts::artifacts(&process::read_log(
                &evidence.join("release-build.jsonl"),
            )?)?
            .into_iter()
            .map(|(name, path)| {
                Ok((
                    name,
                    compilation.join(path.strip_prefix("/target")?),
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?
        };
        for name in ["srx", "syrox-worker"] {
            compiled.insert(
                name.into(),
                release
                    .get(name)
                    .ok_or("release candidate missing")?
                    .clone(),
            );
        }
        for key in targets
            .iter()
            .map(|(package, target)| format!("{package}/{target}"))
            .chain(["srx".into(), "syrox-worker".into()])
        {
            if !compiled.contains_key(&key) {
                return Err(format!("selected artifact missing: {key}").into());
            }
        }
        let frozen = artifacts::freeze(&compiled, evidence, control)?;
        if let Some(bundle) = &external {
            for (name, pin) in &bundle.pins {
                if snapshot::digest(&frozen[name])? != *pin {
                    return Err("imported release candidate changed during preparation".into());
                }
            }
        }
        let manifest: BTreeMap<_, _> = frozen
            .iter()
            .map(|(key, path)| {
                Ok((
                    key.clone(),
                    format!(
                        "/evidence/{}",
                        path.strip_prefix(evidence)?.display()
                    ),
                ))
            })
            .collect::<Result<_>>()?;
        common::save(
            &evidence.join("prepared-artifacts.json"),
            &manifest,
        )?;
        let pins: BTreeMap<_, _> = frozen
            .iter()
            .map(|(key, path)| Ok((manifest[key].clone(), snapshot::digest(path)?)))
            .chain(
                [
                    "session-payload",
                    "path-payload",
                    "capabilities",
                    "services-credential-probe",
                ]
                .into_iter()
                .map(|name| {
                    Ok((
                        format!("/evidence/prepared-payloads/{name}"),
                        snapshot::digest(&evidence.join("prepared-payloads").join(name))?,
                    ))
                }),
            )
            .collect::<Result<_>>()?;
        common::save(&evidence.join("prepared-pins.json"), &pins)?;
        Ok(
            json!({"image_id":image_id,"targets":targets,"release_bundle":external.as_ref().map(|bundle|&bundle.target),"candidate_profile":"release","fixture_profile":"test","features":["vm-guest"],"default_features":false,"resource_policy":"host-inherited","build_jobs":build_jobs,"configuration":host,"state":state[0]["State"],"artifacts":manifest,"pins":pins, "resource_measurement":{"memory_peak_bytes":fs::read_to_string(evidence.join("preparation-memory-peak.txt"))?.trim().parse::<u64>()?,"cpu_initial":fs::read_to_string(evidence.join("preparation-cpu-initial.txt"))?,"cpu_final":fs::read_to_string(evidence.join("preparation-cpu-final.txt"))?,"effective_limits":fs::read_to_string(evidence.join("preparation-effective-limits.txt"))?}}),
        )
    })();
    if !evidence.join("preparation-final.json").exists() {
        let _ = process::command(
            Command::new("docker").args(["inspect", &name]),
            &evidence.join("preparation-final.json"),
            Duration::from_secs(30),
            &Control::uncancelled(),
        );
    }
    let cleanup = process::command(
        Command::new("docker").args(["rm", "--force", &name]),
        &evidence.join("preparation-cleanup.log"),
        Duration::from_secs(30),
        &Control::uncancelled(),
    );
    common::save(
        &evidence.join("preparation-report.json"),
        &json!({
            "build_jobs":build_jobs,
            "status":if outcome.is_ok() {"passed"} else if control.check().is_err() {"cancelled"} else {"failed"},
            "error":outcome.as_ref().err().map(ToString::to_string),
            "cleanup":if cleanup.is_ok() {"container removed"} else {"unconfirmed"},
            "cleanup_error":cleanup.as_ref().err().map(ToString::to_string)
        }),
    )?;
    cleanup?;
    outcome
}
