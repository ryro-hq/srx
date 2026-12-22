//! Live System service-limit probe. No package build or helper access.

use crate::{Result, run};
use std::{
    fs,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

pub(super) fn service_limits(bus: &Path, evidence: &Path) -> Result {
    if !bus.is_absolute() {
        return Err("select an absolute systemd user bus path".into());
    }
    let evidence = std::path::absolute(evidence)?;
    fs::create_dir_all(
        evidence
            .parent()
            .ok_or("missing evidence parent")?,
    )?;
    let status = Command::new("cargo")
        .args([
            "run",
            "--locked",
            "-p",
            "syrox-engine",
            "--example",
            "system_service_limits",
            "--",
        ])
        .arg(bus)
        .arg(&evidence)
        .status()?;
    if !status.success() {
        return Err("live System service limit verification failed".into());
    }
    Ok(())
}

/// Only an explicitly selected hosted, disposable CI job may start a user
/// manager. Local invocations must supply the address of an existing manager.
pub(super) fn hosted_service_limits(evidence: &Path) -> Result {
    if std::env::var("GITHUB_ACTIONS").as_deref() != Ok("true")
        || std::env::var("RUNNER_ENVIRONMENT").as_deref() != Ok("github-hosted")
    {
        return Err("--github-hosted requires a disposable GitHub-hosted runner".into());
    }
    let output = Command::new("id").arg("-u").output()?;
    let uid: u32 = std::str::from_utf8(&output.stdout)?
        .trim_end()
        .parse()?;
    if !output.status.success() || uid == 0 {
        return Err("the CI probe requires a non-root builder uid".into());
    }
    run(
        "sudo",
        &[
            "-n",
            "systemctl",
            "start",
            &format!("user@{uid}.service"),
        ],
    )?;
    let runtime = format!("/run/user/{uid}");
    let bus = format!("{runtime}/bus");
    let started = Command::new("systemctl")
        .args(["--user", "start", "dbus.socket"])
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .env("XDG_RUNTIME_DIR", &runtime)
        .status()?;
    if !started.success() {
        return Err("could not start the hosted runner's systemd user bus socket".into());
    }
    wait_for_manager_name(&bus)?;
    service_limits(Path::new(&bus), evidence)
}

fn wait_for_manager_name(bus: &str) -> Result {
    // A fresh socket activates the D-Bus daemon on first connection. That
    // connection can receive replies before systemd has subscribed and taken
    // ownership of its well-known name. Do not retry the actual build probe.
    let deadline = Instant::now() + Duration::from_secs(15);
    let address = format!("--address=unix:path={bus}");
    loop {
        let output = Command::new("busctl")
            .args([
                &address,
                "--timeout=2s",
                "call",
                "org.freedesktop.DBus",
                "/org/freedesktop/DBus",
                "org.freedesktop.DBus",
                "NameHasOwner",
                "s",
                "org.freedesktop.systemd1",
            ])
            .output()?;
        if output.status.success() && output.stdout == b"b true\n" {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "systemd did not own org.freedesktop.systemd1 on {bus}: {}{}",
                String::from_utf8_lossy(&output.stdout).trim_end(),
                String::from_utf8_lossy(&output.stderr).trim_end()
            )
            .into());
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}
