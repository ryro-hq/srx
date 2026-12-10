//! Operational commands must retain the same source diagnostics as project check.
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::undocumented_unsafe_blocks,
        reason = "tests assert with unwrap and drive raw syscalls; non-test builds keep both lints"
    )
)]
#![cfg(target_os = "linux")]

use std::{fs, process::Command};

#[test]
fn operational_commands_report_source_locations_before_realization() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path();
    let source = project.join("main.srx");
    let config = project.join("config.toml");
    fs::write(&config, "").unwrap();
    fs::write(
        &source,
        "outputs { os: Services = Services { pkgs = []; services = []; }; }",
    )
    .unwrap();
    let locked = Command::new(env!("CARGO_BIN_EXE_srx"))
        .args(["project", "lock", "."])
        .current_dir(project)
        .output()
        .unwrap();
    assert!(locked.status.success(), "{locked:?}");

    for (text, code) in [
        ("let broken = ;", "srx.syntax.expected-expression"),
        ("let broken = @;", "srx.lexical"),
    ] {
        fs::write(&source, text).unwrap();
        for args in [
            vec!["info", ".#app"],
            vec!["info", ".", "--search", "app"],
            vec!["build", ".#app", "--dry-run"],
            vec!["build", ".", "--all", "--dry-run"],
            vec!["system", "plan", ".#host", "--json"],
            vec!["run", ".#app", "--command", "main"],
            vec![
                "shell",
                ".#shell",
                "--command",
                "main",
                "--non-interactive",
            ],
            vec![
                "services",
                "prepare",
                ".#os",
                "--installation",
                "installation",
                "--store",
                "store",
            ],
            vec![
                "project",
                "fetch",
                ".",
                "app",
                "0",
                "--store",
                "store",
                "--root",
                "source",
                "--allow-https",
                "https://example.invalid/source.tar.gz",
            ],
            vec![
                "project",
                "inspect-source",
                ".",
                "app",
                "0",
                "--store",
                "store",
            ],
        ] {
            let mut command = Command::new(env!("CARGO_BIN_EXE_srx"));
            command.args(&args);
            if !["project", "system"].contains(&args[0]) {
                command.arg("--config").arg(&config);
            }
            let output = command
                .current_dir(project)
                .env("XDG_DATA_HOME", project.join("data"))
                .output()
                .unwrap();
            let error = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(1), "{args:?}: {error}");
            assert!(error.contains(code), "{args:?}: {error}");
            assert!(error.contains("main.srx:1:"), "{args:?}: {error}");
            assert!(error.contains(text), "{args:?}: {error}");
            assert!(output.stdout.is_empty(), "{args:?}");
        }
        assert!(!project.join("store").exists());
        assert!(!project.join("installation").exists());
        assert!(!project.join("data").exists());
    }
}

#[test]
fn import_and_lock_diagnostics_explain_how_to_restore_the_project_graph() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    let project = root.join("project");
    let catalog = root.join("srx-pkgs");
    fs::create_dir(&project).unwrap();
    let run = |directory: &std::path::Path, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_srx"))
            .current_dir(directory)
            .args(args)
            .output()
            .unwrap()
    };
    let fail = |args: &[&str], expected: &[&str]| {
        let output = run(&project, args);
        assert_eq!(output.status.code(), Some(1));
        let error = String::from_utf8(output.stderr).unwrap();
        for pattern in expected {
            assert!(
                error.contains(pattern),
                "{pattern:?} missing from {error}"
            );
        }
    };
    fs::write(
        project.join("main.srx"),
        "inputs {\n    pkgs = \"path:../srx-pkgs\";\n}\n",
    )
    .unwrap();
    fail(
        &["project", "check", "."],
        &[
            "main.srx:2:12-2:30",
            "input `pkgs` directory does not exist",
            "update the locator or check out the input",
        ],
    );
    fs::create_dir(&catalog).unwrap();
    fs::write(catalog.join("main.srx"), "").unwrap();
    fail(
        &["project", "check", "."],
        &[
            "main.srx:2:12-",
            "has no Syrox.lock",
            "in the child project first",
        ],
    );
    assert!(
        run(&catalog, &["project", "lock", "."])
            .status
            .success()
    );
    assert!(
        run(&project, &["project", "lock", "."])
            .status
            .success()
    );
    fs::write(
        catalog.join("main.srx"),
        "// intentional catalog edit\n",
    )
    .unwrap();
    fail(
        &["project", "check", "."],
        &[
            "main.srx:2:12-",
            "child project",
            "drifted from Syrox.lock",
            "if they are intentional",
        ],
    );
    assert!(
        run(&catalog, &["project", "lock", "."])
            .status
            .success()
    );
    fail(
        &["project", "lock", ".", "--check"],
        &[
            "Syrox.lock no longer matches",
            "lock any updated local child first",
        ],
    );
}

#[test]
fn configuration_diagnostics_name_external_keys_and_the_srx_schema() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    fs::create_dir(root.join("assets")).unwrap();
    fs::write(
        root.join("main.srx"),
        r#"struct Settings { #[key("display-name")] name: ConfigText; }
fn configuration() -> Settings {
    std::toml::decode<Settings>(std::files::read_text("assets/site.toml"))
}
outputs { settings: Settings = configuration(); }
"#,
    )
    .unwrap();
    for (contents, checks) in [
        (
            "display-nam = \"web\"\n",
            [
                "assets/site.toml:1:1: $.display-nam",
                "unknown configuration field",
                "Keys in `Settings`: `display-name`",
            ],
        ),
        (
            "",
            [
                "$.display-name",
                "missing configuration field",
                "Add the `display-name` key",
            ],
        ),
    ] {
        fs::write(root.join("assets/site.toml"), contents).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_srx"))
            .current_dir(root)
            .args(["project", "check", "."])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(error.contains("main.srx:3:5"), "{error}");
        for expected in checks {
            assert!(
                error.contains(expected),
                "{expected:?} missing from {error}"
            );
        }
    }
}
