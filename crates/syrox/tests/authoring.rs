#![allow(clippy::unwrap_used, reason = "test setup must succeed")]

use std::{env, path::Path, process::Command};

const TUTORIAL: &str = include_str!("../../../docs/language-tutorial.md");

fn example(name: &str, language: &str) -> &'static str {
    let marker = format!("<!-- example: {name} -->\n\n```{language}\n");
    let (_, rest) = TUTORIAL
        .split_once(&marker)
        .unwrap_or_else(|| panic!("missing tutorial example {name}"));
    let (source, _) = rest
        .split_once("\n```")
        .unwrap_or_else(|| panic!("unclosed tutorial example {name}"));
    source
}

#[test]
fn tutorial_builds_a_local_project_from_an_empty_workspace() {
    let temporary = tempfile::tempdir().unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let binary = Path::new(env!("CARGO_BIN_EXE_srx"));
    let path = env::join_paths(
        std::iter::once(binary.parent().unwrap().to_path_buf()).chain(env::split_paths(
            &env::var_os("PATH").unwrap_or_default(),
        )),
    )
    .unwrap();
    // Keep the tutorial's shell variables and working directory across steps.
    // The module example is a manual replacement of main.srx in the tutorial.
    let mut script = format!(
        "{create}\n{settings}\ncat > main.srx <<'SRX'\n{module}\nSRX\n{check}\n{recipe}",
        create = example("create-project", "sh"),
        settings = example("copy-settings", "sh"),
        module = example("split-module", "srx"),
        check = example("check-module", "sh"),
        recipe = example("plan-local-recipe", "sh"),
    );
    let mut command = Command::new("sh");
    let catalog = env::var_os("SRX_TUTORIAL_CATALOG");
    if let Some(checkout) = &catalog {
        // Run the published clone command offline against the CI checkout.
        let url =
            url::Url::from_directory_path(Path::new(checkout).canonicalize().unwrap()).unwrap();
        command
            .env("GIT_ALLOW_PROTOCOL", "file")
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", format!("url.{url}.insteadOf"))
            .env(
                "GIT_CONFIG_VALUE_0",
                "https://github.com/ryro-hq/srx-pkgs.git",
            );
        script.push('\n');
        script.push_str(example("plan-catalog", "sh"));
    }
    let output = command
        .args(["-eu", "-c", &script])
        .current_dir(root)
        .env("PATH", path)
        .env("TMPDIR", temporary.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        output.status.success(),
        "language tutorial failed ({})\n{stdout}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    if catalog.is_some() {
        assert!(
            stdout.contains("hello-2.12.1-default-linux-x86_64-musl-"),
            "{stdout}"
        );
        assert!(
            stdout.contains("nginx-1.30.6-minimal-linux-x86_64-musl-"),
            "{stdout}"
        );
        assert!(stdout.contains("listen 18080;"), "{stdout}");
    }
    for expected in [
        "would build greeting",
        r#"planned file "settings.yaml""#,
        "port: 8080",
    ] {
        assert!(
            stdout.contains(expected),
            "missing {expected:?}:\n{stdout}"
        );
    }
}
