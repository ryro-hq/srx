#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::undocumented_unsafe_blocks,
        reason = "tests assert with unwrap and drive raw syscalls; non-test builds keep both lints"
    )
)]
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::process::{Command, Stdio};

fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_srx"));
    command.arg("fmt");
    command
}

#[test]
fn formats_without_loading_project_and_check_never_writes() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(
        directory.path().join("Syrox.toml"),
        "invalid project",
    )
    .unwrap();
    let path = directory.path().join("main.srx");
    let original = "// keep\nfn recur()->Missing{recur()}";
    fs::write(&path, original).unwrap();
    let formatted = command().arg(&path).output().unwrap();
    assert!(formatted.status.success(), "{formatted:?}");
    assert!(formatted.stderr.is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    let failed_check = command()
        .arg(&path)
        .arg("--check")
        .output()
        .unwrap();
    assert!(!failed_check.status.success());
    assert!(failed_check.stdout.is_empty());
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
    fs::write(&path, &formatted.stdout).unwrap();
    let check = command()
        .arg(&path)
        .arg("--check")
        .output()
        .unwrap();
    assert!(check.status.success());
    assert!(check.stdout.is_empty());
    assert_eq!(
        command().arg(path).output().unwrap().stdout,
        formatted.stdout
    );
}

#[test]
fn invalid_sources_never_emit_partial_formatted_text() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("invalid.srx");
    for bytes in [b"fn incomplete(".as_slice(), &[0xff]] {
        fs::write(&path, bytes).unwrap();
        let result = command().arg(&path).output().unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(!result.stderr.is_empty());
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
}

#[test]
fn write_matches_stdout_preserves_permissions_and_leaves_formatted_files_alone() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source with spaces.srx");
    fs::write(&path, "fn example(){}").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let expected = command().arg(&path).output().unwrap();
    assert!(expected.status.success());
    for _ in 0..2 {
        let before = fs::metadata(&path).unwrap();
        let result = command()
            .args(["--write", "source with spaces.srx"])
            .current_dir(directory.path())
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        assert!(result.stdout.is_empty());
        let after = fs::metadata(&path).unwrap();
        assert_eq!(after.mode(), before.mode());
        assert_eq!(after.uid(), before.uid());
        assert_eq!(after.gid(), before.gid());
        if before.len() == after.len() {
            assert_eq!(before.ino(), after.ino());
        }
        assert_eq!(fs::read(&path).unwrap(), expected.stdout);
    }
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
}

#[cfg(target_os = "linux")]
#[test]
fn write_preserves_user_extended_attributes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("main.srx");
    let original = b"fn example(){}";
    fs::write(&path, original).unwrap();
    let value = b"format metadata\0\xff";
    xattr::set(&path, "user.srx-test", value).unwrap();

    let result = command()
        .arg("--write")
        .arg(&path)
        .output()
        .unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_ne!(fs::read(&path).unwrap(), original);
    assert_eq!(
        xattr::get(&path, "user.srx-test")
            .unwrap()
            .as_deref(),
        Some(value.as_slice())
    );
}

#[cfg(target_os = "linux")]
#[test]
fn write_preserves_the_files_access_acl_not_the_parent_default() {
    const ACCESS: &str = "system.posix_acl_access";
    const DEFAULT: &str = "system.posix_acl_default";
    let directory = tempfile::tempdir().unwrap();
    let plain = directory.path().join("plain.srx");
    let custom = directory.path().join("custom.srx");
    let original = b"fn example(){}";
    for path in [&plain, &custom] {
        fs::write(path, original).unwrap();
        assert_eq!(xattr::get(path, ACCESS).unwrap(), None);
    }
    let owner = fs::metadata(&custom).unwrap().uid();
    let other_user = if owner == 0 {
        65534
    } else {
        0
    };
    let custom_acl = named_user_acl(other_user, 0o4);
    xattr::set(&custom, ACCESS, &custom_acl).unwrap();
    let default_acl = named_user_acl(other_user, 0o6);
    xattr::set(directory.path(), DEFAULT, &default_acl).unwrap();

    for (path, expected_acl) in [
        (&plain, None),
        (&custom, Some(custom_acl)),
    ] {
        let mode = fs::metadata(path).unwrap().mode();
        let result = command()
            .arg("--write")
            .arg(path)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        assert_ne!(fs::read(path).unwrap(), original);
        assert_eq!(fs::metadata(path).unwrap().mode(), mode);
        assert_eq!(xattr::get(path, ACCESS).unwrap(), expected_acl);
    }
}

#[cfg(target_os = "linux")]
fn named_user_acl(uid: u32, permissions: u16) -> Vec<u8> {
    // Linux's POSIX ACL xattr format uses version 2, then little-endian entries
    // for the owner, named user, owning group, mask and other, in that order.
    let mut acl = 2_u32.to_le_bytes().to_vec();
    for (tag, permission, id) in [
        (0x01_u16, 0o6_u16, u32::MAX),
        (0x02, permissions, uid),
        (0x04, 0o0, u32::MAX),
        (0x10, 0o4, u32::MAX),
        (0x20, 0o0, u32::MAX),
    ] {
        acl.extend_from_slice(&tag.to_le_bytes());
        acl.extend_from_slice(&permission.to_le_bytes());
        acl.extend_from_slice(&id.to_le_bytes());
    }
    acl
}

#[test]
fn write_rejects_links_and_invalid_input_without_changing_any_files() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("main.srx");
    let original = "fn example(){}";
    fs::write(&path, original).unwrap();
    let linked = directory.path().join("symbolic.srx");
    symlink(&path, &linked).unwrap();
    let rejected = command()
        .arg("--write")
        .arg(&linked)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert!(linked.symlink_metadata().unwrap().is_symlink());
    let hard_linked = directory.path().join("hard.srx");
    fs::hard_link(&path, &hard_linked).unwrap();
    let rejected = command()
        .arg("--write")
        .arg(&path)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert_eq!(
        fs::read_to_string(&hard_linked).unwrap(),
        original
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), original);

    let broken = directory.path().join("broken.srx");
    fs::write(&broken, "fn broken(").unwrap();
    let rejected = command()
        .arg("--write")
        .arg(&broken)
        .output()
        .unwrap();
    assert!(!rejected.status.success());
    assert_eq!(fs::read_to_string(broken).unwrap(), "fn broken(");
    assert!(
        !command()
            .args(["--write", "-"])
            .output()
            .unwrap()
            .status
            .success()
    );
    assert!(
        !command()
            .args(["--write", "--check"])
            .arg(&path)
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn signed_literals_keep_their_sign_in_refinements_patterns_and_expressions() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("signed.srx");
    fs::write(&path, "value I(int) where -9223372036854775808..=0;fn select(x:I)->I{match x{-17=>-9223372036854775808,_=>-0}}\n").unwrap();
    let first = command().arg(&path).output().unwrap();
    assert!(first.status.success(), "{first:?}");
    let text = String::from_utf8(first.stdout.clone()).unwrap();
    assert!(text.contains("-17 => -9223372036854775808"));
    assert!(text.contains("_ => -0"));
    fs::write(&path, &first.stdout).unwrap();
    let second = command()
        .arg(&path)
        .arg("--check")
        .output()
        .unwrap();
    assert!(second.status.success(), "{second:?}");
}

#[test]
fn stdin_preserves_literal_bytes_and_file_inputs_are_bounded() {
    let mut child = command()
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"fn f()->Text{\"a  b\"} // end")
        .unwrap();
    let result = child.wait_with_output().unwrap();
    assert!(result.status.success(), "{result:?}");
    assert_eq!(
        result.stdout,
        b"fn f() -> Text {\n    \"a  b\"\n} // end\n"
    );

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("oversized.srx");
    fs::File::create(&path)
        .unwrap()
        .set_len(syrox_lang::MAX_SOURCE_BYTES as u64 + 1)
        .unwrap();
    for path in [
        path.as_path(),
        directory.path(),
        std::path::Path::new("/dev/null"),
    ] {
        let result = command().arg(path).output().unwrap();
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("regular source file"));
    }
}

#[test]
fn formats_public_and_private_module_bindings_and_platform_conditions() {
    let mut child = command()
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"pub let target:Platform=pkgs.forPlatform{system=\"linux-x86_64\";libc=\"musl\";};let selected=if target.libc==\"musl\"{Recipe{}}else{std::Recipe{}};").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    let formatted = String::from_utf8(output.stdout).unwrap();
    assert!(formatted.contains("pub let target: Platform"));
    assert!(formatted.contains("let selected = if"));
    assert!(formatted.contains("std::Recipe"));
}
