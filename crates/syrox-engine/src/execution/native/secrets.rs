use super::mount;
use crate::execution::configuration::{
    MountKind, SecretDelivery, WorkerMount, valid_secret_target,
};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

const DIRECTORY: &str = "syrox/secrets";
const FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;

pub(super) fn mount_secrets(
    root: &Path,
    bindings: &[WorkerMount],
    delivery: SecretDelivery,
) -> io::Result<()> {
    let mut secrets = bindings
        .iter()
        .filter(|binding| binding.kind == MountKind::Secret)
        .peekable();
    if secrets.peek().is_none() {
        return Ok(());
    }

    if delivery == SecretDelivery::SealedSnapshot {
        // The previous role required content seals on the inode at the final path.
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "legacy Shell secret delivery requires a sealed inode; opt in to private_secret_files and relock the project",
        ));
    }

    let directory = root.join(DIRECTORY);
    fs::create_dir_all(&directory)?;
    mount(
        Some(Path::new("tmpfs")),
        &directory,
        Some(c"tmpfs"),
        FLAGS,
    )?;
    for binding in secrets {
        if !valid_secret_target(&binding.target) {
            return Err(io::Error::other("invalid secret target"));
        }
        let relative = binding
            .target
            .strip_prefix(Path::new("/").join(DIRECTORY))
            .map_err(io::Error::other)?;
        install(
            &binding.source,
            &directory.join(relative),
            delivery,
        )?;
    }
    let readonly = libc::MS_REMOUNT | libc::MS_RDONLY | FLAGS;
    if delivery != SecretDelivery::PrivateShellFile {
        return mount(None, &directory, None, readonly);
    }
    // The file binds keep their unlinked inodes alive. Remount this directory
    // view read-only; a superblock-wide read-only transition can return EBUSY.
    mount(None, &directory, None, libc::MS_BIND | readonly)?;
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&directory)?;
    if !private_readonly_mount(&root)? {
        return Err(io::Error::other(
            "private Shell secret directory mount flags unavailable",
        ));
    }
    Ok(())
}

fn install(source: &Path, destination: &Path, delivery: SecretDelivery) -> io::Result<()> {
    let mut input = File::open(source)?;
    crate::platform::linux::fd::sealed_file::validate(input.as_fd())?;
    let length = input.metadata()?.len();
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::other("invalid secret target"))?;
    fs::create_dir_all(parent)?;
    if delivery == SecretDelivery::PrivateShellFile {
        // Bind while the staging inode still has a name on our private tmpfs.
        // Once unlinked, only its read-only mount remains visible to the payload.
        let mut staged = tempfile::NamedTempFile::new_in(parent)?;
        copy_secret(&mut input, staged.as_file_mut(), length)?;
        let written = staged.as_file().metadata()?;
        File::create_new(destination)?;
        mount(
            Some(staged.path()),
            destination,
            None,
            libc::MS_BIND,
        )?;
        staged.close()?;
        mount(
            None,
            destination,
            None,
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | FLAGS,
        )?;
        let delivered = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(destination)?;
        let actual = delivered.metadata()?;
        if actual.dev() != written.dev()
            || actual.ino() != written.ino()
            || !actual.is_file()
            || actual.nlink() != 0
            || actual.mode() & 0o7777 != 0o400
            || actual.uid() != crate::platform::linux::fd::effective_uid()
            || actual.len() != length
            || !private_readonly_mount(&delivered)?
        {
            return Err(io::Error::other(
                "private Shell secret file contract unavailable",
            ));
        }
        return Ok(());
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(destination)?;
    copy_secret(&mut input, &mut output, length)
}

fn copy_secret(input: &mut File, output: &mut File, length: u64) -> io::Result<()> {
    if io::copy(input, output)? != length {
        return Err(io::Error::other("incomplete secret snapshot"));
    }
    output.set_permissions(Permissions::from_mode(0o400))
}

fn private_readonly_mount(file: &File) -> io::Result<bool> {
    let mut info = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: the file descriptor is live and fstatvfs initializes info on success.
    if unsafe { libc::fstatvfs(file.as_raw_fd(), info.as_mut_ptr()) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fstatvfs succeeded.
    let flags = unsafe { info.assume_init() }.f_flag;
    let required = libc::ST_RDONLY | libc::ST_NOSUID | libc::ST_NODEV | libc::ST_NOEXEC;
    Ok(flags & required == required)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Run the test binary in a disposable private mount namespace. This exercises
    // the same mount, copy, unlink and verification path used by the worker.
    #[test]
    #[ignore = "requires a private Linux mount namespace with tmpfs and bind mounts"]
    fn private_shell_files_rotate_without_leaking_descriptors() {
        use syrox_system::descriptor::sealed::snapshot_bytes;
        fn open_fds() -> usize {
            fs::read_dir("/proc/self/fd").unwrap().count()
        }
        let root = tempfile::tempdir().unwrap();
        let versions: [&[u8]; 2] = [
            b"fixture-one\0\xff",
            b"fixture-two\xff\0",
        ];
        let path = Path::new("/syrox/secrets/owner/token");
        let mut mounted = Vec::new();
        for (index, bytes) in versions.iter().enumerate() {
            let session = root.path().join(index.to_string());
            fs::create_dir(&session).unwrap();
            mount_secrets(&session, &[], SecretDelivery::SealedSnapshot).unwrap();
            assert!(!session.join(DIRECTORY).exists());
            let snapshot = snapshot_bytes(bytes, || Ok(())).unwrap();
            let mounts = [WorkerMount {
                kind: MountKind::Secret,
                source: format!("/proc/self/fd/{}", snapshot.as_raw_fd()).into(),
                target: path.into(),
            }];
            let count = open_fds();
            assert!(mount_secrets(&session, &mounts, SecretDelivery::SealedSnapshot).is_err());
            assert!(!session.join(DIRECTORY).exists());
            mount_secrets(
                &session,
                &mounts,
                SecretDelivery::PrivateShellFile,
            )
            .unwrap();
            assert_eq!(open_fds(), count);
            drop(snapshot);
            mounted.push(session);
            for (session, expected) in mounted.iter().zip(versions) {
                let target = session.join(path.strip_prefix("/").unwrap());
                let stat = fs::metadata(&target).unwrap();
                // This tmpfs is private to this delivery. Even a directory FD
                // to another view of it would give the payload an extra alias.
                for descriptor in fs::read_dir("/proc/self/fd").unwrap() {
                    let metadata = fs::metadata(descriptor.unwrap().path()).unwrap();
                    assert_ne!(
                        metadata.dev(),
                        stat.dev(),
                        "retained secret tmpfs descriptor"
                    );
                }
                let directory = session.join(DIRECTORY);
                assert!(private_readonly_mount(&File::open(&directory).unwrap()).unwrap());
                let create = File::create_new(directory.join("unexpected")).unwrap_err();
                assert_eq!(create.raw_os_error(), Some(libc::EROFS));
                let owners: Vec<_> = fs::read_dir(&directory)
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name())
                    .collect();
                assert_eq!(owners, [std::ffi::OsString::from("owner")]);
                let file = File::open(&target).unwrap();
                assert!(stat.is_file());
                assert_eq!(
                    stat.uid(),
                    crate::platform::linux::fd::effective_uid()
                );
                assert_eq!((stat.nlink(), stat.mode() & 0o7777), (0, 0o400));
                let names: Vec<_> = fs::read_dir(target.parent().unwrap())
                    .unwrap()
                    .map(|entry| entry.unwrap().file_name())
                    .collect();
                assert_eq!(names, [std::ffi::OsString::from("token")]);
                assert!(private_readonly_mount(&file).unwrap());
                assert_eq!(fs::read(&target).unwrap(), expected);
                let write_error = OpenOptions::new()
                    .write(true)
                    .open(&target)
                    .unwrap_err();
                assert!(matches!(
                    write_error.raw_os_error(),
                    Some(libc::EROFS | libc::EACCES)
                ));
            }
        }
        for session in mounted {
            let directory = super::super::text(&session.join(DIRECTORY)).unwrap();
            // SAFETY: this test owns the tmpfs subtree in its disposable namespace.
            let detached = unsafe { libc::umount2(directory.as_ptr(), libc::MNT_DETACH) };
            assert_eq!(detached, 0);
        }
    }

    #[test]
    fn installs_only_sealed_snapshots_without_overwriting() {
        let directory = tempfile::tempdir().unwrap();
        let plain = directory.path().join("plain");
        let target = directory.path().join("service/token");
        let bytes = b"synthetic\0credential\xff";
        fs::write(&plain, bytes).unwrap();
        assert!(install(&plain, &target, SecretDelivery::PrivateShellFile).is_err());
        assert!(!target.exists());
        assert!(install(&plain, &target, SecretDelivery::SystemdCredential).is_err());
        assert!(!target.exists());

        let snapshot = syrox_system::descriptor::sealed::snapshot_bytes(bytes, || Ok(())).unwrap();
        let source = format!("/proc/self/fd/{}", snapshot.as_raw_fd());
        install(
            Path::new(&source),
            &target,
            SecretDelivery::SystemdCredential,
        )
        .unwrap();
        assert!(
            install(
                Path::new(&source),
                &target,
                SecretDelivery::SystemdCredential
            )
            .is_err()
        );
        assert_eq!(
            fs::metadata(&target)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        assert_eq!(fs::read(target).unwrap(), bytes);
    }
}
