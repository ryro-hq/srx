//! Host-directory grants and systemd's private, per-invocation credential files.
//! A grant is created by the administrator, never by a plan or project.

use crate::cancellation::Cancellation;
use crate::platform::linux::fd::{self, FileType, sealed_file};
use crate::systemd::{SystemdScope, SystemdUnitName};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::File;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::Instant;
use syrox_system::descriptor::open_path_resolved;

const HOST_DIRECTORY: &str = "/etc/syrox/credentials";
const MAX_UNIT_BYTES: u64 = 512 * 1024;
const NO_LINKS: u64 = libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
const BENEATH: u64 = NO_LINKS | libc::RESOLVE_BENEATH;
pub(crate) const ENVIRONMENT: &str = crate::deployment::manifest::encoding::CREDENTIALS_DIRECTORY;

#[derive(Debug, thiserror::Error)]
pub(crate) enum CredentialError {
    #[error("service credentials require the system systemd manager")]
    Scope,
    #[error("missing or inadmissible service credential at {0}")]
    Source(PathBuf),
    #[error("service credentials exceed the per-unit byte limit")]
    Limit,
    #[error("service credential check cancelled or timed out")]
    Interrupted,
}

pub(crate) fn host_source(unit: &SystemdUnitName, name: &str) -> String {
    format!("{HOST_DIRECTORY}/{}/{name}", unit.as_str())
}

pub(super) fn sandbox_directory(service: &str) -> String {
    format!(
        "{}{service}",
        crate::deployment::manifest::encoding::SECRET_DIRECTORY_PREFIX
    )
}

pub(super) fn check_host_sources(
    scope: &SystemdScope,
    unit: &SystemdUnitName,
    names: &BTreeSet<String>,
    cancel: &Cancellation,
    deadline: Instant,
) -> Result<(), CredentialError> {
    let Some(first) = names.first() else {
        return Ok(());
    };
    if !matches!(scope, SystemdScope::System) {
        return Err(CredentialError::Scope);
    }
    // Check every ancestor: checking only the leaf directory would let an
    // untrusted writer of an ancestor replace a grant.
    let refuse = || CredentialError::Source(host_source(unit, first).into());
    let root = open_path_resolved(None, Path::new("/"), true, NO_LINKS).map_err(|_| refuse())?;
    if !trusted_directory(&root, 0) {
        return Err(refuse());
    }
    let directory = Path::new(HOST_DIRECTORY)
        .iter()
        .skip(1)
        .chain(std::iter::once(OsStr::new(unit.as_str())))
        .try_fold(root, |parent, name| {
            protected_directory(parent.as_fd(), Path::new(name), 0).ok_or_else(refuse)
        })?;
    let mut total = 0;
    for name in names {
        if cancel.is_cancelled() || Instant::now() >= deadline {
            return Err(CredentialError::Interrupted);
        }
        total += source_size(directory.as_fd(), name, 0)
            .ok_or_else(|| CredentialError::Source(host_source(unit, name).into()))?;
        if total > MAX_UNIT_BYTES {
            return Err(CredentialError::Limit);
        }
    }
    Ok(())
}

fn trusted_directory(directory: &File, owner: u32) -> bool {
    fd::metadata(directory.as_fd())
        .is_ok_and(|metadata| metadata.owner() == owner && metadata.mode() & 0o022 == 0)
}

fn protected_directory(parent: BorrowedFd<'_>, name: &Path, owner: u32) -> Option<File> {
    let directory = open_path_resolved(Some(parent), name, true, BENEATH).ok()?;
    trusted_directory(&directory, owner).then_some(directory)
}

fn source_size(parent: BorrowedFd<'_>, name: &str, owner: u32) -> Option<u64> {
    if !crate::config::secrets::valid_name(name) {
        return None;
    }
    let file = open_path_resolved(Some(parent), Path::new(name), false, BENEATH).ok()?;
    let meta = fd::metadata(file.as_fd()).ok()?;
    (meta.file_type() == FileType::Regular
        && meta.owner() == owner
        && meta.links() == 1
        && meta.mode() & 0o7777 == 0o400
        && (1..=sealed_file::MAX_SECRET_BYTES).contains(&meta.size()))
    .then_some(meta.size())
}

/// Capture only the selected names, not the entire credential directory. Only
/// the authenticated Services worker calls this, after observing the loaded unit.
pub(crate) fn capture_delivered(
    unit: &SystemdUnitName,
    directory: &Path,
    names: &BTreeSet<String>,
    cancel: &Cancellation,
    deadline: Instant,
) -> Option<Vec<OwnedFd>> {
    if directory.as_os_str()
        != Path::new("/run/credentials")
            .join(unit.as_str())
            .as_os_str()
    {
        return None;
    }
    capture(directory, names, cancel, deadline)
}

fn capture(
    directory: &Path,
    names: &BTreeSet<String>,
    cancel: &Cancellation,
    deadline: Instant,
) -> Option<Vec<OwnedFd>> {
    let directory = open_path_resolved(None, directory, true, NO_LINKS).ok()?;
    let mut available = MAX_UNIT_BYTES;
    names
        .iter()
        .map(|name| {
            if !crate::config::secrets::valid_name(name)
                || cancel.is_cancelled()
                || Instant::now() >= deadline
            {
                return None;
            }
            let entry = open_path_resolved(
                Some(directory.as_fd()),
                Path::new(name),
                false,
                BENEATH,
            )
            .ok()?;
            let meta = fd::metadata(entry.as_fd()).ok()?;
            if meta.file_type() != FileType::Regular
                || meta.links() != 1
                || !(1..=sealed_file::MAX_SECRET_BYTES.min(available)).contains(&meta.size())
            {
                return None;
            }
            // Reopen exactly the checked object, not the pathname supplied by
            // systemd. The resulting anonymous file is the existing native
            // runtime's bounded, read-only secret attachment.
            let source = File::open(format!("/proc/self/fd/{}", entry.as_raw_fd())).ok()?;
            let snapshot = sealed_file::snapshot(source, cancel, meta.size()).ok()?;
            if snapshot.metadata().ok()?.len() != meta.size() || Instant::now() >= deadline {
                return None;
            }
            available -= meta.size();
            Some(snapshot.into())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Read as _;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::time::Duration;

    fn write(path: &Path, bytes: &[u8], mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn source_grants_reject_missing_links_wrong_owner_insecure_modes_and_invalid_size() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("unit");
        fs::create_dir(&directory).unwrap();
        let root = File::open(root.path()).unwrap();
        let owner = fd::effective_uid();
        let unit = protected_directory(root.as_fd(), Path::new("unit"), owner).unwrap();
        let file = directory.join("token");
        assert!(source_size(unit.as_fd(), "token", owner).is_none());
        write(&file, b"probe", 0o400);
        assert_eq!(source_size(unit.as_fd(), "token", owner), Some(5));
        assert!(source_size(unit.as_fd(), "token", owner.wrapping_add(1)).is_none());
        assert!(source_size(unit.as_fd(), "../token", owner).is_none());
        let link = directory.join("link");
        symlink(&file, &link).unwrap();
        assert!(source_size(unit.as_fd(), "link", owner).is_none());
        fs::remove_file(&link).unwrap();
        fs::hard_link(&file, &link).unwrap();
        assert!(source_size(unit.as_fd(), "token", owner).is_none());
        fs::remove_file(link).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
        assert!(source_size(unit.as_fd(), "token", owner).is_none());
        fs::remove_file(&file).unwrap();
        write(&file, &[], 0o400);
        assert!(source_size(unit.as_fd(), "token", owner).is_none());
        fs::remove_file(&file).unwrap();
        write(&file, &[], 0o600);
        fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(sealed_file::MAX_SECRET_BYTES + 1)
            .unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
        assert!(source_size(unit.as_fd(), "token", owner).is_none());
        fs::set_permissions(directory, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(protected_directory(root.as_fd(), Path::new("unit"), owner).is_none());
    }

    #[test]
    fn launcher_captures_only_the_selected_binary_credential_and_refuses_partial_delivery() {
        let root = tempfile::tempdir().unwrap();
        let sentinel = b"synthetic\0unit\xffcredential";
        write(&root.path().join("token"), sentinel, 0o400);
        write(
            &root.path().join("unselected"),
            b"not a grant",
            0o400,
        );
        let cancel = Cancellation::default();
        let deadline = Instant::now() + Duration::from_secs(5);
        let names = BTreeSet::from(["token".into()]);
        let files = capture(root.path(), &names, &cancel, deadline).unwrap();
        assert_eq!(files.len(), 1);
        let mut received = Vec::new();
        File::from(files.into_iter().next().unwrap())
            .read_to_end(&mut received)
            .unwrap();
        assert_eq!(received.len(), sentinel.len());
        assert!(received.starts_with(sentinel));
        assert!(
            capture_delivered(
                &SystemdUnitName::new("syrox-other.service").unwrap(),
                root.path(),
                &names,
                &cancel,
                deadline,
            )
            .is_none()
        );
        assert!(
            capture(
                root.path(),
                &BTreeSet::from(["token".into(), "missing".into()]),
                &cancel,
                deadline,
            )
            .is_none()
        );
        cancel.cancel();
        assert!(capture(root.path(), &names, &cancel, deadline).is_none());
    }
}
