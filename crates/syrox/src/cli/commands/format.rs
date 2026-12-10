use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::fs::{File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read as _, Seek as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use rustix::fs::{CWD, RenameFlags, renameat_with};
use syrox_lang::{
    MAX_SOURCE_BYTES, formatter::FormatError, formatter::format_source, source::Source,
};
use xattr::FileExt as _;

const ACCESS_ACL: &str = "system.posix_acl_access";

#[derive(Debug, clap::Args)]
pub(crate) struct Arguments {
    /// Source file, or - to read standard input. The default writes to stdout.
    path: PathBuf,
    /// Emit no text and fail if the input is not already formatted.
    #[arg(long)]
    check: bool,
    /// Replace the source file in place; requires a regular, singly linked file.
    #[arg(long, conflicts_with = "check")]
    write: bool,
}

pub(crate) fn run(arguments: &Arguments) -> ExitCode {
    match execute(arguments) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("srx fmt: {error}");
            ExitCode::FAILURE
        }
    }
}

fn execute(arguments: &Arguments) -> Result<bool, String> {
    execute_source(arguments).map_err(|error| format!("{}: {error}", arguments.path.display()))
}

fn execute_source(arguments: &Arguments) -> Result<bool, String> {
    let target = arguments
        .write
        .then(|| WriteTarget::open(&arguments.path))
        .transpose()?;
    let text = if let Some(target) = &target {
        read_source(&target.file)?
    } else if arguments.path == Path::new("-") {
        read_source(io::stdin().lock())?
    } else {
        let file = open_source(&arguments.path, false)?;
        read_source(file)?
    };
    let source = Source::new(
        arguments.path.to_string_lossy().as_ref(),
        text.as_str(),
    )
    .map_err(|error| error.to_string())?;
    let formatted = format_source(&source).map_err(|error| match error {
        FormatError::Syntax(diagnostics) => diagnostics
            .iter()
            .map(|diagnostic| diagnostic.render(&source))
            .collect::<Vec<_>>()
            .join("\n"),
        other => other.to_string(),
    })?;
    if arguments.check {
        if text != formatted {
            eprintln!("{}: formatting differs", arguments.path.display());
            return Ok(false);
        }
    } else if let Some(target) = target {
        if text != formatted {
            let staged = target.stage(formatted.as_bytes())?;
            target.publish(staged, &text)?;
        }
    } else {
        io::stdout()
            .lock()
            .write_all(formatted.as_bytes())
            .map_err(|error| format!("cannot write formatted source: {error}"))?;
    }
    Ok(true)
}

fn open_source(path: &Path, no_follow: bool) -> Result<File, String> {
    let flags = libc::O_NONBLOCK
        | libc::O_CLOEXEC
        | if no_follow {
            libc::O_NOFOLLOW
        } else {
            0
        };
    let file = OpenOptions::new()
        .read(true)
        .write(no_follow)
        .custom_flags(flags)
        .open(path)
        .map_err(|error| error.to_string())?;
    let metadata = file
        .metadata()
        .map_err(|error| error.to_string())?;
    if !metadata.is_file() || metadata.len() > MAX_SOURCE_BYTES as u64 {
        return Err(format!(
            "expected a regular source file of at most {MAX_SOURCE_BYTES} bytes"
        ));
    }
    Ok(file)
}

fn read_source(reader: impl io::Read) -> Result<String, String> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_SOURCE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > MAX_SOURCE_BYTES {
        return Err(format!("source exceeds {MAX_SOURCE_BYTES} bytes"));
    }
    String::from_utf8(bytes).map_err(|error| format!("source is not UTF-8: {error}"))
}

struct WriteTarget {
    _directory: File,
    path: PathBuf,
    file: File,
    original: Metadata,
}

struct WriteLease<'a> {
    file: &'a File,
    signal: signal_hook::SigId,
    interrupted: Arc<AtomicBool>,
}

impl<'a> WriteLease<'a> {
    fn acquire(file: &'a File) -> io::Result<Self> {
        let interrupted = Arc::new(AtomicBool::new(false));
        let signal = signal_hook::flag::register(libc::SIGIO, Arc::clone(&interrupted))?;
        if let Err(error) = lease_command(file, libc::F_SETLEASE, libc::F_WRLCK) {
            signal_hook::low_level::unregister(signal);
            return Err(error);
        }
        Ok(Self {
            file,
            signal,
            interrupted,
        })
    }

    fn unbroken(&self) -> bool {
        !self.interrupted.load(Ordering::SeqCst)
            && matches!(
                lease_command(self.file, libc::F_GETLEASE, 0),
                Ok(libc::F_WRLCK)
            )
    }
}

impl Drop for WriteLease<'_> {
    fn drop(&mut self) {
        let _ = lease_command(self.file, libc::F_SETLEASE, libc::F_UNLCK);
        signal_hook::low_level::unregister(self.signal);
    }
}

#[expect(
    unsafe_code,
    reason = "Linux file leases use the integer form of fcntl"
)]
fn lease_command(file: &File, command: i32, lock: i32) -> io::Result<i32> {
    // SAFETY: the File owns a live descriptor and these commands take an integer.
    let result = unsafe { libc::fcntl(file.as_raw_fd(), command, lock) };
    if result == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

impl WriteTarget {
    fn open(path: &Path) -> Result<Self, String> {
        if path == Path::new("-") {
            return Err("--write requires a file, not standard input".into());
        }
        let name = path
            .file_name()
            .ok_or("--write requires a file name")?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(parent)
            .map_err(|error| format!("cannot open parent directory: {error}"))?;
        // Keep every open and the final rename relative to the same directory,
        // even if an ancestor is moved while formatting the file.
        let path = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name);
        let file = open_source(&path, true)?;
        let original = file
            .metadata()
            .map_err(|error| error.to_string())?;
        if original.nlink() != 1 || original.mode() & 0o7000 != 0 {
            return Err("--write requires a singly linked file with ordinary permissions".into());
        }
        Ok(Self {
            _directory: directory,
            path,
            file,
            original,
        })
    }

    fn stage(&self, bytes: &[u8]) -> Result<tempfile::NamedTempFile, String> {
        let parent = self
            .path
            .parent()
            .expect("target is relative to the retained directory");
        let mut staged = tempfile::Builder::new()
            .prefix(".srx-fmt-")
            .tempfile_in(parent)
            .map_err(|error| error.to_string())?;
        let metadata = staged
            .as_file()
            .metadata()
            .map_err(|error| error.to_string())?;
        if metadata.uid() != self.original.uid() || metadata.gid() != self.original.gid() {
            return Err("--write cannot preserve the file owner and group".into());
        }
        staged
            .write_all(bytes)
            .map_err(|error| error.to_string())?;
        preserve_metadata(
            &self.file,
            staged.as_file(),
            self.original.permissions(),
        )
        .map_err(|error| {
            format!("cannot preserve file permissions or extended metadata: {error}")
        })?;
        staged
            .as_file()
            .sync_all()
            .map_err(|error| error.to_string())?;
        let current = self
            .path
            .symlink_metadata()
            .map_err(|error| error.to_string())?;
        if (
            current.dev(),
            current.ino(),
            current.len(),
            current.ctime(),
            current.ctime_nsec(),
        ) != (
            self.original.dev(),
            self.original.ino(),
            self.original.len(),
            self.original.ctime(),
            self.original.ctime_nsec(),
        ) {
            return Err("source changed while formatting; retry".into());
        }
        Ok(staged)
    }

    fn publish(
        &self,
        mut staged: tempfile::NamedTempFile,
        original_text: &str,
    ) -> Result<(), String> {
        // A writer holding the old inode could otherwise save after verification
        // and lose those bytes when the last name of that inode is removed.
        let lease = WriteLease::acquire(&self.file).map_err(|error| {
            format!("cannot acquire an exclusive lease to format this file: {error}")
        })?;
        // An exchange retains the entry actually displaced at the commit point.
        // Plain rename would unlink a save made after stage() checked the name.
        let swap = |other: &Path| renameat_with(CWD, other, CWD, &self.path, RenameFlags::EXCHANGE);
        swap(staged.path()).map_err(|error| format!("cannot exchange formatted file: {error}"))?;
        staged.disable_cleanup(true);

        let reason = match self.verify_displaced(&staged, original_text) {
            Ok(true) if lease.unbroken() => {
                // The formatted file is already visible. A cleanup failure must
                // identify the previous version after our directory fd closes.
                return std::fs::remove_file(staged.path()).map_err(|error| {
                    format!(
                        "formatted file was published, but could not remove the previous version at {}: {error}",
                        recovery_path(staged.path()).display()
                    )
                });
            }
            Ok(_) => "source changed or was opened while formatting".to_owned(),
            Err(error) => format!("cannot verify the displaced source: {error}"),
        };

        // Restore the concurrent save if our formatted file is still there.
        // Keep both entries on every conflict: even a third save between this
        // observation and the second exchange remains recoverable.
        let ours = staged.as_file().metadata();
        let visible = self.path.symlink_metadata();
        let restored = matches!((ours, visible), (Ok(a), Ok(b)) if
            (a.dev(), a.ino()) == (b.dev(), b.ino()))
            && swap(staged.path()).is_ok();
        let outcome = if restored {
            "restored the displaced file"
        } else {
            "kept the current destination"
        };
        Err(format!(
            "{reason}; {outcome}; additional version at {}",
            recovery_path(staged.path()).display()
        ))
    }

    fn verify_displaced(
        &self,
        staged: &tempfile::NamedTempFile,
        original_text: &str,
    ) -> Result<bool, String> {
        // Rename changes ctime. Check the identity, remaining metadata and bytes
        // of the displaced file, including saves that preserve length and mtime.
        let old = staged
            .path()
            .symlink_metadata()
            .map_err(|e| e.to_string())?;
        let original = &self.original;
        if (old.dev(), old.ino()) != (original.dev(), original.ino())
            || old.nlink() != 1
            || old.mode() != original.mode()
            || (old.uid(), old.gid()) != (original.uid(), original.gid())
            || old.len() != original.len()
            || (old.mtime(), old.mtime_nsec()) != (original.mtime(), original.mtime_nsec())
        {
            return Ok(false);
        }
        let mut source = &self.file;
        source
            .rewind()
            .map_err(|error| error.to_string())?;
        Ok(read_source(source)? == original_text
            && same_extended_metadata(source, staged.as_file())
                .map_err(|error| error.to_string())?)
    }
}

fn recovery_path(staged: &Path) -> PathBuf {
    let parent = staged.parent().expect("staged file has a parent");
    std::fs::read_link(parent)
        .unwrap_or_else(|_| parent.to_owned())
        .join(
            staged
                .file_name()
                .expect("staged file has a name"),
        )
}

fn user_attribute_names(file: &File) -> io::Result<BTreeSet<OsString>> {
    Ok(file
        .list_xattr()?
        .filter(|name| name.as_encoded_bytes().starts_with(b"user."))
        .collect())
}

fn user_attribute(file: &File, name: &OsStr) -> io::Result<Vec<u8>> {
    file.get_xattr(name)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "an extended attribute disappeared while formatting",
        )
    })
}

fn same_extended_metadata(source: &File, staged: &File) -> io::Result<bool> {
    let names = user_attribute_names(source)?;
    if names != user_attribute_names(staged)? || access_acl(source)? != access_acl(staged)? {
        return Ok(false);
    }
    for name in names {
        if user_attribute(source, &name)? != user_attribute(staged, &name)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn preserve_metadata(source: &File, staged: &File, permissions: Permissions) -> io::Result<()> {
    for name in user_attribute_names(source)? {
        staged.set_xattr(&name, &user_attribute(source, &name)?)?;
    }
    // Setting the access ACL also sets the corresponding mode bits on Linux.
    if let Some(acl) = access_acl(source)? {
        return staged.set_xattr(ACCESS_ACL, &acl);
    }
    // Drop any inherited ACL before chmod can widen its effective permissions.
    if access_acl(staged)?.is_some() {
        staged.remove_xattr(ACCESS_ACL)?;
    }
    staged.set_permissions(permissions)
}

fn access_acl(file: &File) -> io::Result<Option<Vec<u8>>> {
    match file.get_xattr(ACCESS_ACL) {
        // Some filesystems support user attributes without POSIX ACLs.
        Err(error) if error.kind() == io::ErrorKind::Unsupported => Ok(None),
        result => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_with_an_open_descriptor_keeps_the_named_inode() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.srx");
        std::fs::write(&path, "fn first(){}").unwrap();
        let target = WriteTarget::open(&path).unwrap();
        let staged = target.stage(b"fn first() {}\n").unwrap();
        let mut editor = OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap();
        assert!(target.publish(staged, "fn first(){}").is_err());
        editor.write_all(b"fn other(){}").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"fn other(){}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn publish_preserves_a_save_after_the_final_metadata_check() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("main.srx");
        let before = "fn first(){}";
        for atomic_save in [true, false] {
            std::fs::write(&path, before).unwrap();
            let target = WriteTarget::open(&path).unwrap();
            let staged = target.stage(b"fn first() {}\n").unwrap();
            let recovery = recovery_path(staged.path());
            let newer = "fn other(){}";
            if atomic_save {
                let save = dir.path().join("editor-save");
                std::fs::write(&save, newer).unwrap();
                std::fs::rename(save, &path).unwrap();
            } else {
                std::fs::write(&path, newer).unwrap();
                target
                    .file
                    .set_modified(target.original.modified().unwrap())
                    .unwrap();
            }
            let error = target.publish(staged, before).unwrap_err();
            assert!(
                error.contains("restored the displaced file"),
                "{error}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), newer);
            drop(target);
            assert!(
                error.contains(recovery.to_str().unwrap()),
                "{error}"
            );
            assert_eq!(
                std::fs::read(recovery).unwrap(),
                b"fn first() {}\n"
            );
        }
    }
}
