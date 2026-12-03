use std::fs::{File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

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
            target.replace(formatted.as_bytes())?;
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

    fn replace(&self, bytes: &[u8]) -> Result<(), String> {
        let parent = self
            .path
            .parent()
            .expect("target is relative to the retained directory");
        let mut staged =
            tempfile::NamedTempFile::new_in(parent).map_err(|error| error.to_string())?;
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
        staged
            .persist(&self.path)
            .map_err(|error| error.error.to_string())?;
        Ok(())
    }
}

fn preserve_metadata(source: &File, staged: &File, permissions: Permissions) -> io::Result<()> {
    for name in source.list_xattr()? {
        if name.as_encoded_bytes().starts_with(b"user.") {
            let value = source.get_xattr(&name)?.ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "an extended attribute disappeared while formatting",
                )
            })?;
            staged.set_xattr(&name, &value)?;
        }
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
