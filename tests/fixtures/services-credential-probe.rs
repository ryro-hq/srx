//! Static VM-only Services payload. Never reports credential contents.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

fn sentinel(seed: &str) -> io::Result<Vec<u8>> {
    if seed.len() != 32 || !seed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(io::Error::other("invalid test seed"));
    }
    // Deliberately binary and generated for this run. The public test seed is
    // not a credential and the resulting bytes are not embedded in the binary.
    Ok(seed
        .bytes()
        .map(|byte| {
            if byte.is_ascii_digit() {
                b'k' + (byte - b'0')
            } else {
                b'u' + (byte.to_ascii_lowercase() - b'a')
            }
        })
        .chain([0, 255, 10])
        .collect())
}

fn reader(path: &str, seed: &str) -> io::Result<()> {
    let directory = std::env::var_os("CREDENTIALS_DIRECTORY")
        .ok_or_else(|| io::Error::other("credential directory not forwarded"))?;
    if PathBuf::from(directory).join("token") != Path::new(path) {
        return Err(io::Error::other(
            "unexpected credential argument path",
        ));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(128)
        .read_to_end(&mut bytes)?;
    if bytes != sentinel(seed)?
        || OpenOptions::new().write(true).open(path).is_ok()
        || fs::set_permissions(path, fs::Permissions::from_mode(0o600)).is_ok()
    {
        return Err(io::Error::other(
            "credential differs or is writable",
        ));
    }
    // The journal audit must find this harmless witness even in a binary MESSAGE.
    io::stdout().write_all(b"\xffservice-credential-reader-confirmed\n")?;
    fs::write("reader-ok", b"verified")
}

fn neighbor(reader_unit: &str) -> io::Result<()> {
    if std::env::var_os("CREDENTIALS_DIRECTORY").is_some()
        || [
            PathBuf::from("/syrox/secrets/probe/token"),
            Path::new("/run/credentials")
                .join(reader_unit)
                .join("token"),
            Path::new("/etc/syrox/credentials")
                .join(reader_unit)
                .join("token"),
        ]
        .iter()
        .any(|path| File::open(path).is_ok())
    {
        return Err(io::Error::other(
            "neighbor received or opened a credential",
        ));
    }
    println!("service-credential-neighbor-confirmed");
    fs::write("neighbor-ok", b"verified")
}

fn main() -> io::Result<()> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    match args.as_slice() {
        [mode, seed] if mode == "generate" => return io::stdout().write_all(&sentinel(seed)?),
        [mode, path, seed] if mode == "reader" => reader(path, seed)?,
        [mode, reader_unit] if mode == "neighbor" => neighbor(reader_unit)?,
        _ => {
            return Err(io::Error::other(
                "invalid credential probe arguments",
            ));
        }
    }
    loop {
        std::thread::park();
    }
}
