//! Bounded inspection of a compressed tar received as a source.
//!
//! Paths, entry types and expanded size are checked before the archive is used.
//! Inspection neither extracts files nor authorizes execution of their contents.

use std::collections::{BTreeMap, BTreeSet};
use std::io::BufReader;
use std::io::{self, Read};

use flate2::read::MultiGzDecoder;
use thiserror::Error;

use crate::store::{ContentDigest, Store, StoreError};

pub(crate) mod extract;
#[cfg(target_arch = "x86_64")]
mod system;
#[cfg(target_arch = "x86_64")]
pub use system::{
    SystemArchiveLimits, SystemArchiveRole, extract_system_archive, inspect_system_archive,
};

pub const MAX_ARCHIVE_ENTRIES: usize = 16_384;
pub const MAX_ARCHIVE_EXPANDED_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_ARCHIVE_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_ARCHIVE_PATH_BYTES: usize = 255;
pub const MAX_ARCHIVE_DEPTH: usize = 64;
pub const MAX_LARGE_ARCHIVE_ENTRIES: usize = 65_536;
pub const DEFAULT_LARGE_ARCHIVE_EXPANDED_BYTES: u64 = 384 * 1024 * 1024;
pub const DEFAULT_LARGE_ARCHIVE_COMPRESSED_BYTES: u64 = 32 * 1024 * 1024;
/// Limit for the decoder's internal dictionary and related buffers, separate
/// from the maximum number of bytes produced by decompression.
pub const MAX_XZ_DECODER_MEMORY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_PAX_TIMESTAMP_BYTES: usize = 128;

/// Archive admission is independent of the package name. The caller chooses a
/// format and an explicit resource envelope; neither is inferred from the URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveFormat {
    GzipTar,
    XzTar,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArchiveLimits {
    pub compressed_bytes: u64,
    pub expanded_bytes: u64,
    pub file_bytes: u64,
    pub entries: usize,
    pub decoder_memory_bytes: u64,
}

/// Private proof that a legacy or separately admitted System envelope was
/// checked. Decoder/extraction internals never select larger limits themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AdmittedArchiveLimits {
    format: ArchiveFormat,
    limits: ArchiveLimits,
    allow_aliases: bool,
}
impl AdmittedArchiveLimits {
    fn legacy(format: ArchiveFormat, limits: ArchiveLimits) -> Result<Self, ArchiveError> {
        Ok(Self {
            format,
            limits: limits.validate(format)?,
            allow_aliases: format == ArchiveFormat::XzTar,
        })
    }
}

impl ArchiveLimits {
    pub const fn small_gzip() -> Self {
        Self {
            compressed_bytes: 16 * 1024 * 1024,
            expanded_bytes: MAX_ARCHIVE_EXPANDED_BYTES,
            file_bytes: MAX_ARCHIVE_FILE_BYTES,
            entries: MAX_ARCHIVE_ENTRIES,
            decoder_memory_bytes: 0,
        }
    }

    pub const fn large_xz() -> Self {
        Self {
            compressed_bytes: DEFAULT_LARGE_ARCHIVE_COMPRESSED_BYTES,
            expanded_bytes: DEFAULT_LARGE_ARCHIVE_EXPANDED_BYTES,
            file_bytes: MAX_ARCHIVE_FILE_BYTES,
            entries: MAX_LARGE_ARCHIVE_ENTRIES,
            decoder_memory_bytes: MAX_XZ_DECODER_MEMORY_BYTES,
        }
    }

    fn validate(self, format: ArchiveFormat) -> Result<Self, ArchiveError> {
        if self.compressed_bytes == 0
            || self.compressed_bytes > crate::store::MAX_STORE_BLOB_BYTES
            || self.expanded_bytes == 0
            || self.expanded_bytes > crate::store::MAX_STORE_BLOB_BYTES
            || self.file_bytes == 0
            || self.file_bytes > self.expanded_bytes
            || self.entries == 0
            || self.entries > MAX_LARGE_ARCHIVE_ENTRIES
            || match format {
                ArchiveFormat::GzipTar => self.decoder_memory_bytes != 0,
                ArchiveFormat::XzTar => {
                    self.decoder_memory_bytes == 0
                        || self.decoder_memory_bytes > MAX_XZ_DECODER_MEMORY_BYTES
                }
            }
        {
            return Err(ArchiveError::Limit);
        }
        Ok(self)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchiveInventory {
    entries: usize,
    files: usize,
    expanded_bytes: u64,
}

impl ArchiveInventory {
    pub const fn entries(&self) -> usize {
        self.entries
    }
    pub const fn files(&self) -> usize {
        self.files
    }
    pub const fn expanded_bytes(&self) -> u64 {
        self.expanded_bytes
    }
}

#[derive(Debug, Error)]
pub enum ArchiveError {
    #[error("the verified source object is absent")]
    MissingSource,
    #[error("source archive exceeds a configured bound")]
    Limit,
    #[error("source archive is malformed or uses unsupported tar metadata")]
    InvalidTar,
    #[error("source archive contains an unsafe path, entry type or permission")]
    UnsafeEntry,
    #[error("source archive decompression or reading failed: {0}")]
    Io(#[from] io::Error),
    #[error("source archive inspection cancelled")]
    Cancelled,
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// Verifies the Store object first, then checks every compressed and expanded
/// byte without extracting any entry on the host. Only regular files and
/// directories are admitted; bounded local PAX timestamps are validated and ignored.
pub fn inspect_source_archive(
    store: &Store,
    digest: ContentDigest,
    maximum_compressed_bytes: u64,
) -> Result<ArchiveInventory, ArchiveError> {
    let mut limits = ArchiveLimits::small_gzip();
    limits.compressed_bytes = maximum_compressed_bytes;
    inspect_archive(store, digest, ArchiveFormat::GzipTar, limits)
}

/// Inspect a verified Store source using caller-selected format and bounded
/// resources. Decoder memory, tar payload bytes and transport size are distinct.
pub fn inspect_archive(
    store: &Store,
    digest: ContentDigest,
    format: ArchiveFormat,
    limits: ArchiveLimits,
) -> Result<ArchiveInventory, ArchiveError> {
    inspect_archive_with_cancellation(
        store,
        digest,
        format,
        limits,
        &crate::cancellation::Cancellation::default(),
    )
}

/// Inspect an archive, checking cancellation during Store verification and
/// throughout decompression rather than only between members.
pub fn inspect_archive_with_cancellation(
    store: &Store,
    digest: ContentDigest,
    format: ArchiveFormat,
    limits: ArchiveLimits,
    cancellation: &crate::cancellation::Cancellation,
) -> Result<ArchiveInventory, ArchiveError> {
    #[cfg(target_os = "linux")]
    {
        check_cancelled(cancellation)?;
        let limits = limits.validate(format)?;
        let lease = store.operation()?;
        let source = lease
            .open_verified_checked(digest, limits.compressed_bytes, || {
                if cancellation.is_cancelled() {
                    Err(crate::cancellation::cancellation_io())
                } else {
                    Ok(())
                }
            })
            .map_err(|error| {
                if cancellation.is_cancelled()
                    && matches!(error, StoreError::Io(ref source) if crate::cancellation::is_cancellation_io(source))
                {
                    ArchiveError::Cancelled
                } else {
                    ArchiveError::Store(error)
                }
            })?
            .ok_or(ArchiveError::MissingSource)?;
        let reader = crate::cancellation::CancellableReader {
            source,
            cancellation,
        };
        inspect_reader(reader, format, limits)
            .map_err(|error| cancelled_archive_error(error, cancellation))
    }
}

fn check_cancelled(cancellation: &crate::cancellation::Cancellation) -> Result<(), ArchiveError> {
    if cancellation.is_cancelled() {
        Err(ArchiveError::Cancelled)
    } else {
        Ok(())
    }
}

fn cancelled_archive_error(
    error: ArchiveError,
    cancellation: &crate::cancellation::Cancellation,
) -> ArchiveError {
    if cancellation.is_cancelled()
        && matches!(error, ArchiveError::Io(ref source) if crate::cancellation::is_cancellation_io(source))
    {
        ArchiveError::Cancelled
    } else {
        error
    }
}

pub(crate) fn inspect_gzip_tar(source: impl Read) -> Result<ArchiveInventory, ArchiveError> {
    inspect_reader(
        source,
        ArchiveFormat::GzipTar,
        ArchiveLimits::small_gzip(),
    )
}

pub(crate) fn inspect_gzip_tar_with_cancellation(
    source: impl Read,
    cancellation: &crate::cancellation::Cancellation,
) -> Result<ArchiveInventory, ArchiveError> {
    check_cancelled(cancellation)?;
    inspect_gzip_tar(crate::cancellation::CancellableReader {
        source,
        cancellation,
    })
    .map_err(|error| cancelled_archive_error(error, cancellation))
}

/// Separate, resource-bounded admission for xz sources. Only
/// relative aliases to regular files below the alias's directory are permitted;
/// upward traversal, directory aliases and alias chains remain forbidden.
#[cfg(test)]
pub(crate) fn inspect_large_xz_tar(source: impl Read) -> Result<ArchiveInventory, ArchiveError> {
    inspect_reader(
        source,
        ArchiveFormat::XzTar,
        ArchiveLimits::large_xz(),
    )
}

trait ArchiveSink {
    fn entry(
        &mut self,
        path: &str,
        kind: &MemberKind,
        mode: u32,
        size: u64,
        payload: &mut dyn Read,
    ) -> Result<(), ArchiveError>;
    fn finish(&mut self) -> Result<(), ArchiveError> {
        Ok(())
    }
}
struct Inspection;
impl ArchiveSink for Inspection {
    fn entry(
        &mut self,
        _: &str,
        _: &MemberKind,
        _: u32,
        _: u64,
        _: &mut dyn Read,
    ) -> Result<(), ArchiveError> {
        Ok(())
    }
}
fn inspect_reader(
    source: impl Read,
    format: ArchiveFormat,
    limits: ArchiveLimits,
) -> Result<ArchiveInventory, ArchiveError> {
    visit_reader(source, format, limits, &mut Inspection)
}
fn visit_reader(
    source: impl Read,
    format: ArchiveFormat,
    limits: ArchiveLimits,
    sink: &mut impl ArchiveSink,
) -> Result<ArchiveInventory, ArchiveError> {
    visit_admitted_reader(
        source,
        AdmittedArchiveLimits::legacy(format, limits)?,
        sink,
    )
}

fn visit_admitted_reader(
    source: impl Read,
    admitted: AdmittedArchiveLimits,
    sink: &mut impl ArchiveSink,
) -> Result<ArchiveInventory, ArchiveError> {
    let limits = admitted.limits;
    match admitted.format {
        ArchiveFormat::GzipTar => inspect_tar(
            MultiGzDecoder::new(source),
            limits,
            admitted.allow_aliases,
            sink,
        ),
        ArchiveFormat::XzTar => {
            let stream = xz2::stream::Stream::new_stream_decoder(
                limits.decoder_memory_bytes,
                xz2::stream::CONCATENATED,
            )
            .map_err(|_| ArchiveError::Limit)?;
            inspect_tar(
                xz2::bufread::XzDecoder::new_stream(BufReader::new(source), stream),
                limits,
                admitted.allow_aliases,
                sink,
            )
        }
    }
}

fn inspect_tar(
    source: impl Read,
    limits: ArchiveLimits,
    allow_aliases: bool,
    sink: &mut impl ArchiveSink,
) -> Result<ArchiveInventory, ArchiveError> {
    let mut reader =
        source.take(limits.expanded_bytes + (limits.entries as u64) * 1024 + 16 * 1024 + 1);
    let mut seen = BTreeSet::<String>::new();
    let mut regular_files = BTreeSet::<String>::new();
    let mut aliases = BTreeMap::<String, String>::new();
    let mut inventory = ArchiveInventory {
        entries: 0,
        files: 0,
        expanded_bytes: 0,
    };
    let mut header = [0_u8; 512];
    let mut zeros = 0_u8;
    let mut long_name = None;
    let mut pax_timestamps = false;
    loop {
        reader
            .read_exact(&mut header)
            .map_err(map_archive_io)?;
        if header.iter().all(|byte| *byte == 0) {
            if long_name.is_some() || pax_timestamps {
                return Err(ArchiveError::InvalidTar);
            }
            zeros += 1;
            if zeros == 2 {
                break;
            }
            continue;
        }
        if zeros != 0 {
            return Err(ArchiveError::InvalidTar);
        }
        inventory.entries += 1;
        if inventory.entries > limits.entries {
            return Err(ArchiveError::Limit);
        }
        let (path, size, kind) =
            parse_member_with_long_name(&header, allow_aliases, long_name.as_deref())?;
        if pax_timestamps && !matches!(kind, MemberKind::File | MemberKind::Directory) {
            return Err(ArchiveError::UnsafeEntry);
        }
        pax_timestamps = kind == MemberKind::PaxTimestamps;
        if pax_timestamps {
            validate_pax_timestamps(&mut reader, size)?;
        }
        if kind == MemberKind::LongName {
            long_name = Some(read_long_name(&mut reader, size)?);
        }
        if pax_timestamps || kind == MemberKind::LongName {
            inventory.expanded_bytes += size;
            if inventory.expanded_bytes > limits.expanded_bytes {
                return Err(ArchiveError::Limit);
            }
            continue;
        }
        long_name = None;
        if kind == MemberKind::GlobalComment {
            validate_global_comment(&mut reader, size, inventory.entries)?;
            inventory.expanded_bytes += size;
            if inventory.expanded_bytes > limits.expanded_bytes {
                return Err(ArchiveError::Limit);
            }
            continue;
        }
        register_member(
            (path.clone(), size, kind.clone()),
            &mut seen,
            &mut regular_files,
            &mut aliases,
            &mut inventory,
            limits.file_bytes,
        )?;
        let padded = size.checked_add(511).ok_or(ArchiveError::Limit)? / 512 * 512;
        inventory.expanded_bytes = inventory
            .expanded_bytes
            .checked_add(size)
            .ok_or(ArchiveError::Limit)?;
        if inventory.expanded_bytes > limits.expanded_bytes {
            return Err(ArchiveError::Limit);
        }
        let mode =
            u32::try_from(octal(&header[100..108])? & 0o777).expect("permission mask fits u32");
        let mut payload = reader.by_ref().take(size);
        sink.entry(&path, &kind, mode, size, &mut payload)?;
        io::copy(&mut payload, &mut io::sink()).map_err(map_archive_io)?;
        if payload.limit() != 0 {
            return Err(ArchiveError::InvalidTar);
        }
        let padding = padded - size;
        io::copy(
            &mut reader.by_ref().take(padding),
            &mut io::sink(),
        )
        .and_then(|copied| {
            if copied == padding {
                Ok(copied)
            } else {
                Err(io::Error::from(io::ErrorKind::UnexpectedEof))
            }
        })
        .map_err(map_archive_io)?;
    }
    // The two zero records must be followed only by bounded zero padding.
    let mut tail = [0_u8; 16 * 1024];
    loop {
        let read = reader.read(&mut tail).map_err(map_archive_io)?;
        if read == 0 {
            break;
        }
        if tail[..read].iter().any(|byte| *byte != 0) {
            return Err(ArchiveError::InvalidTar);
        }
    }
    if reader.limit() == 0 {
        return Err(ArchiveError::Limit);
    }
    for (path, target) in aliases {
        let full = match path.rsplit_once('/') {
            Some((parent, _)) => format!("{parent}/{target}"),
            None => target,
        };
        if !regular_files.contains(&full) {
            return Err(ArchiveError::UnsafeEntry);
        }
    }
    sink.finish()?;
    Ok(inventory)
}

fn register_member(
    (path, size, kind): (String, u64, MemberKind),
    seen: &mut BTreeSet<String>,
    regular_files: &mut BTreeSet<String>,
    aliases: &mut BTreeMap<String, String>,
    inventory: &mut ArchiveInventory,
    maximum_file_bytes: u64,
) -> Result<(), ArchiveError> {
    if !seen.insert(path.clone()) {
        return Err(ArchiveError::UnsafeEntry);
    }
    let mut ancestor = path.as_str();
    while let Some((parent, _)) = ancestor.rsplit_once('/') {
        if regular_files.contains(parent) || aliases.contains_key(parent) {
            return Err(ArchiveError::UnsafeEntry);
        }
        ancestor = parent;
    }
    if kind != MemberKind::Directory {
        let prefix = format!("{path}/");
        if seen
            .range(prefix.clone()..)
            .next()
            .is_some_and(|entry| entry.starts_with(&prefix))
        {
            return Err(ArchiveError::UnsafeEntry);
        }
        if size > maximum_file_bytes {
            return Err(ArchiveError::Limit);
        }
        match kind {
            MemberKind::File => {
                inventory.files += 1;
                regular_files.insert(path);
            }
            MemberKind::Alias(target) => {
                aliases.insert(path, target);
            }
            MemberKind::Directory
            | MemberKind::GlobalComment
            | MemberKind::LongName
            | MemberKind::PaxTimestamps => unreachable!(),
        }
    }
    Ok(())
}

pub(crate) fn validate_global_comment(
    reader: &mut impl Read,
    size: u64,
    entry: usize,
) -> Result<[u8; 40], ArchiveError> {
    if entry != 1 || size > 128 {
        return Err(ArchiveError::UnsafeEntry);
    }
    let length = usize::try_from(size).map_err(|_| ArchiveError::Limit)?;
    let mut padded = [0_u8; 512];
    reader
        .read_exact(&mut padded)
        .map_err(map_archive_io)?;
    let body = &padded[..length];
    let Some(space) = body.iter().position(|byte| *byte == b' ') else {
        return Err(ArchiveError::InvalidTar);
    };
    let (count, tail) = body.split_at(space);
    let count = std::str::from_utf8(count).map_err(|_| ArchiveError::InvalidTar)?;
    let declared: usize = count
        .parse()
        .map_err(|_| ArchiveError::InvalidTar)?;
    let value = &tail[1..];
    if declared != length
        || !value.starts_with(b"comment=")
        || value.len() != 8 + 40 + 1
        || value.last() != Some(&b'\n')
        || !value[8..48].iter().all(u8::is_ascii_hexdigit)
        || padded[length..].iter().any(|byte| *byte != 0)
    {
        return Err(ArchiveError::InvalidTar);
    }
    Ok(value[8..48]
        .try_into()
        .expect("validated comment length"))
}

// Local PAX headers may describe timestamps only. Never apply these values:
// the extracted tree uses SRX's own timestamps, paths, modes and sizes.
fn validate_pax_timestamps(reader: &mut impl Read, size: u64) -> Result<(), ArchiveError> {
    let size = usize::try_from(size).map_err(|_| ArchiveError::Limit)?;
    let mut padded = [0_u8; 512];
    reader
        .read_exact(&mut padded)
        .map_err(map_archive_io)?;
    if padded[size..].iter().any(|&byte| byte != 0) {
        return Err(ArchiveError::InvalidTar);
    }
    let mut records = std::str::from_utf8(&padded[..size]).map_err(|_| ArchiveError::InvalidTar)?;
    let mut mtime = false;
    let mut atime = false;
    while !records.is_empty() {
        let (length, _) = records
            .split_once(' ')
            .ok_or(ArchiveError::InvalidTar)?;
        if !decimal_digits(length) {
            return Err(ArchiveError::InvalidTar);
        }
        let end = length
            .parse::<usize>()
            .map_err(|_| ArchiveError::InvalidTar)?;
        let (record, remaining) = records
            .split_at_checked(end)
            .ok_or(ArchiveError::InvalidTar)?;
        let field = record
            .get(length.len() + 1..)
            .and_then(|field| field.strip_suffix('\n'))
            .ok_or(ArchiveError::InvalidTar)?;
        records = remaining;

        let (key, value) = field
            .split_once('=')
            .ok_or(ArchiveError::InvalidTar)?;
        let seen = match key {
            "mtime" => &mut mtime,
            "atime" => &mut atime,
            _ => return Err(ArchiveError::UnsafeEntry),
        };
        let value = value.strip_prefix('-').unwrap_or(value);
        let valid = value.split_once('.').map_or_else(
            || decimal_digits(value),
            |(seconds, fraction)| decimal_digits(seconds) && decimal_digits(fraction),
        );
        if *seen || !valid {
            return Err(ArchiveError::InvalidTar);
        }
        *seen = true;
    }
    Ok(())
}

fn decimal_digits(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit())
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum MemberKind {
    Directory,
    File,
    Alias(String),
    GlobalComment,
    LongName,
    PaxTimestamps,
}

pub(crate) fn parse_member(
    header: &[u8; 512],
    allow_aliases: bool,
) -> Result<(String, u64, MemberKind), ArchiveError> {
    let member = parse_member_with_long_name(header, allow_aliases, None)?;
    // The GitHub snapshot reader has a separate metadata format and policy.
    if member.2 == MemberKind::PaxTimestamps {
        return Err(ArchiveError::UnsafeEntry);
    }
    Ok(member)
}

fn parse_member_with_long_name(
    header: &[u8; 512],
    allow_aliases: bool,
    long_name: Option<&str>,
) -> Result<(String, u64, MemberKind), ArchiveError> {
    let checksum = octal(&header[148..156])?;
    let actual: u64 = header
        .iter()
        .enumerate()
        .map(|(index, byte)| {
            u64::from(if (148..156).contains(&index) {
                b' '
            } else {
                *byte
            })
        })
        .sum();
    if checksum != actual {
        return Err(ArchiveError::InvalidTar);
    }
    let size = octal(&header[124..136])?;
    let mode = octal(&header[100..108])?;
    if mode & 0o7000 != 0 {
        return Err(ArchiveError::UnsafeEntry);
    }
    let name = text_field(&header[..100])?;
    let prefix = if &header[257..263] == b"ustar\0" || &header[257..263] == b"ustar " {
        text_field(&header[345..500])?
    } else if header[257..329].iter().all(|byte| *byte == 0)
        && header[345..500].iter().all(|byte| *byte == 0)
        && [329..337, 337..345].iter().all(|range| {
            header[range.clone()]
                .iter()
                .all(|byte| *byte == 0)
                || octal(&header[range.clone()]).is_ok_and(|value| value == 0)
        })
    {
        ""
    } else {
        return Err(ArchiveError::InvalidTar);
    };
    let full = if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}/{name}")
    };
    if allow_aliases && header[156] == b'L' && full == "././@LongLink" {
        if long_name.is_some() || !(102..=256).contains(&size) {
            return Err(ArchiveError::UnsafeEntry);
        }
        return Ok((full, size, MemberKind::LongName));
    }
    if header[156] == b'x' {
        if long_name.is_some() || !(1..=MAX_PAX_TIMESTAMP_BYTES as u64).contains(&size) {
            return Err(ArchiveError::UnsafeEntry);
        }
        // GNU tar may prefix the metadata name with "./"; it is never extracted.
        member_path(full.strip_prefix("./").unwrap_or(&full))?;
        return Ok((full, size, MemberKind::PaxTimestamps));
    }
    let full = if let Some(long_name) = long_name {
        // GNU tar repeats the first 100 bytes in the following real header.
        // Reject ambiguous metadata, link targets and unrelated header names.
        if !matches!(header[156], 0 | b'0' | b'5')
            || !prefix.is_empty()
            || long_name.as_bytes().get(..100) != Some(name.as_bytes())
        {
            return Err(ArchiveError::UnsafeEntry);
        }
        long_name.to_owned()
    } else {
        full
    };
    let path = member_path(&full)?;
    let kind = match header[156] {
        b'g' if allow_aliases && path == "pax_global_header" && size <= 128 => {
            MemberKind::GlobalComment
        }
        b'5' if size == 0 => MemberKind::Directory,
        0 | b'0' if !full.ends_with('/') => MemberKind::File,
        b'2' if allow_aliases && size == 0 && !full.ends_with('/') => {
            let target = text_field(&header[157..257])?;
            if target.is_empty()
                || target.len() > 100
                || target
                    .split('/')
                    .any(|part| part.is_empty() || matches!(part, "." | ".."))
                || target.contains('\\')
                || !target.is_ascii()
                || target.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(ArchiveError::UnsafeEntry);
            }
            MemberKind::Alias(target.to_owned())
        }
        _ => return Err(ArchiveError::UnsafeEntry),
    };
    Ok((path.to_owned(), size, kind))
}

fn member_path(full: &str) -> Result<&str, ArchiveError> {
    let path = full.trim_end_matches('/');
    if path.is_empty()
        || path.len() > MAX_ARCHIVE_PATH_BYTES
        || full.ends_with("//")
        || !path.is_ascii()
        || path.starts_with('/')
        || path.contains('\\')
        || path.split('/').count() > MAX_ARCHIVE_DEPTH
        || path
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
        || path.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(ArchiveError::UnsafeEntry);
    }
    Ok(path)
}

fn read_long_name(reader: &mut impl Read, size: u64) -> Result<String, ArchiveError> {
    let size = usize::try_from(size).map_err(|_| ArchiveError::Limit)?;
    if !(102..=MAX_ARCHIVE_PATH_BYTES + 1).contains(&size) {
        return Err(ArchiveError::Limit);
    }
    let mut padded = [0_u8; 512];
    reader
        .read_exact(&mut padded)
        .map_err(map_archive_io)?;
    if padded[size - 1] != 0
        || padded[..size - 1].contains(&0)
        || padded[size..].iter().any(|byte| *byte != 0)
    {
        return Err(ArchiveError::InvalidTar);
    }
    let name = std::str::from_utf8(&padded[..size - 1]).map_err(|_| ArchiveError::UnsafeEntry)?;
    member_path(name)?;
    Ok(name.to_owned())
}

fn map_archive_io(error: io::Error) -> ArchiveError {
    if error
        .get_ref()
        .and_then(|source| source.downcast_ref::<xz2::stream::Error>())
        == Some(&xz2::stream::Error::MemLimit)
    {
        ArchiveError::Limit
    } else if error.kind() == io::ErrorKind::UnexpectedEof {
        ArchiveError::InvalidTar
    } else {
        ArchiveError::Io(error)
    }
}

fn text_field(value: &[u8]) -> Result<&str, ArchiveError> {
    let end = value
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(value.len());
    if value[end..].iter().any(|byte| *byte != 0) {
        return Err(ArchiveError::InvalidTar);
    }
    std::str::from_utf8(&value[..end]).map_err(|_| ArchiveError::UnsafeEntry)
}

fn octal(value: &[u8]) -> Result<u64, ArchiveError> {
    let text = std::str::from_utf8(value).map_err(|_| ArchiveError::InvalidTar)?;
    let text = text.trim_matches(|character| character == '\0' || character == ' ');
    if text.is_empty()
        || !text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'7'))
    {
        return Err(ArchiveError::InvalidTar);
    }
    u64::from_str_radix(text, 8).map_err(|_| ArchiveError::InvalidTar)
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use flate2::{Compression, write::GzEncoder};
    use xz2::write::XzEncoder;

    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn cancelled_archive_does_not_start_store_inspection() {
        let temporary = tempfile::tempdir().unwrap();
        let store = Store::open(temporary.path()).unwrap();
        let cancellation = crate::cancellation::Cancellation::default();
        cancellation.cancel();
        assert!(matches!(
            inspect_archive_with_cancellation(
                &store,
                ContentDigest::sha256(b"absent"),
                ArchiveFormat::XzTar,
                ArchiveLimits::large_xz(),
                &cancellation,
            ),
            Err(ArchiveError::Cancelled)
        ));
    }

    pub(super) fn member(path: &str, data: &[u8], kind: u8, mode: u64) -> Vec<u8> {
        let mut block = [0_u8; 512];
        block[..path.len()].copy_from_slice(path.as_bytes());
        block[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        block[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        block[156] = kind;
        block[148..156].fill(b' ');
        let checksum: u64 = block.iter().map(|byte| u64::from(*byte)).sum();
        block[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        let mut result = block.to_vec();
        result.extend_from_slice(data);
        result.resize(result.len().div_ceil(512) * 512, 0);
        result
    }

    pub(super) fn gzip(tar: &[u8]) -> Vec<u8> {
        let mut writer = GzEncoder::new(Vec::new(), Compression::fast());
        writer.write_all(tar).unwrap();
        writer.finish().unwrap()
    }

    pub(super) fn archive(members: &[Vec<u8>]) -> Vec<u8> {
        let mut tar = Vec::new();
        for member in members {
            tar.extend_from_slice(member);
        }
        tar.extend_from_slice(&[0_u8; 1024]);
        gzip(&tar)
    }

    #[test]
    fn cancellation_during_gzip_decode_stops_retrying_reads() {
        struct CancelAfterRead<'a> {
            bytes: &'a [u8],
            cancellation: crate::cancellation::Cancellation,
        }
        impl Read for CancelAfterRead<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let length = buffer.len().min(1);
                let read = self.bytes.read(&mut buffer[..length])?;
                self.cancellation.cancel();
                Ok(read)
            }
        }
        let cancellation = crate::cancellation::Cancellation::default();
        let bytes = archive(&[member("file", b"data", b'0', 0o644)]);
        let reader = CancelAfterRead {
            bytes: &bytes,
            cancellation: cancellation.clone(),
        };
        assert!(matches!(
            inspect_gzip_tar_with_cancellation(reader, &cancellation),
            Err(ArchiveError::Cancelled)
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cancellation_during_xz_decode_stops_before_next_read() {
        struct CancelAfterRead<'a> {
            bytes: &'a [u8],
            cancellation: crate::cancellation::Cancellation,
        }
        impl Read for CancelAfterRead<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let read = self.bytes.read(&mut buffer[..1])?;
                self.cancellation.cancel();
                Ok(read)
            }
        }
        let cancellation = crate::cancellation::Cancellation::default();
        let bytes = xz_archive(&[member("file", b"data", b'0', 0o644)]);
        let reader = CancelAfterRead {
            bytes: &bytes,
            cancellation: cancellation.clone(),
        };
        let error = inspect_reader(
            crate::cancellation::CancellableReader {
                source: reader,
                cancellation: &cancellation,
            },
            ArchiveFormat::XzTar,
            ArchiveLimits::large_xz(),
        )
        .unwrap_err();
        assert!(matches!(
            cancelled_archive_error(error, &cancellation),
            ArchiveError::Cancelled
        ));
    }

    pub(super) fn xz_archive(members: &[Vec<u8>]) -> Vec<u8> {
        let mut writer = XzEncoder::new(Vec::new(), 1);
        for member in members {
            writer.write_all(member).unwrap();
        }
        writer.write_all(&[0_u8; 1024]).unwrap();
        writer.finish().unwrap()
    }

    pub(super) fn alias(path: &str, target: &str) -> Vec<u8> {
        let mut record = member(path, b"", b'2', 0o777);
        record[157..157 + target.len()].copy_from_slice(target.as_bytes());
        record[148..156].fill(b' ');
        let checksum: u64 = record[..512]
            .iter()
            .map(|byte| u64::from(*byte))
            .sum();
        record[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        record
    }

    pub(super) fn long_name(path: &str) -> Vec<u8> {
        member(
            "././@LongLink",
            &[path.as_bytes(), &[0]].concat(),
            b'L',
            0o644,
        )
    }

    #[test]
    fn local_pax_timestamps_charge_entry_and_expanded_byte_limits() {
        let payload = b"30 mtime=1794362214.310200304\n30 atime=1794362214.310200304\n";
        let bytes = archive(&[
            member("./PaxHeaders.71339/source", payload, b'x', 0o644),
            member("source/", b"", b'5', 0o755),
            member("source/file", b"data", b'0', 0o644),
        ]);
        let inventory = inspect_gzip_tar(bytes.as_slice()).unwrap();
        assert_eq!(inventory.entries(), 3);
        assert_eq!(inventory.files(), 1);
        assert_eq!(
            inventory.expanded_bytes(),
            payload.len() as u64 + 4
        );
        for limits in [
            ArchiveLimits {
                entries: 2,
                ..ArchiveLimits::small_gzip()
            },
            ArchiveLimits {
                expanded_bytes: inventory.expanded_bytes() - 1,
                ..ArchiveLimits::small_gzip()
            },
        ] {
            assert!(matches!(
                inspect_reader(bytes.as_slice(), ArchiveFormat::GzipTar, limits),
                Err(ArchiveError::Limit)
            ));
        }
    }

    #[test]
    fn local_pax_timestamps_reject_other_fields_bad_records_and_invalid_placement() {
        let timestamp = member("PaxHeaders/file", b"11 mtime=0\n", b'x', 0o644);
        let file = member("file", b"data", b'0', 0o644);
        for payload in [
            b"13 path=file\n".as_slice(),
            b"10 size=4\n",
            b"11 mtime=0\n11 mtime=1\n",
            b"11 mtime=.\n",
            b"12 mtime=0\n",
            b"0 mtime=0\n",
            b"",
            &[b'0'; MAX_PAX_TIMESTAMP_BYTES + 1],
        ] {
            let metadata = member("PaxHeaders/file", payload, b'x', 0o644);
            assert!(inspect_gzip_tar(archive(&[metadata, file.clone()]).as_slice()).is_err());
        }
        let mut bad_padding = timestamp.clone();
        *bad_padding.last_mut().unwrap() = 1;
        for records in [
            vec![timestamp.clone()],
            vec![
                timestamp.clone(),
                timestamp.clone(),
                file.clone(),
            ],
            vec![
                timestamp.clone(),
                member("device", b"", b'3', 0o644),
            ],
            vec![bad_padding, file.clone()],
        ] {
            assert!(inspect_gzip_tar(archive(&records).as_slice()).is_err());
        }
        let alias = alias("link", "file");
        assert!(
            inspect_large_xz_tar(xz_archive(&[alias.clone(), file.clone()]).as_slice()).is_ok()
        );
        assert!(inspect_large_xz_tar(xz_archive(&[timestamp, alias, file]).as_slice()).is_err());
    }

    #[test]
    fn xz_long_names_are_bounded_one_shot_metadata_and_consume_entry_and_byte_limits() {
        let path = format!("source/{}/file", "a".repeat(110));
        let records = [
            long_name(&path),
            member(&path[..100], b"data", b'0', 0o644),
        ];
        let bytes = xz_archive(&records);
        let inventory = inspect_large_xz_tar(bytes.as_slice()).unwrap();
        assert_eq!(inventory.entries(), 2);
        assert_eq!(inventory.files(), 1);
        assert_eq!(
            inventory.expanded_bytes(),
            path.len() as u64 + 1 + 4
        );
        assert!(inspect_gzip_tar(archive(&records).as_slice()).is_err());
        for limits in [
            ArchiveLimits {
                entries: 1,
                ..ArchiveLimits::large_xz()
            },
            ArchiveLimits {
                expanded_bytes: inventory.expanded_bytes() - 1,
                ..ArchiveLimits::large_xz()
            },
        ] {
            assert!(matches!(
                inspect_reader(bytes.as_slice(), ArchiveFormat::XzTar, limits),
                Err(ArchiveError::Limit)
            ));
        }
        let valid = member(&path[..100], b"data", b'0', 0o644);
        for records in [
            vec![long_name(&path)],
            vec![
                long_name(&path),
                long_name(&path),
                valid.clone(),
            ],
            vec![
                long_name(&path),
                member("different", b"data", b'0', 0o644),
            ],
            vec![
                long_name(&path),
                alias(&path[..100], "target"),
            ],
            vec![
                long_name(&path),
                valid.clone(),
                long_name(&path),
                valid.clone(),
            ],
        ] {
            assert!(inspect_large_xz_tar(xz_archive(&records).as_slice()).is_err());
        }
        for path in [
            format!("../{}", "x".repeat(110)),
            format!("/{}", "x".repeat(110)),
            format!("source//{}", "x".repeat(110)),
            format!("source/{}", "é".repeat(60)),
            "x".repeat(MAX_ARCHIVE_PATH_BYTES + 1),
        ] {
            assert!(
                inspect_large_xz_tar(xz_archive(&[long_name(&path), valid.clone()]).as_slice())
                    .is_err()
            );
        }
        for offset in [
            512 + 2,
            512 + path.len(),
            512 + path.len() + 2,
        ] {
            let mut metadata = long_name(&path);
            metadata[offset] = if offset == 514 {
                0
            } else {
                b'x'
            };
            assert!(
                inspect_large_xz_tar(xz_archive(&[metadata, valid.clone()]).as_slice()).is_err()
            );
        }
        let mut truncated = long_name(&path);
        truncated.truncate(512 + path.len());
        assert!(inspect_large_xz_tar(xz_archive(&[truncated]).as_slice()).is_err());
    }

    #[test]
    fn xz_admits_bounded_same_directory_aliases_and_refuses_chains_or_escape() {
        let valid = xz_archive(&[
            member("source/", b"", b'5', 0o755),
            alias("source/link", "target"),
            member("source/target", b"payload", b'0', 0o644),
        ]);
        let inventory = inspect_large_xz_tar(valid.as_slice()).unwrap();
        assert_eq!(inventory.files(), 1);
        assert_eq!(inventory.entries(), 3);
        assert!(inspect_gzip_tar(valid.as_slice()).is_err());
        let mut low_memory = ArchiveLimits::large_xz();
        low_memory.decoder_memory_bytes = 1024 * 1024;
        assert!(matches!(
            inspect_reader(valid.as_slice(), ArchiveFormat::XzTar, low_memory),
            Err(ArchiveError::Limit)
        ));
        assert!(
            inspect_reader(
                valid.as_slice(),
                ArchiveFormat::XzTar,
                ArchiveLimits {
                    entries: MAX_LARGE_ARCHIVE_ENTRIES + 1,
                    ..ArchiveLimits::large_xz()
                }
            )
            .is_err()
        );
        let mut low_entries = ArchiveLimits::large_xz();
        low_entries.entries = 2;
        assert!(matches!(
            inspect_reader(
                valid.as_slice(),
                ArchiveFormat::XzTar,
                low_entries
            ),
            Err(ArchiveError::Limit)
        ));
        for entries in [
            vec![alias("source/link", "missing")],
            vec![
                alias("source/link", "../escape"),
                member("escape", b"data", b'0', 0o644),
            ],
            vec![
                alias("source/link", "next"),
                alias("source/next", "target"),
                member("source/target", b"data", b'0', 0o644),
            ],
            vec![
                alias("source/link", "target"),
                member("source/link/child", b"data", b'0', 0o644),
                member("source/target", b"data", b'0', 0o644),
            ],
        ] {
            assert!(matches!(
                inspect_large_xz_tar(xz_archive(&entries).as_slice()),
                Err(ArchiveError::UnsafeEntry)
            ));
        }
    }

    #[test]
    fn xz_admits_contained_descendant_files_but_no_directory_or_alias_traversal() {
        let valid = [
            alias("source/RELEASE-NOTES", "doc/releases/version.txt"),
            member(
                "source/doc/releases/version.txt",
                b"notes",
                b'0',
                0o644,
            ),
        ];
        let inventory = inspect_large_xz_tar(xz_archive(&valid).as_slice()).unwrap();
        assert_eq!(inventory.files(), 1);
        assert_eq!(inventory.entries(), 2);
        // Ordinary gzip remains the original regular-file/directory subset.
        assert!(matches!(
            inspect_gzip_tar(archive(&valid).as_slice()),
            Err(ArchiveError::UnsafeEntry)
        ));
        for target in [
            "/absolute",
            "../outside",
            "doc/../target",
            "doc/./target",
            "doc//target",
            "doc/",
            "doc",
        ] {
            let entries = [
                alias("source/link", target),
                member("source/doc", b"", b'5', 0o755),
                member("source/doc/target", b"notes", b'0', 0o644),
            ];
            assert!(
                matches!(
                    inspect_large_xz_tar(xz_archive(&entries).as_slice()),
                    Err(ArchiveError::UnsafeEntry)
                ),
                "{target}"
            );
        }
        // A path to a regular member must never pass through a second alias.
        for reverse in [false, true] {
            let mut entries = vec![
                alias("source/link", "doc/target"),
                alias("source/doc", "actual"),
                member("source/doc/target", b"notes", b'0', 0o644),
                member("source/actual", b"other", b'0', 0o644),
            ];
            if reverse {
                entries.reverse();
            }
            assert!(matches!(
                inspect_large_xz_tar(xz_archive(&entries).as_slice()),
                Err(ArchiveError::UnsafeEntry)
            ));
        }
    }

    #[test]
    fn verified_source_uses_independent_compressed_expanded_and_decoder_budgets() {
        let temporary = tempfile::tempdir().unwrap();
        let store = Store::open(temporary.path()).unwrap();
        let bytes = xz_archive(&[member("source", b"data", b'0', 0o644)]);
        let digest = ContentDigest::sha256(&bytes);
        store
            .operation()
            .unwrap()
            .ingest(&bytes[..], digest, bytes.len() as u64)
            .unwrap();
        let mut limits = ArchiveLimits::large_xz();
        limits.compressed_bytes = bytes.len() as u64;
        assert_eq!(
            inspect_archive(&store, digest, ArchiveFormat::XzTar, limits)
                .unwrap()
                .files(),
            1
        );
        limits.compressed_bytes -= 1;
        assert!(inspect_archive(&store, digest, ArchiveFormat::XzTar, limits).is_err());
        limits.compressed_bytes += 1;
        limits.expanded_bytes = 3;
        limits.file_bytes = 3;
        assert!(matches!(
            inspect_archive(&store, digest, ArchiveFormat::XzTar, limits),
            Err(ArchiveError::Limit)
        ));
        limits.expanded_bytes = 4;
        limits.file_bytes = 4;
        limits.decoder_memory_bytes = 1024 * 1024;
        assert!(inspect_archive(&store, digest, ArchiveFormat::XzTar, limits).is_err());
    }

    #[test]
    fn accepts_small_regular_tree_and_reads_to_validated_gzip_eof() {
        let bytes = archive(&[
            member("hello/", b"", b'5', 0o755),
            member(
                "hello/main.c",
                b"int main(void) { return 0; }",
                b'0',
                0o644,
            ),
        ]);
        let inventory = inspect_gzip_tar(bytes.as_slice()).unwrap();
        assert_eq!(inventory.entries(), 2);
        assert_eq!(inventory.files(), 1);
        assert_eq!(inventory.expanded_bytes(), 28);

        let mut corrupt = bytes;
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(inspect_gzip_tar(corrupt.as_slice()).is_err());
    }

    #[test]
    fn rejects_path_escape_links_duplicate_and_nonzero_tail() {
        for path in [
            "../outside",
            "/absolute",
            "a/./b",
            "a//b",
            "a\\b",
        ] {
            let bytes = archive(&[member(path, b"x", b'0', 0o644)]);
            assert!(matches!(
                inspect_gzip_tar(bytes.as_slice()),
                Err(ArchiveError::UnsafeEntry)
            ));
        }
        let link = archive(&[member("link", b"", b'2', 0o777)]);
        assert!(matches!(
            inspect_gzip_tar(link.as_slice()),
            Err(ArchiveError::UnsafeEntry)
        ));
        let duplicate = archive(&[
            member("hello", b"a", b'0', 0o644),
            member("hello", b"b", b'0', 0o644),
        ]);
        assert!(matches!(
            inspect_gzip_tar(duplicate.as_slice()),
            Err(ArchiveError::UnsafeEntry)
        ));
        let mut tar = member("hello", b"a", b'0', 0o644);
        tar.extend_from_slice(&[0_u8; 1024]);
        tar.extend_from_slice(b"hidden");
        assert!(matches!(
            inspect_gzip_tar(gzip(&tar).as_slice()),
            Err(ArchiveError::InvalidTar)
        ));
    }

    #[test]
    fn refuses_truncation_invalid_checksum_and_oversized_claim() {
        let truncated = gzip(&member("hello", b"x", b'0', 0o644));
        assert!(matches!(
            inspect_gzip_tar(truncated.as_slice()),
            Err(ArchiveError::InvalidTar)
        ));
        let mut invalid = member("hello", b"x", b'0', 0o644);
        invalid[10] ^= 1;
        invalid.extend_from_slice(&[0_u8; 1024]);
        assert!(matches!(
            inspect_gzip_tar(gzip(&invalid).as_slice()),
            Err(ArchiveError::InvalidTar)
        ));
        let mut too_large = member("hello", b"", b'0', 0o644);
        too_large[124..136]
            .copy_from_slice(format!("{:011o}\0", MAX_ARCHIVE_FILE_BYTES + 1).as_bytes());
        too_large[148..156].fill(b' ');
        let checksum: u64 = too_large[..512]
            .iter()
            .map(|byte| u64::from(*byte))
            .sum();
        too_large[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        too_large.extend_from_slice(&[0_u8; 1024]);
        assert!(matches!(
            inspect_gzip_tar(gzip(&too_large).as_slice()),
            Err(ArchiveError::Limit)
        ));
    }
}
