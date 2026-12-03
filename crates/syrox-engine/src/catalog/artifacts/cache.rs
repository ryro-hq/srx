//! Bounded import from the same cache layout on disk or over HTTPS.
use super::{ArtifactError, check, invalid, open_file, read_file};
use crate::{
    acquire::https::{
        DownloadRequest, HttpsError, HttpsTransportPolicy, MAX_HTTPS_DEADLINE_SECONDS,
        download_into,
    },
    cancellation::{Cancellation, cancellation_io, is_cancellation_io},
    result::{
        AdmittedResult, MAX_RESULT_ARTIFACT_BYTES, ResultError, ResultManifest, admit_result,
    },
    store::{ContentDigest, RootName, Store, StoreError},
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject as _},
};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeSet,
    io::{self, Read as _, Seek as _, Write as _},
    path::Path,
    time::{Duration, Instant},
};

const MAX_CA_BYTES: u64 = 64 * 1024;
pub(super) const RESULT_DIRECTORY: &str = "results/sha256";
pub(super) const OBJECT_DIRECTORY: &str = "objects/sha256";

pub(super) enum Cache<'a> {
    Directory(&'a Path),
    Https {
        origin: &'a str,
        roots: Option<RootCertStore>,
    },
}

impl<'a> Cache<'a> {
    pub(super) fn https(origin: &'a str, ca: Option<&Path>) -> Result<Self, ArtifactError> {
        Ok(Self::Https {
            origin,
            roots: ca.map(load_ca).transpose()?,
        })
    }

    /// `false` denotes an absent file in a local cache. HTTPS reports the
    /// origin's refusal separately so the caller can apply its fallback policy.
    fn read(
        &self,
        resource_directory: &str,
        digest: ContentDigest,
        maximum_bytes: u64,
        start: Instant,
        cancellation: &Cancellation,
        mut append: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<bool, ArtifactError> {
        let relative = format!("{resource_directory}/{digest}");
        let (origin, roots) = match self {
            Self::Directory(directory) => {
                check(cancellation)?;
                let mut file = match open_file(&directory.join(&relative)) {
                    Err(ArtifactError::Io(error)) if error.kind() == io::ErrorKind::NotFound => {
                        return Ok(false);
                    }
                    result => result?,
                };
                let mut remaining = maximum_bytes;
                let mut buffer = vec![0; 64 * 1024];
                loop {
                    check(cancellation)?;
                    let count = file.read(&mut buffer)?;
                    if count == 0 {
                        return Ok(true);
                    }
                    remaining = remaining
                        .checked_sub(count as u64)
                        .ok_or_else(|| {
                            invalid(format!(
                                "local cache {relative} exceeds byte limit"
                            ))
                        })?;
                    append(&buffer[..count])?;
                }
            }
            Self::Https {
                origin,
                roots,
            } => (origin, roots.as_ref()),
        };
        let url = format!("{origin}/{relative}");
        download_into(
            DownloadRequest {
                url: &url,
                maximum_bytes,
                policy: HttpsTransportPolicy {
                    deadline: Duration::from_secs(MAX_HTTPS_DEADLINE_SECONDS),
                    maximum_redirects: 0,
                },
                custom_roots: roots,
                accept: None,
                hosts: None,
                redirect_origins: Some(&[]),
            },
            start,
            cancellation,
            |chunk| append(chunk).map_err(|error| HttpsError::Store(StoreError::Io(error))),
        )
        .map(|()| true)
        .map_err(|error| transfer_error(digest, error))
    }

    pub(super) fn import(
        &self,
        store: &Store,
        root: &RootName,
        pin: ContentDigest,
        manifest: &ResultManifest,
        start: Instant,
        cancellation: &Cancellation,
    ) -> Result<Option<AdmittedResult>, ArtifactError> {
        check(cancellation)?;
        if manifest.is_system() {
            return Err(invalid(
                "artifact caches only support ordinary package results",
            ));
        }
        let expected = manifest.encode()?;
        let mut received = Vec::new();
        if !self.read(
            RESULT_DIRECTORY,
            pin,
            expected.len() as u64,
            start,
            cancellation,
            |chunk| {
                received.extend_from_slice(chunk);
                Ok(())
            },
        )? {
            return Ok(None);
        }
        if received != expected || ContentDigest::sha256(&received) != pin {
            return Err(self.integrity_error(
                pin,
                "result manifest disagrees with the authorized descriptor",
            ));
        }

        let digests = manifest
            .outputs()
            .values()
            .map(|output| output.artifact)
            .collect::<BTreeSet<_>>();
        let mut remaining = MAX_RESULT_ARTIFACT_BYTES;
        let (missing, _interest) = {
            let operation = store.operation()?;
            let mut cached = Vec::new();
            let mut missing = Vec::new();
            for digest in digests {
                let object = operation
                    .verify_checked(digest, crate::build::MAX_OUTPUT_BYTES, || {
                        io_check(cancellation)
                    })
                    .map_err(store_error)?;
                if let Some(object) = object {
                    remaining = remaining
                        .checked_sub(object.size())
                        .ok_or_else(|| {
                            invalid("verified local objects exceed the package result budget")
                        })?;
                    cached.push(digest);
                } else {
                    missing.push(digest);
                }
            }
            let interest = if cached.is_empty() {
                None
            } else {
                Some(operation.retain_objects(&cached, &[])?)
            };
            (missing, interest)
        };

        if missing.is_empty() {
            return admit(store, root, manifest, pin, cancellation).map(Some);
        }

        // One unlinked file holds the newly fetched closure. No Store barrier
        // is held over network I/O; the live interest covers only reused objects.
        let mut spool = tempfile::tempfile()?;
        let mut staged = Vec::with_capacity(missing.len());
        for digest in missing {
            let maximum = remaining.min(crate::build::MAX_OUTPUT_BYTES);
            let mut size = 0;
            let mut hasher = Sha256::new();
            if !self.read(
                OBJECT_DIRECTORY,
                digest,
                maximum,
                start,
                cancellation,
                |chunk| {
                    spool.write_all(chunk)?;
                    hasher.update(chunk);
                    size += chunk.len() as u64;
                    Ok(())
                },
            )? {
                return Err(invalid(format!(
                    "local cache is missing object {digest}"
                )));
            }
            if ContentDigest::from_sha256_hash(hasher.finalize().into()) != digest {
                return Err(self.integrity_error(
                    digest,
                    "object does not match its manifest digest",
                ));
            }
            remaining -= size;
            staged.push((digest, size));
        }

        check(cancellation)?;
        spool.rewind()?;
        let operation = store.operation()?;
        for (digest, size) in staged {
            // Rehash before CAS publication. The Store barrier excludes GC
            // until complete result admission hands off its own retention.
            let reader = (&mut spool).take(size);
            operation
                .ingest(
                    CheckedRead {
                        reader,
                        cancellation,
                    },
                    digest,
                    size,
                )
                .map_err(store_error)?;
        }
        admit(store, root, manifest, pin, cancellation).map(Some)
    }

    fn integrity_error(&self, digest: ContentDigest, reason: &str) -> ArtifactError {
        match self {
            Self::Directory(_) => invalid(format!("local cache {digest}: {reason}")),
            Self::Https {
                ..
            } => remote(digest, reason),
        }
    }
}

fn load_ca(path: &Path) -> Result<RootCertStore, ArtifactError> {
    let invalid_ca = || {
        invalid(format!(
            "invalid cache CA certificate file: {}",
            path.display()
        ))
    };
    let bytes = read_file(path, MAX_CA_BYTES).map_err(|error| {
        invalid(format!(
            "cannot read cache CA {}: {error}",
            path.display()
        ))
    })?;
    let mut roots = RootCertStore::empty();
    if bytes.starts_with(&[0x30]) {
        roots
            .add(CertificateDer::from(bytes))
            .map_err(|_| invalid_ca())?;
    } else {
        for certificate in CertificateDer::pem_slice_iter(&bytes) {
            roots
                .add(certificate.map_err(|_| invalid_ca())?)
                .map_err(|_| invalid_ca())?;
        }
    }
    if roots.is_empty() {
        return Err(invalid_ca());
    }
    Ok(roots)
}

fn admit(
    store: &Store,
    root: &RootName,
    manifest: &ResultManifest,
    pin: ContentDigest,
    cancellation: &Cancellation,
) -> Result<AdmittedResult, ArtifactError> {
    match admit_result(store, root, manifest, pin, cancellation) {
        Err(ResultError::Cancelled) => Err(ArtifactError::Cancelled),
        result => Ok(result?),
    }
}

struct CheckedRead<'a, R> {
    reader: R,
    cancellation: &'a Cancellation,
}

impl<R: io::Read> io::Read for CheckedRead<'_, R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        io_check(self.cancellation)?;
        self.reader.read(bytes)
    }
}

fn io_check(cancellation: &Cancellation) -> io::Result<()> {
    cancellation
        .check()
        .map_err(|_| cancellation_io())
}

fn store_error(error: StoreError) -> ArtifactError {
    match error {
        StoreError::Io(ref source) if is_cancellation_io(source) => ArtifactError::Cancelled,
        other => ArtifactError::Store(other),
    }
}

fn transfer_error(digest: ContentDigest, error: HttpsError) -> ArtifactError {
    match error {
        HttpsError::Cancelled => ArtifactError::Cancelled,
        HttpsError::Store(StoreError::Io(error)) => ArtifactError::Io(error),
        error => remote(digest, error.to_string()),
    }
}

fn remote(digest: ContentDigest, reason: impl Into<String>) -> ArtifactError {
    ArtifactError::Remote {
        digest,
        reason: reason.into(),
    }
}
