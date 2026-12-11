//! Export immutable cache files from qualified results without rewriting identities.
use super::{
    ArtifactError,
    cache::{OBJECT_DIRECTORY, RESULT_DIRECTORY},
    check, invalid, verify_file_digest,
};
use crate::{
    cancellation::{Cancellation, cancellation_io},
    platform::linux::fd,
    result::ResultManifest,
    store::{ContentDigest, Store, StoreError},
};
use sha2::{Digest as _, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{ErrorKind, Read as _, Write as _},
    path::{Path, PathBuf},
};

pub(super) struct CacheExport {
    destination: PathBuf,
    parent: fd::OpenedPath,
    stage: tempfile::TempDir,
    manifests: BTreeSet<ContentDigest>,
    objects: BTreeSet<ContentDigest>,
}

impl CacheExport {
    pub(super) fn new(destination: &Path) -> Result<Self, ArtifactError> {
        let destination = std::path::absolute(destination)?;
        let parent_path = destination
            .parent()
            .ok_or_else(|| invalid("cache export needs an existing parent directory"))?;
        let parent = fd::open_top_directory(parent_path).map_err(|error| {
            invalid(format!(
                "cannot open cache export parent: {error:?}"
            ))
        })?;
        let stage = tempfile::tempdir_in(parent_path)?;
        fs::create_dir(stage.path().join("results"))?;
        fs::create_dir(stage.path().join(RESULT_DIRECTORY))?;
        fs::create_dir(stage.path().join("objects"))?;
        fs::create_dir(stage.path().join(OBJECT_DIRECTORY))?;
        Ok(Self {
            destination,
            parent,
            stage,
            manifests: BTreeSet::new(),
            objects: BTreeSet::new(),
        })
    }

    pub(super) fn add(
        &mut self,
        store: &Store,
        manifest: &ResultManifest,
        pin: ContentDigest,
        cancellation: &Cancellation,
    ) -> Result<(), ArtifactError> {
        if manifest.is_system() {
            return Err(invalid(
                "cache export supports ordinary package results only",
            ));
        }
        let lease = store.operation()?;
        for digest in manifest
            .outputs()
            .values()
            .map(|output| output.artifact)
        {
            check(cancellation)?;
            if !self.objects.insert(digest) {
                continue;
            }
            let mut source = lease
                .open_verified_checked(digest, crate::build::MAX_OUTPUT_BYTES, || {
                    cancellation
                        .check()
                        .map_err(|_| cancellation_io())
                })
                .map_err(|error| match error {
                    StoreError::Io(ref source)
                        if crate::cancellation::is_cancellation_io(source) =>
                    {
                        ArtifactError::Cancelled
                    }
                    other => ArtifactError::Store(other),
                })?
                .ok_or_else(|| invalid("qualified object is absent from the Store"))?;
            let mut file = File::create_new(
                self.stage
                    .path()
                    .join(OBJECT_DIRECTORY)
                    .join(digest.to_string()),
            )?;
            let mut buffer = vec![0; 64 * 1024];
            let mut hash = Sha256::new();
            let mut remaining = source.size();
            loop {
                check(cancellation)?;
                let count = source.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                remaining = remaining
                    .checked_sub(count as u64)
                    .ok_or_else(|| invalid("qualified object grew during export"))?;
                hash.update(&buffer[..count]);
                file.write_all(&buffer[..count])?;
            }
            if remaining != 0 || ContentDigest::from_sha256_hash(hash.finalize().into()) != digest {
                return Err(invalid("qualified object changed during export"));
            }
            file.sync_all()?;
        }
        if self.manifests.insert(pin) {
            let bytes = manifest.encode()?;
            if ContentDigest::sha256(&bytes) != pin {
                return Err(invalid(
                    "qualified manifest changed during export",
                ));
            }
            let mut file = File::create_new(
                self.stage
                    .path()
                    .join(RESULT_DIRECTORY)
                    .join(pin.to_string()),
            )?;
            file.write_all(&bytes)?;
            file.sync_all()?;
        }
        Ok(())
    }

    pub(super) fn publish_or_verify(
        &self,
        descriptor: &Path,
        cancellation: &Cancellation,
    ) -> Result<(), ArtifactError> {
        if self.destination.file_name() == descriptor.file_name()
            && self
                .destination
                .with_file_name(".")
                .canonicalize()?
                == descriptor.with_file_name(".").canonicalize()?
        {
            return Err(invalid(
                "descriptor and cache require distinct outputs",
            ));
        }
        match self.publish() {
            Err(ArtifactError::Io(err)) if err.kind() == ErrorKind::AlreadyExists => {}
            result => return result,
        }

        // Authenticate the complete existing inventory through pinned directory
        // handles. A digest filename alone says nothing about the file's bytes.
        let parent = fd::tree::Directory::from_fd(self.parent.fd())?;
        let root = parent.child(
            self.destination
                .file_name()
                .ok_or_else(|| invalid("invalid cache output name"))?,
        )?;
        root.entries(2)?;
        for (name, expected, limit) in [
            (
                "results",
                &self.manifests,
                crate::result::MAX_RESULT_MANIFEST_BYTES,
            ),
            (
                "objects",
                &self.objects,
                crate::build::MAX_OUTPUT_BYTES,
            ),
        ] {
            let directory = root.child(name.as_ref())?;
            directory.entries(1)?;
            let shard = directory.child("sha256".as_ref())?;
            shard.entries(expected.len())?;
            for digest in expected {
                check(cancellation)?;
                let mut file = shard.read_file(digest.to_string().as_ref())?;
                verify_file_digest(
                    &mut file,
                    *digest,
                    limit,
                    "cache file",
                    cancellation,
                )?;
                file.sync_all()?;
            }
            fd::sync_directory(shard.as_fd())?;
            fd::sync_directory(directory.as_fd())?;
        }
        fd::sync_directory(root.as_fd())?;
        fd::sync_directory(self.parent.fd())?;
        Ok(())
    }

    pub(super) fn publish(&self) -> Result<(), ArtifactError> {
        let staged = fd::open_top_directory(self.stage.path()).map_err(|error| {
            invalid(format!(
                "cannot open staged cache export: {error:?}"
            ))
        })?;
        for relative in [
            OBJECT_DIRECTORY,
            RESULT_DIRECTORY,
            "objects",
            "results",
            "",
        ] {
            File::open(self.stage.path().join(relative))?.sync_all()?;
        }
        let from = self
            .stage
            .path()
            .file_name()
            .ok_or_else(|| invalid("invalid staging name"))?;
        let to = self
            .destination
            .file_name()
            .ok_or_else(|| invalid("invalid cache output name"))?;
        fd::rename_directory(
            self.parent.fd(),
            Path::new(from),
            Path::new(to),
            staged.metadata().identity(),
        )?;
        Ok(())
    }
}
