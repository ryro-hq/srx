use super::*;
use crate::{
    config::{ArtifactConfiguration, ArtifactPolicy},
    result::AdmittedResult,
    store::{RootName, Store},
};
use std::path::PathBuf;

/// A pure selection: no Store, acquisition, worker or process is opened.
pub(crate) struct ArtifactSelection {
    policy: ArtifactPolicy,
    directory: PathBuf,
    cache_directory: Option<PathBuf>,
    cache_origin: Option<String>,
    cache_ca: Option<PathBuf>,
    descriptor: Option<ArtifactDescriptor>,
    fingerprints: BTreeMap<PlanPackageId, String>,
    authorized_roots: std::collections::BTreeSet<String>,
}
pub(crate) struct SelectedArtifact<'a> {
    selection: &'a ArtifactSelection,
    candidates: Vec<(&'a ArtifactEntry, BTreeMap<String, String>)>,
}
pub(crate) struct ImportedArtifact {
    pub admitted: AdmittedResult,
    pub outputs: BTreeMap<String, String>,
}
impl ArtifactSelection {
    pub(crate) fn resolve(
        prepared: &PreparedPlan,
        configuration: &ArtifactConfiguration,
    ) -> Result<Self, ArtifactError> {
        let mut selection = Self {
            policy: configuration.policy(),
            directory: PathBuf::new(),
            cache_directory: configuration.cache_directory().map(Into::into),
            cache_origin: configuration.cache_origin().map(Into::into),
            cache_ca: configuration.cache_ca().map(Into::into),
            descriptor: None,
            fingerprints: BTreeMap::new(),
            authorized_roots: std::collections::BTreeSet::new(),
        };
        if selection.policy == ArtifactPolicy::Compile {
            return Ok(selection);
        }
        let path = configuration
            .descriptor_path()
            .ok_or_else(|| invalid("missing descriptor path"))?;
        let publisher = configuration.publisher();
        let bytes = match read_file(path, MAX_DESCRIPTOR) {
            Err(ArtifactError::Io(error))
                if publisher.is_some() && error.kind() == std::io::ErrorKind::NotFound =>
            {
                return match selection.policy {
                    ArtifactPolicy::Require => Err(ArtifactError::Missing(
                        "publisher descriptor".into(),
                    )),
                    _ => Ok(selection),
                };
            }
            result => result?,
        };
        let digest = ContentDigest::sha256(&bytes);
        if configuration
            .descriptor()
            .is_some_and(|(_, expected)| expected != digest)
        {
            return Err(invalid(
                "descriptor content differs from configured pin",
            ));
        }
        if let Some(publisher) = publisher {
            match publisher::verify_local(publisher, digest) {
                Err(ArtifactError::Untrusted(_)) if selection.policy == ArtifactPolicy::Prefer => {
                    return Ok(selection);
                }
                result => result?,
            }
        }
        let descriptor: ArtifactDescriptor =
            serde_json::from_slice(&bytes).map_err(|e| invalid(e.to_string()))?;
        descriptor.validate()?;
        selection.fingerprints = fingerprints(prepared)?;
        for package in prepared.plan().packages() {
            if prepared
                .recipe_source_pin(package)
                .is_some_and(|pin| pin.to_string() == descriptor.project_lock_sha256)
            {
                selection
                    .authorized_roots
                    .insert(selection.fingerprints[package.id()].clone());
            }
        }
        // Several selected packages may share a libc or another runtime output.
        // Never choose one bundle's bytes arbitrarily when authorities disagree.
        let mut identities = BTreeMap::new();
        for entry in descriptor.entries.iter().filter(|entry| {
            selection
                .authorized_roots
                .contains(&entry.recipe_sha256)
        }) {
            for output in &entry.outputs {
                let value = &entry.manifest.outputs()[&output.key];
                let key = (&output.recipe_sha256, &output.output);
                if identities
                    .insert(key, value)
                    .is_some_and(|previous| previous != value)
                {
                    return Err(invalid(
                        "authorized bundles disagree about a shared runtime output",
                    ));
                }
            }
        }
        path.parent()
            .ok_or_else(|| invalid("descriptor has no directory"))?
            .clone_into(&mut selection.directory);
        selection.descriptor = Some(descriptor);
        Ok(selection)
    }
    pub(crate) fn select(
        &self,
        reference: &PlanOutputRef,
    ) -> Result<Option<SelectedArtifact<'_>>, ArtifactError> {
        let mut candidates = Vec::new();
        if let Some(descriptor) = &self.descriptor {
            let fingerprint = &self.fingerprints[&reference.package];
            for entry in &descriptor.entries {
                if !self
                    .authorized_roots
                    .contains(&entry.recipe_sha256)
                {
                    continue;
                }
                let mut outputs = BTreeMap::new();
                for output in entry
                    .outputs
                    .iter()
                    .filter(|output| &output.recipe_sha256 == fingerprint)
                {
                    if let Some(previous) =
                        outputs.insert(output.output.clone(), output.key.clone())
                        && entry.manifest.outputs()[&previous]
                            != entry.manifest.outputs()[&output.key]
                    {
                        return Err(invalid(
                            "one recipe output maps to contradictory artifacts",
                        ));
                    }
                }
                if outputs.contains_key(&reference.output) {
                    candidates.push((entry, outputs));
                }
            }
        }
        if !candidates.is_empty() {
            return Ok(Some(SelectedArtifact {
                selection: self,
                candidates,
            }));
        }
        if self.policy == ArtifactPolicy::Require {
            return Err(ArtifactError::Missing(format!(
                "{}:{}",
                reference.package, reference.output
            )));
        }
        Ok(None)
    }
}
impl SelectedArtifact<'_> {
    pub(crate) fn manifest_digest(&self) -> Result<ContentDigest, ArtifactError> {
        pin(&self.candidates[0].0.manifest_sha256)
    }
    pub(crate) fn import(
        &self,
        store: &Store,
        offline: bool,
        cancellation: &Cancellation,
    ) -> Result<Option<ImportedArtifact>, ArtifactError> {
        check(cancellation)?;
        // A shared library may be carried by several authorized applications.
        // Reuse any verified closure already present before opening transport.
        for (entry, outputs) in &self.candidates {
            let manifest = pin(&entry.manifest_sha256)?;
            let root = RootName::new(format!("artifact_{manifest}"))
                .map_err(|e| invalid(e.to_string()))?;
            if store
                .operation()?
                .build_references(&root)?
                .is_some()
            {
                return Ok(Some(ImportedArtifact {
                    admitted: AdmittedResult::open(store, &root, manifest, cancellation)?,
                    outputs: outputs.clone(),
                }));
            }
        }
        for (entry, outputs) in &self.candidates {
            let mut file = match verify_bundle(
                &self.selection.directory.join(&entry.bundle),
                pin(&entry.bundle_sha256)?,
                cancellation,
            ) {
                Err(ArtifactError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
                    continue;
                }
                other => other?,
            };
            let manifest = pin(&entry.manifest_sha256)?;
            let root = RootName::new(format!("artifact_{manifest}"))
                .map_err(|e| invalid(e.to_string()))?;
            return Ok(Some(ImportedArtifact {
                admitted: crate::bundle::import_bundle(
                    store,
                    &root,
                    manifest,
                    &mut file,
                    cancellation,
                )?,
                outputs: outputs.clone(),
            }));
        }
        if let Some(directory) = &self.selection.cache_directory
            && let Some(imported) = self.import_cache(
                store,
                &cache::Cache::Directory(directory),
                cancellation,
            )?
        {
            return Ok(Some(imported));
        }
        if !offline && let Some(origin) = &self.selection.cache_origin {
            let cache = cache::Cache::https(origin, self.selection.cache_ca.as_deref())?;
            if let Some(imported) = self.import_cache(store, &cache, cancellation)? {
                return Ok(Some(imported));
            }
        }
        if self.selection.policy == ArtifactPolicy::Require {
            return Err(ArtifactError::Missing(
                self.candidates[0].0.locked.identity.clone(),
            ));
        }
        Ok(None)
    }

    fn import_cache(
        &self,
        store: &Store,
        cache: &cache::Cache<'_>,
        cancellation: &Cancellation,
    ) -> Result<Option<ImportedArtifact>, ArtifactError> {
        let mut refusal = None;
        let start = std::time::Instant::now();
        for (entry, outputs) in &self.candidates {
            let manifest = pin(&entry.manifest_sha256)?;
            let root = RootName::new(format!("artifact_{manifest}"))
                .map_err(|e| invalid(e.to_string()))?;
            match cache.import(
                store,
                &root,
                manifest,
                &entry.manifest,
                start,
                cancellation,
            ) {
                Ok(Some(admitted)) => {
                    return Ok(Some(ImportedArtifact {
                        admitted,
                        outputs: outputs.clone(),
                    }));
                }
                Ok(None) => {}
                Err(
                    error @ ArtifactError::Remote {
                        ..
                    },
                ) => {
                    refusal.get_or_insert(error);
                }
                Err(error) => return Err(error),
            }
        }
        check(cancellation)?;
        if self.selection.policy == ArtifactPolicy::Require
            && let Some(error) = refusal
        {
            return Err(error);
        }
        Ok(None)
    }
}
