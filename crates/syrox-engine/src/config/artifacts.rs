use super::{ConfigurationError, absolute_path, empty, invalid, required_string, string, table};
use crate::store::ContentDigest;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// A missing or untrusted selection may compile only under Prefer.
/// Integrity errors in authorized local caches, bundles or Store objects never do.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ArtifactPolicy {
    #[default]
    Compile,
    Prefer,
    Require,
}

#[derive(Clone, Debug, Default)]
pub struct ArtifactConfiguration {
    policy: ArtifactPolicy,
    descriptor: Option<PathBuf>,
    descriptor_pin: Option<ContentDigest>,
    publisher: Option<ArtifactPublisher>,
    cache_origin: Option<String>,
    cache_ca: Option<PathBuf>,
    cache_directory: Option<PathBuf>,
}

impl ArtifactConfiguration {
    pub(super) fn parse(mut fields: toml::Table) -> Result<Self, ConfigurationError> {
        let policy = match string(&mut fields, "policy")?
            .as_deref()
            .unwrap_or("compile")
        {
            "compile" => ArtifactPolicy::Compile,
            "prefer" => ArtifactPolicy::Prefer,
            "require" => ArtifactPolicy::Require,
            _ => {
                return Err(invalid(
                    "artifacts.policy must be compile, prefer or require",
                ));
            }
        };
        let descriptor = path_field(&mut fields, "descriptor")?;
        let descriptor_pin = string(&mut fields, "descriptor-sha256")?
            .map(|value| {
                value.parse().map_err(|_| {
                    invalid("artifacts.descriptor-sha256 must be a lowercase SHA-256 digest")
                })
            })
            .transpose()?;
        let publisher = table(&mut fields, "publisher")?
            .map(ArtifactPublisher::parse)
            .transpose()?;
        let cache_origin = string(&mut fields, "cache-origin")?
            .map(|value| {
                crate::acquire::https::validate_https_origin(&value)
                    .map(|origin| origin.ascii_serialization())
                    .map_err(|_| invalid("artifacts.cache-origin must be an HTTPS origin without a path, query or credentials"))
            })
            .transpose()?;
        if cache_origin.is_some() && publisher.is_none() {
            return Err(invalid(
                "artifacts.cache-origin requires a publisher policy",
            ));
        }
        let cache_ca = path_field(&mut fields, "cache-ca")?;
        if cache_ca.is_some() && cache_origin.is_none() {
            return Err(invalid(
                "artifacts.cache-ca requires artifacts.cache-origin",
            ));
        }
        let cache_directory = path_field(&mut fields, "cache-directory")?;
        if descriptor.is_none()
            && (policy != ArtifactPolicy::Compile
                || publisher.is_some()
                || descriptor_pin.is_some()
                || cache_directory.is_some())
        {
            return Err(invalid(
                "artifact selection requires a descriptor",
            ));
        }
        if descriptor.is_some() && descriptor_pin.is_none() && publisher.is_none() {
            return Err(invalid(
                "artifact selection requires a descriptor pin or a publisher policy",
            ));
        }
        empty(&fields)?;
        Ok(Self {
            policy,
            descriptor,
            descriptor_pin,
            publisher,
            cache_origin,
            cache_ca,
            cache_directory,
        })
    }

    pub const fn policy(&self) -> ArtifactPolicy {
        self.policy
    }
    pub fn descriptor(&self) -> Option<(&Path, ContentDigest)> {
        self.descriptor
            .as_deref()
            .zip(self.descriptor_pin)
    }
    pub(crate) fn descriptor_path(&self) -> Option<&Path> {
        self.descriptor.as_deref()
    }
    pub(crate) const fn publisher(&self) -> Option<&ArtifactPublisher> {
        self.publisher.as_ref()
    }
    pub(crate) fn cache_origin(&self) -> Option<&str> {
        self.cache_origin.as_deref()
    }
    pub(crate) fn cache_ca(&self) -> Option<&Path> {
        self.cache_ca.as_deref()
    }
    pub(crate) fn cache_directory(&self) -> Option<&Path> {
        self.cache_directory.as_deref()
    }
}

fn path_field(fields: &mut toml::Table, name: &str) -> Result<Option<PathBuf>, ConfigurationError> {
    string(fields, name)?
        .map(|value| {
            let path = PathBuf::from(value);
            absolute_path(&path)?;
            Ok(path)
        })
        .transpose()
}

#[derive(Clone, Debug)]
pub(crate) struct ArtifactPublisher {
    pub signature: PathBuf,
    pub trusted: BTreeMap<ContentDigest, [u8; 32]>,
    pub revoked: BTreeSet<ContentDigest>,
}

impl ArtifactPublisher {
    fn parse(mut fields: toml::Table) -> Result<Self, ConfigurationError> {
        let signature = PathBuf::from(required_string(&mut fields, "signature")?);
        absolute_path(&signature)?;
        // Only the locally configured public keys can establish authority. Revocation
        // uses their SHA-256 fingerprints and takes precedence over the allowlist.
        let trusted: BTreeMap<_, _> = key_array(&mut fields, "trusted-keys")?
            .into_iter()
            .map(|key| {
                (
                    ContentDigest::sha256(key.as_bytes()),
                    *key.as_bytes(),
                )
            })
            .collect();
        if trusted.is_empty() {
            return Err(invalid(
                "artifacts.publisher.trusted-keys must not be empty",
            ));
        }
        let revoked = key_array(&mut fields, "revoked-keys")?;
        empty(&fields)?;
        Ok(Self {
            signature,
            trusted,
            revoked,
        })
    }
}

fn key_array(
    fields: &mut toml::Table,
    name: &str,
) -> Result<BTreeSet<ContentDigest>, ConfigurationError> {
    let Some(value) = fields.remove(name) else {
        return Ok(BTreeSet::new());
    };
    let toml::Value::Array(values) = value else {
        return Err(invalid(&format!(
            "artifacts.publisher.{name} must be an array"
        )));
    };
    if values.len() > 32 {
        return Err(invalid(&format!(
            "artifacts.publisher.{name} allows at most 32 entries"
        )));
    }
    values
        .into_iter()
        .map(|value| {
            value
                .as_str()
                .and_then(|key| key.parse().ok())
                .ok_or_else(|| {
                    invalid(&format!(
                        "artifacts.publisher.{name} entries must be 64 lowercase hex characters"
                    ))
                })
        })
        .collect()
}
