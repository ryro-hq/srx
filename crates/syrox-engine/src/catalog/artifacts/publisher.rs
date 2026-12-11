use super::{ArtifactDescriptor, ArtifactError, MAX_DESCRIPTOR, invalid, read_file};
use crate::{config::ArtifactPublisher, store::ContentDigest};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair as _, UnparsedPublicKey};
use rustls::pki_types::{PrivatePkcs8KeyDer, pem::PemObject as _};
use std::{
    io::{Read, Write as _},
    path::Path,
};
use syrox_encoding::formats::ARTIFACT_PUBLISHER_SIGNATURE_LINE;
use zeroize::Zeroizing;

const HEADER: &[u8] = ARTIFACT_PUBLISHER_SIGNATURE_LINE.as_bytes();
const DIGEST_BYTES: usize = 32;
const SIGNATURE_BYTES: usize = 64;
const ENVELOPE_BYTES: usize = HEADER.len() + DIGEST_BYTES + SIGNATURE_BYTES;
const MAX_KEY_BYTES: u64 = 4096;

/// Sign the exact bytes of a reviewed descriptor using an unencrypted PKCS#8
/// PEM key. The independently supplied raw public key must match the signer.
/// Write a detached signature without replacing an existing output.
pub fn sign_artifacts(
    descriptor: &Path,
    private_key: impl Read,
    expected_public_key: &[u8; 32],
    output: &Path,
) -> Result<ContentDigest, ArtifactError> {
    let bytes = read_file(descriptor, MAX_DESCRIPTOR)?;
    let parsed: ArtifactDescriptor =
        serde_json::from_slice(&bytes).map_err(|error| invalid(error.to_string()))?;
    parsed.validate()?;
    let digest = ContentDigest::sha256(&bytes);

    let mut pem = Zeroizing::new(Vec::new());
    private_key
        .take(MAX_KEY_BYTES + 1)
        .read_to_end(&mut pem)?;
    if pem.len() as u64 > MAX_KEY_BYTES {
        return Err(invalid(
            "publisher private key exceeds byte limit",
        ));
    }
    let key = {
        let der = Zeroizing::new(
            PrivatePkcs8KeyDer::from_pem_slice(&pem)
                .map_err(|_| invalid("publisher private key must be unencrypted PKCS#8 PEM"))?,
        );
        // Standard OpenSSL PKCS#8 keys omit the public key. Compare the
        // derived key against the independently reviewed key in all cases.
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(der.secret_pkcs8_der())
            .map_err(|_| invalid("publisher private key is not a valid Ed25519 key"))?
    };
    if key.public_key().as_ref() != expected_public_key {
        return Err(invalid(
            "signing key does not match the reviewed Ed25519 public key",
        ));
    }
    let output = std::path::absolute(output)?;
    let parent = output
        .parent()
        .ok_or_else(|| invalid("signature output requires a parent directory"))?;
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(&sign(&key, digest))?;
    file.as_file().sync_all()?;
    file.persist_noclobber(output)
        .map_err(|error| error.error)?;
    Ok(digest)
}

fn message(descriptor: ContentDigest) -> [u8; HEADER.len() + DIGEST_BYTES] {
    let mut message = [0; HEADER.len() + DIGEST_BYTES];
    message[..HEADER.len()].copy_from_slice(HEADER);
    message[HEADER.len()..].copy_from_slice(descriptor.as_bytes());
    message
}

pub(super) fn sign(key: &Ed25519KeyPair, descriptor: ContentDigest) -> [u8; ENVELOPE_BYTES] {
    let key_id = ContentDigest::sha256(key.public_key().as_ref());
    let signature = key.sign(&message(descriptor));
    let mut envelope = [0; ENVELOPE_BYTES];
    envelope[..HEADER.len()].copy_from_slice(HEADER);
    envelope[HEADER.len()..HEADER.len() + DIGEST_BYTES].copy_from_slice(key_id.as_bytes());
    envelope[HEADER.len() + DIGEST_BYTES..].copy_from_slice(signature.as_ref());
    envelope
}

pub(super) fn verify_local(
    publisher: &ArtifactPublisher,
    descriptor: ContentDigest,
) -> Result<(), ArtifactError> {
    let signature = match read_file(&publisher.signature, ENVELOPE_BYTES as u64) {
        Err(ArtifactError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ArtifactError::Untrusted(
                "signature file is missing",
            ));
        }
        Err(ArtifactError::Invalid(_)) => {
            return Err(ArtifactError::Untrusted("invalid signature file"));
        }
        result => result?,
    };
    verify(publisher, descriptor, &signature)
}

fn verify(
    publisher: &ArtifactPublisher,
    descriptor: ContentDigest,
    signature: &[u8],
) -> Result<(), ArtifactError> {
    let (key_id, signature) = signature
        .strip_prefix(HEADER)
        .and_then(|body| body.split_first_chunk::<DIGEST_BYTES>())
        .filter(|(_, signature)| signature.len() == SIGNATURE_BYTES)
        .ok_or(ArtifactError::Untrusted(
            "invalid signature framing",
        ))?;

    let key_id = ContentDigest::from_sha256_hash(*key_id);
    if publisher.revoked.contains(&key_id) {
        return Err(ArtifactError::Untrusted("signing key is revoked"));
    }
    let key = publisher
        .trusted
        .get(&key_id)
        .ok_or(ArtifactError::Untrusted(
            "signing key is not in the allowlist",
        ))?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(&message(descriptor), signature)
        .map_err(|_| ArtifactError::Untrusted("signature does not authenticate the descriptor"))
}
