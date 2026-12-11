use super::*;
use crate::realize::{RealizeError, RealizeOptions, realize_output, resolve_plan_output};
use ring::signature::{Ed25519KeyPair, KeyPair as _};

const HEADER: &str = formats::ARTIFACT_PUBLISHER_SIGNATURE_LINE;

pub(super) fn key(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

pub(super) fn key_hex(key: &Ed25519KeyPair) -> ContentDigest {
    ContentDigest::from_sha256_hash(key.public_key().as_ref().try_into().unwrap())
}

fn signed_user(
    fixture: &Fixture,
    policy: &str,
    trusted: &[&Ed25519KeyPair],
    revoked: Option<ContentDigest>,
) -> UserConfiguration {
    let trusted = trusted
        .iter()
        .map(|key| format!("'{}'", key_hex(key)))
        .collect::<Vec<_>>()
        .join(", ");
    let revoked = revoked
        .map(|id| format!("'{id}'"))
        .unwrap_or_default();
    let dir = fixture.temp.path();
    UserConfiguration::parse(
        &format!(
            "[artifacts]\npolicy = '{policy}'\ndescriptor = {:?}\n\
            [artifacts.publisher]\nsignature = {:?}\ntrusted-keys = [{trusted}]\n\
            revoked-keys = [{revoked}]",
            dir.join("artifacts.json"),
            dir.join("artifacts.sig"),
        ),
        dir.join("signed-receiver"),
    )
    .unwrap()
}

pub(super) fn setup(fixture: &Fixture, signer: &Ed25519KeyPair) -> Vec<u8> {
    let descriptor = fixture.descriptor.encode().unwrap();
    fs::write(
        fixture.temp.path().join("artifacts.json"),
        &descriptor,
    )
    .unwrap();
    fs::write(
        fixture.temp.path().join("artifacts.sig"),
        super::super::publisher::sign(signer, ContentDigest::sha256(&descriptor)),
    )
    .unwrap();
    descriptor
}

fn realize(
    fixture: &Fixture,
    user: &UserConfiguration,
) -> Result<crate::result::MaterializedArtifact, RealizeError> {
    let resolved = resolve_plan_output(&fixture.prepared, &fixture.reference).unwrap();
    realize_output(
        &resolved,
        RealizeOptions {
            configuration: user,
            worker: Path::new("/missing-worker"),
            offline: true,
        },
        &Cancellation::default(),
        |_| panic!("unexpected build progress"),
    )
}

#[test]
fn missing_descriptor_under_prefer_depends_on_authority() {
    let fixture = Fixture::new();
    let dir = fixture.temp.path();
    let config = |authority: String| {
        UserConfiguration::parse(&format!(
            "[artifacts]\npolicy = 'prefer'\ndescriptor = {:?}\ncache-directory = {:?}\n{authority}",
            dir.join("absent.json"), dir.join("cache")), dir.join("receiver")).unwrap()
    };
    let digest = ContentDigest::sha256(&fixture.descriptor.encode().unwrap());
    let pinned = config(format!("descriptor-sha256 = '{digest}'"));
    let publisher = config(format!(
        "[artifacts.publisher]\nsignature = {:?}\ntrusted-keys = ['{}']",
        dir.join("artifacts.sig"),
        key_hex(&key(1))
    ));
    assert!(
        matches!(realize(&fixture, &pinned), Err(RealizeError::Artifact(e))
        if matches!(*e, ArtifactError::Io(ref err) if err.kind() == std::io::ErrorKind::NotFound))
    );
    assert!(matches!(
        realize(&fixture, &publisher),
        Err(RealizeError::MissingToolchain)
    ));
}

#[test]
fn offline_verification_and_key_rotation_preserve_result_identity() {
    let fixture = Fixture::new();
    let old = key(1);
    let new = key(2);
    let old_id = ContentDigest::sha256(old.public_key().as_ref());
    setup(&fixture, &old);
    let user = signed_user(&fixture, "require", &[&old, &new], None);
    let output = realize(&fixture, &user).unwrap();
    let entry = &fixture.descriptor.entries[0];
    let expected = &entry.manifest.outputs()["application"];
    assert_eq!(output.identity().artifact, expected.artifact);
    assert_eq!(output.action(), expected.action);
    assert_eq!(
        output.identity().origin,
        OutputOrigin::Imported {
            manifest: entry.manifest.digest().unwrap(),
        }
    );
    fs::remove_file(fixture.temp.path().join("fixture.bundle")).unwrap();

    // Revocation must take precedence even when the key remains listed and the
    // previously authorized result is already in the Store.
    let user = signed_user(&fixture, "require", &[&old, &new], Some(old_id));
    assert!(matches!(
        realize(&fixture, &user),
        Err(RealizeError::Artifact(error)) if matches!(*error, ArtifactError::Untrusted("signing key is revoked"))
    ));

    setup(&fixture, &new);
    assert_eq!(
        realize(&fixture, &user).unwrap().identity(),
        output.identity()
    );
}

#[test]
fn wrong_signer_never_admits_and_only_prefer_falls_back() {
    let fixture = Fixture::new();
    let accepted = key(1);
    let unauthorized = key(2);
    setup(&fixture, &unauthorized);
    let require = signed_user(&fixture, "require", &[&accepted], None);
    assert!(matches!(
        realize(&fixture, &require),
        Err(RealizeError::Artifact(error)) if matches!(*error, ArtifactError::Untrusted("signing key is not in the allowlist"))
    ));
    assert!(!require.store().exists());
    let prefer = signed_user(&fixture, "prefer", &[&accepted], None);
    // The compile path is reached, but this fixture deliberately grants no
    // toolchain and has no worker.
    assert!(matches!(
        realize(&fixture, &prefer),
        Err(RealizeError::MissingToolchain)
    ));
}

#[test]
fn changed_descriptor_and_forged_signer_id_are_rejected() {
    let fixture = Fixture::new();
    let accepted = key(1);
    let other = key(2);
    let descriptor = setup(&fixture, &accepted);
    let dir = fixture.temp.path();
    let require = signed_user(&fixture, "require", &[&accepted], None);
    let mut changed = descriptor.clone();
    changed.push(b'\n');
    fs::write(dir.join("artifacts.json"), changed).unwrap();
    let check = || {
        assert!(matches!(
            realize(&fixture, &require),
            Err(RealizeError::Artifact(error)) if matches!(*error, ArtifactError::Untrusted("signature does not authenticate the descriptor"))
        ));
        assert!(!require.store().exists());
    };
    check();

    fs::write(dir.join("artifacts.json"), &descriptor).unwrap();
    let mut forged = super::super::publisher::sign(&other, ContentDigest::sha256(&descriptor));
    forged[HEADER.len()..HEADER.len() + 32]
        .copy_from_slice(ContentDigest::sha256(accepted.public_key().as_ref()).as_bytes());
    fs::write(dir.join("artifacts.sig"), forged).unwrap();
    check();
}

#[test]
fn missing_or_truncated_signature_never_downgrades_to_unsigned() {
    let fixture = Fixture::new();
    let accepted = key(1);
    let bytes = setup(&fixture, &accepted);
    let dir = fixture.temp.path();
    let signed = signed_user(&fixture, "require", &[&accepted], None);
    let signature_path = dir.join("artifacts.sig");
    let user = UserConfiguration::parse(
        &format!(
            "[artifacts]\npolicy = 'require'\ndescriptor = {:?}\ndescriptor-sha256 = '{}'\n\
            [artifacts.publisher]\nsignature = {signature_path:?}\ntrusted-keys = ['{}']",
            dir.join("artifacts.json"),
            ContentDigest::sha256(&bytes),
            key_hex(&accepted),
        ),
        signed.store().to_path_buf(),
    )
    .unwrap();
    let mut signature = fs::read(&signature_path).unwrap();
    signature.pop().unwrap();
    fs::write(&signature_path, signature).unwrap();
    assert!(matches!(
        realize(&fixture, &user),
        Err(RealizeError::Artifact(error)) if matches!(*error, ArtifactError::Untrusted("invalid signature framing"))
    ));
    fs::remove_file(&signature_path).unwrap();
    assert!(matches!(
        realize(&fixture, &user),
        Err(RealizeError::Artifact(error)) if matches!(*error, ArtifactError::Untrusted("signature file is missing"))
    ));
    assert!(!user.store().exists());
}

#[test]
fn signed_descriptor_does_not_admit_tampered_or_partial_bundles() {
    let mut fixture = Fixture::new();
    let signer = key(1);
    setup(&fixture, &signer);
    let user = signed_user(&fixture, "require", &[&signer], None);
    let path = fixture.temp.path().join("fixture.bundle");
    let original = fs::read(&path).unwrap();
    let mut altered = original.clone();
    *altered.last_mut().unwrap() ^= 1;
    let manifest = fixture.descriptor.entries[0]
        .manifest
        .digest()
        .unwrap();
    let root = RootName::new(format!("artifact_{manifest}")).unwrap();
    let check_no_root = || {
        let store = Store::open(user.store()).unwrap();
        assert!(
            store
                .operation()
                .unwrap()
                .build_references(&root)
                .unwrap()
                .is_none()
        );
    };
    for bytes in [
        altered.as_slice(),
        &original[..original.len() - 1],
    ] {
        fs::write(&path, bytes).unwrap();
        assert!(matches!(
            realize(&fixture, &user),
            Err(RealizeError::Artifact(error)) if matches!(*error, ArtifactError::Invalid(_))
        ));
        check_no_root();
    }

    // Even when the transport digest is authenticated, the object bytes
    // must match the original manifest's artifact identity.
    fixture.descriptor.entries[0].bundle_sha256 = ContentDigest::sha256(&altered).to_string();
    fs::write(&path, altered).unwrap();
    setup(&fixture, &signer);
    assert!(matches!(
        realize(&fixture, &user),
        Err(RealizeError::Artifact(error))
            if matches!(*error, ArtifactError::Bundle(crate::bundle::BundleError::Store(
                crate::store::StoreError::DigestMismatch { .. }
            )))
    ));
    check_no_root();
}

#[test]
fn publisher_config_rejects_incomplete_or_malformed_trust() {
    let valid_key = key_hex(&key(1));
    for fields in [
        format!("trusted-keys = ['{valid_key}']"),
        format!("signature = 'relative.sig'\ntrusted-keys = ['{valid_key}']"),
        "signature = '/tmp/artifacts.sig'\ntrusted-keys = []".to_owned(),
        "signature = '/tmp/artifacts.sig'\ntrusted-keys = [123]".to_owned(),
        format!(
            "signature = '/tmp/artifacts.sig'\ntrusted-keys = ['{}']",
            valid_key.to_string().to_uppercase()
        ),
        format!(
            "signature = '/tmp/artifacts.sig'\ntrusted-keys = ['{valid_key}']\nrevoked-keys = 'invalid'"
        ),
        format!(
            "signature = '/tmp/artifacts.sig'\ntrusted-keys = [{}]",
            vec![format!("'{valid_key}'"); 33].join(",")
        ),
    ] {
        let text = format!(
            "[artifacts]\npolicy = 'prefer'\ndescriptor = '/tmp/artifacts.json'\n\
             [artifacts.publisher]\n{fields}"
        );
        assert!(
            UserConfiguration::parse(&text, "/tmp/unused-store".into()).is_err(),
            "{fields}"
        );
    }
}
