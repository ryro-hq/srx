use super::*;
use crate::acquire::https::{serve_observed_test_https, serve_test_https};
use rustls::pki_types::CertificateDer;
use std::time::Duration;

struct Remote {
    fixture: Fixture,
    manifest: ContentDigest,
    object: ContentDigest,
    manifest_bytes: Vec<u8>,
    object_bytes: Vec<u8>,
}

impl Remote {
    fn new() -> Self {
        let fixture = Fixture::new();
        publisher::setup(&fixture, &publisher::key(1));
        fs::remove_file(fixture.temp.path().join("fixture.bundle")).unwrap();
        let result = &fixture.descriptor.entries[0].manifest;
        let manifest = result.digest().unwrap();
        let object = result.outputs()["application"].artifact;
        let manifest_bytes = result.encode().unwrap();
        let object_bytes = Store::open(&fixture.temp.path().join("producer"))
            .unwrap()
            .operation()
            .unwrap()
            .read_verified(object, 4096)
            .unwrap()
            .unwrap()
            .as_bytes()
            .to_vec();
        Self {
            fixture,
            manifest,
            object,
            manifest_bytes,
            object_bytes,
        }
    }

    fn config(&self, origin: &str, policy: &str) -> String {
        let dir = self.fixture.temp.path();
        format!(
            "[artifacts]\npolicy = '{policy}'\ndescriptor = {:?}\ncache-origin = '{origin}'\n\
            [artifacts.publisher]\nsignature = {:?}\ntrusted-keys = ['{}']",
            dir.join("artifacts.json"),
            dir.join("artifacts.sig"),
            publisher::key_hex(&publisher::key(1)),
        )
    }

    fn import(
        &self,
        cache_url: &str,
        policy: &str,
        certificate: Option<CertificateDer<'static>>,
        offline: bool,
        cancellation: &Cancellation,
    ) -> Result<Option<crate::result::AdmittedResult>, ArtifactError> {
        let origin = cache_url
            .strip_suffix("/object")
            .unwrap_or(cache_url);
        let config = self.config(origin, policy);
        let config = if let Some(certificate) = certificate {
            let ca = self.fixture.temp.path().join("cache-ca.der");
            fs::write(&ca, certificate.as_ref()).unwrap();
            config.replacen(
                "[artifacts]\n",
                &format!("[artifacts]\ncache-ca = {ca:?}\n"),
                1,
            )
        } else {
            config
        };
        let user =
            UserConfiguration::parse(&config, self.fixture.temp.path().join("receiver")).unwrap();
        let selection = ArtifactSelection::resolve(&self.fixture.prepared, user.artifacts())?;
        let selected = selection
            .select(&self.fixture.reference)?
            .unwrap();
        Ok(selected
            .import(
                &Store::initialize(user.store()).unwrap(),
                offline,
                cancellation,
            )?
            .map(|imported| imported.admitted))
    }

    fn manifest_path(&self) -> String {
        format!("/results/sha256/{}", self.manifest)
    }

    fn object_path(&self) -> String {
        format!("/objects/sha256/{}", self.object)
    }

    fn manifest_reply(&self) -> (Option<String>, Vec<u8>, Duration) {
        (
            Some(self.manifest_path()),
            ok(&self.manifest_bytes),
            Duration::ZERO,
        )
    }

    fn check_absent(&self) {
        let store = Store::open(&self.fixture.temp.path().join("receiver")).unwrap();
        let operation = store.operation().unwrap();
        let root = RootName::new(format!("artifact_{}", self.manifest)).unwrap();
        assert!(
            operation
                .build_references(&root)
                .unwrap()
                .is_none()
        );
        assert!(operation.verify(self.manifest).unwrap().is_none());
        assert!(operation.verify(self.object).unwrap().is_none());
    }
}

fn response(status: &str, length: usize, body: &[u8]) -> Vec<u8> {
    let header =
        format!("HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n");
    [header.as_bytes(), body].concat()
}

fn ok(body: &[u8]) -> Vec<u8> {
    response("200 OK", body.len(), body)
}

#[test]
fn https_substitute_preserves_identity_and_can_be_reopened_offline() {
    let remote = Remote::new();
    let (url, cert, server) = serve_test_https(vec![
        remote.manifest_reply(),
        (
            Some(remote.object_path()),
            ok(&remote.object_bytes),
            Duration::ZERO,
        ),
    ]);
    let cancel = Cancellation::default();
    let admitted = remote
        .import(&url, "require", Some(cert), false, &cancel)
        .unwrap()
        .unwrap();
    server.join().unwrap();
    let output = admitted.output("application").unwrap();
    let expected = &remote.fixture.descriptor.entries[0]
        .manifest
        .outputs()["application"];
    assert_eq!(output.identity.action, expected.action);
    assert_eq!(output.identity.artifact, remote.object);
    assert_eq!(
        output.identity.origin,
        OutputOrigin::Imported {
            manifest: remote.manifest
        }
    );
    let reused = remote
        .import(&url, "require", None, true, &cancel)
        .unwrap()
        .unwrap();
    assert_eq!(reused.output("application").unwrap(), output);
}

#[test]
fn https_substitution_reuses_verified_cas_objects_without_refetching_them() {
    let remote = Remote::new();
    let store = Store::initialize(&remote.fixture.temp.path().join("receiver")).unwrap();
    store
        .operation()
        .unwrap()
        .ingest(
            remote.object_bytes.as_slice(),
            remote.object,
            4096,
        )
        .unwrap();
    let (url, cert, server) = serve_test_https(vec![remote.manifest_reply()]);
    assert!(
        remote
            .import(
                &url,
                "require",
                Some(cert),
                false,
                &Cancellation::default()
            )
            .unwrap()
            .is_some()
    );
    server.join().unwrap();
}

#[test]
fn missing_or_tampered_remote_objects_never_admit_and_only_prefer_can_fall_back() {
    let remote = Remote::new();
    let mut tampered = remote.object_bytes.clone();
    *tampered.last_mut().unwrap() ^= 1;
    for (reply, reason) in [
        (response("404 Not Found", 0, b""), "status"),
        (ok(&tampered), "manifest digest"),
        (ok(&tampered[..3]), "manifest digest"),
        (
            response("200 OK", tampered.len(), &tampered[..3]),
            "transport",
        ),
    ] {
        for policy in ["require", "prefer"] {
            let (url, cert, server) = serve_test_https(vec![
                remote.manifest_reply(),
                (
                    Some(remote.object_path()),
                    reply.clone(),
                    Duration::ZERO,
                ),
            ]);
            let result = remote.import(
                &url,
                policy,
                Some(cert),
                false,
                &Cancellation::default(),
            );
            if policy == "require" {
                assert!(
                    matches!(
                        result,
                        Err(ArtifactError::Remote { digest, reason: ref msg })
                            if digest == remote.object && msg.contains(reason)
                    ),
                    "expected {reason}: {result:?}"
                );
            } else {
                assert!(result.unwrap().is_none());
            }
            server.join().unwrap();
            remote.check_absent();
        }
    }
}

#[test]
fn interruption_in_second_object_discards_the_whole_staged_transfer() {
    let mut remote = Remote::new();
    let mut extra_bytes = remote.object_bytes.clone();
    *extra_bytes.last_mut().unwrap() ^= 1;
    let extra = ContentDigest::sha256(&extra_bytes);
    let entry = &mut remote.fixture.descriptor.entries[0];
    let mut value = serde_json::to_value(&entry.manifest).unwrap();
    value["outputs"]["docs"] = value["outputs"]["application"].clone();
    value["outputs"]["docs"]["output"] = "doc".into();
    value["outputs"]["docs"]["artifact"] = extra.to_string().into();
    entry.manifest = serde_json::from_value(value).unwrap();
    remote.manifest = entry.manifest.digest().unwrap();
    remote.manifest_bytes = entry.manifest.encode().unwrap();
    entry.manifest_sha256 = remote.manifest.to_string();
    entry.outputs.push(ArtifactOutput {
        recipe_sha256: entry.recipe_sha256.clone(),
        output: "doc".into(),
        key: "docs".into(),
    });
    publisher::setup(&remote.fixture, &publisher::key(1));
    let mut objects = [
        (remote.object, &remote.object_bytes),
        (extra, &extra_bytes),
    ];
    objects.sort_by_key(|(digest, _)| *digest);
    let [(first, good), (second, bad)] = objects;
    let (url, cert, server) = serve_test_https(vec![
        remote.manifest_reply(),
        (
            Some(format!("/objects/sha256/{first}")),
            ok(good),
            Duration::ZERO,
        ),
        (
            Some(format!("/objects/sha256/{second}")),
            response("200 OK", bad.len(), &bad[..3]),
            Duration::ZERO,
        ),
    ]);
    let result = remote.import(
        &url,
        "require",
        Some(cert),
        false,
        &Cancellation::default(),
    );
    assert!(matches!(result, Err(ArtifactError::Remote { digest, .. }) if digest == second));
    server.join().unwrap();
    remote.check_absent();
    let store = Store::open(&remote.fixture.temp.path().join("receiver")).unwrap();
    assert!(
        store
            .operation()
            .unwrap()
            .verify(extra)
            .unwrap()
            .is_none()
    );
}

#[test]
fn wrong_manifest_and_redirects_are_refused_before_requesting_objects() {
    let remote = Remote::new();
    let mut mutated = remote.manifest_bytes.clone();
    mutated[0] ^= 1;
    for (reply, reason) in [
        (ok(&mutated), "authorized descriptor"),
        (b"HTTP/1.1 302 Found\r\nLocation: /fallback\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(), "redirect"),
    ] {
        let (url, cert, server) = serve_test_https(vec![
            (Some(remote.manifest_path()), reply, Duration::ZERO),
        ]);
        let result = remote.import(&url, "require", Some(cert), false, &Cancellation::default());
        assert!(matches!(
            result,
            Err(ArtifactError::Remote { digest, reason: ref msg })
                if digest == remote.manifest && msg.contains(reason)
        ), "{result:?}");
        server.join().unwrap();
        remote.check_absent();
    }
}

#[test]
fn offline_cache_miss_does_not_contact_the_configured_origin() {
    let remote = Remote::new();
    let url = "https://localhost:1";
    let result = remote.import(
        url,
        "require",
        None,
        true,
        &Cancellation::default(),
    );
    assert!(
        matches!(result, Err(ArtifactError::Missing(_))),
        "{result:?}"
    );
    assert!(
        remote
            .import(
                url,
                "prefer",
                None,
                true,
                &Cancellation::default()
            )
            .unwrap()
            .is_none()
    );
    remote.check_absent();
}

#[test]
fn cancellation_is_not_a_remote_miss_under_prefer() {
    let remote = Remote::new();
    let cancel = Cancellation::default();
    let token = cancel.clone();
    let (url, cert, server) = serve_observed_test_https(
        vec![
            remote.manifest_reply(),
            (
                Some(remote.object_path()),
                ok(&remote.object_bytes),
                Duration::from_millis(500),
            ),
        ],
        move |index| {
            if index == 1 {
                token.cancel();
            }
        },
    );
    let result = remote.import(&url, "prefer", Some(cert), false, &cancel);
    assert!(
        matches!(result, Err(ArtifactError::Cancelled)),
        "{result:?}"
    );
    server.join().unwrap();
    remote.check_absent();
}

#[test]
fn cache_requires_an_explicit_https_origin_and_publisher_policy() {
    let remote = Remote::new();
    let parse = |text: &str| UserConfiguration::parse(text, "/tmp/cache-config-test".into());
    assert!(parse(&remote.config("https://example.org:4443", "require")).is_ok());
    let config = remote.config("https://example.org:4443", "require");
    for field in [
        "cache-ca = 'relative.pem'",
        "cache-directory = 'relative'",
    ] {
        assert!(
            parse(&config.replacen("[artifacts]", &format!("[artifacts]\n{field}"), 1)).is_err()
        );
    }
    assert!(parse("[artifacts]\ncache-ca = '/tmp/cache-ca.pem'").is_err());
    assert!(parse("[artifacts]\ncache-directory = '/tmp/cache'").is_err());
    for origin in [
        "http://example.org",
        "https://example.org/proxy",
        "https://example.org/?token=secret",
        "https://user:pass@example.org",
        "https://example.org#catalog",
    ] {
        assert!(
            parse(&remote.config(origin, "require")).is_err(),
            "{origin}"
        );
    }
    assert!(
        parse(&format!(
            "[artifacts]\npolicy = 'require'\ndescriptor = '/tmp/artifacts.json'\n\
         descriptor-sha256 = '{}'\ncache-origin = 'https://example.org'",
            remote.manifest,
        ))
        .is_err()
    );
}

#[test]
fn local_cache_miss_can_fall_back_but_incomplete_or_corrupt_closure_cannot() {
    let remote = Remote::new();
    let dir = remote.fixture.temp.path();
    let cache = dir.join("cache");
    fs::create_dir_all(cache.join("results/sha256")).unwrap();
    fs::create_dir_all(cache.join("objects/sha256")).unwrap();
    let config = remote
        .config("https://localhost:1", "prefer")
        .replacen(
            "[artifacts]",
            &format!("[artifacts]\ncache-directory = {cache:?}"),
            1,
        );
    let user = UserConfiguration::parse(&config, dir.join("receiver")).unwrap();
    let store = Store::initialize(user.store()).unwrap();
    let selection = ArtifactSelection::resolve(&remote.fixture.prepared, user.artifacts()).unwrap();
    let selected = selection
        .select(&remote.fixture.reference)
        .unwrap()
        .unwrap();
    let import = || selected.import(&store, true, &Cancellation::default());
    assert!(import().unwrap().is_none());
    fs::write(
        cache
            .join("results/sha256")
            .join(remote.manifest.to_string()),
        &remote.manifest_bytes,
    )
    .unwrap();
    assert!(
        matches!(import(), Err(ArtifactError::Invalid(reason)) if reason.contains("missing object"))
    );
    fs::write(
        cache
            .join("objects/sha256")
            .join(remote.object.to_string()),
        b"corrupt object",
    )
    .unwrap();
    assert!(
        matches!(import(), Err(ArtifactError::Invalid(reason)) if reason.contains("manifest digest"))
    );
    remote.check_absent();
}
