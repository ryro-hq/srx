//! CLI contract for a qualified cache exported once and used by two Stores.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
#![allow(
    clippy::unwrap_used,
    reason = "fixture setup and assertions must succeed"
)]

#[path = "bundle/fixtures.rs"]
mod fixtures;

use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, PKCS_ED25519};
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivateKeyDer};
use serde_json::json;
use std::{
    fs,
    io::{BufRead as _, BufReader, Write as _},
    net::TcpListener,
    os::unix::fs::{MetadataExt as _, symlink},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::Arc,
    thread,
    time::{Duration, Instant},
};
use syrox_engine::{
    bundle::export_bundle,
    cancellation::Cancellation,
    catalog::Catalog,
    result::{ResultManifest, admit_result},
    store::{ContentDigest, RootName, Store},
};

fn srx(directory: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_srx"));
    command
        .current_dir(directory)
        .env("HOME", directory)
        .env("XDG_CONFIG_HOME", directory.join("config"));
    command
}

fn success(result: Output) -> String {
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

fn refusal(result: Output, message: &str) {
    assert!(
        !result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let stderr = String::from_utf8(result.stderr).unwrap();
    assert!(stderr.contains(message), "{stderr}");
}

fn digest_file(path: &Path) -> ContentDigest {
    ContentDigest::sha256(&fs::read(path).unwrap())
}

fn qualified_fixture(project: &Path, catalog: &Path) -> (ContentDigest, ContentDigest) {
    fs::create_dir_all(catalog.join("recipes")).unwrap();
    fs::write(
        catalog.join("main.srx"),
        include_str!("artifact_cache/catalog.srx"),
    )
    .unwrap();
    fs::write(
        catalog.join("catalog.toml"),
        include_str!("artifact_cache/catalog.toml"),
    )
    .unwrap();
    fs::write(
        catalog.join("recipes/contract.srx"),
        "pub struct Settings {}\n",
    )
    .unwrap();
    fs::write(
        catalog.join("toolchain.toml"),
        "build_system = \"linux-x86_64-gnu\"\nresult_system = \"linux-x86_64-gnu\"\n",
    )
    .unwrap();
    success(
        srx(catalog)
            .args(["project", "lock", "."])
            .output()
            .unwrap(),
    );
    let lock = Catalog::load(catalog)
        .unwrap()
        .lock(catalog)
        .unwrap();
    fs::write(
        catalog.join("Catalog.lock"),
        lock.encode().unwrap(),
    )
    .unwrap();
    let identity = &lock.versions[0].identity;

    let store = Store::initialize(&project.join(".srx/qualification-store")).unwrap();
    let elf = fixtures::elf(2, None, &[], None, None);
    let bytes = fixtures::artifact(&[("bin/hello", true, &elf)]);
    let artifact = ContentDigest::sha256(&bytes);
    store
        .operation()
        .unwrap()
        .ingest(bytes.as_slice(), artifact, bytes.len() as u64)
        .unwrap();
    let action = ContentDigest::sha256(b"qualified hello fixture action");
    let manifest: ResultManifest = serde_json::from_value(json!({
        "outputs": {"application": {"action": action.to_string(), "artifact": artifact.to_string(), "output": "out", "files": 1}},
        "commands": {"hello": {"application": "application", "application_path": "bin/hello", "loader": null, "loader_path": null, "libraries": []}}
    })).unwrap();
    let pin = manifest.digest().unwrap();
    let cancel = Cancellation::default();
    let root = RootName::new("qualified_hello").unwrap();
    admit_result(&store, &root, &manifest, pin, &cancel).unwrap();

    // Supply a self-contained qualification fixture; no upstream downloads,
    // compiler, or native execution are needed to exercise cache publication.
    let release = project.join(".srx/evidence");
    fs::create_dir(&release).unwrap();
    let bundle = release.join(format!("{identity}.bundle"));
    export_bundle(
        &store,
        &root,
        pin,
        &mut fs::File::create(&bundle).unwrap(),
        &cancel,
    )
    .unwrap();
    let report = json!({
        "schema": 1, "identity": identity, "name": "hello", "version": "1.0.0",
        "variant": "default", "system": "linux-x86_64-gnu",
        "native_execution": true, "offline_import_and_execution": true,
        "bundle_sha256": digest_file(&bundle).to_string(), "manifest": pin.to_string(),
        "action": action.to_string(), "artifact": artifact.to_string(),
        "toolchain": ContentDigest::sha256(b"fixture toolchain").to_string(),
    });
    fs::write(
        release.join(format!("{identity}.json")),
        report.to_string(),
    )
    .unwrap();
    fs::write(
        release.join("manifest.json"),
        json!({
            "schema":1, "catalog_lock_sha256": digest_file(&catalog.join("Catalog.lock")).to_string(),
            "project_lock_sha256": digest_file(&catalog.join("Syrox.lock")).to_string(), "packages": [report],
        })
        .to_string(),
    )
    .unwrap();
    (pin, artifact)
}

fn authorize(project: &Path, catalog: &Path, with_cache: bool) -> Command {
    let mut command = srx(project);
    command
        .args(["catalog", "authorize-artifacts"])
        .arg(catalog)
        .args([
            "--release",
            ".srx/evidence/manifest.json",
            "--evidence",
            ".srx/evidence",
            "--output",
            ".srx/evidence/artifacts.json",
        ]);
    if with_cache {
        command.args(["--cache-output", ".srx/cache"]);
    }
    command
}

#[test]
fn authorize_artifacts_recovers_partial_and_concurrent_publications() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path();
    let catalog = project.join("catalog");
    let (pin, _) = qualified_fixture(project, &catalog);
    let run = |with_cache| {
        authorize(project, &catalog, with_cache)
            .output()
            .unwrap()
    };
    let descriptor = project.join(".srx/evidence/artifacts.json");
    let cache = project.join(".srx/cache");
    let manifest = cache.join("results/sha256").join(pin.to_string());

    // A descriptor published before the cache is reusable only in paired mode.
    success(run(false));
    let bytes = fs::read(&descriptor).unwrap();
    let inode = fs::metadata(&descriptor).unwrap().ino();
    refusal(run(false), "exists");
    let first = thread::spawn({
        let mut command = authorize(project, &catalog, true);
        move || command.output().unwrap()
    });
    let output = success(run(true));
    assert_eq!(success(first.join().unwrap()), output);
    assert_eq!(fs::metadata(&descriptor).unwrap().ino(), inode);
    assert_eq!(digest_file(&manifest), pin);

    // A crash after the cache rename leaves only the complete cache.
    let cache_inode = fs::metadata(&cache).unwrap().ino();
    fs::remove_file(&descriptor).unwrap();
    assert_eq!(success(run(true)), output);
    assert_eq!(fs::read(&descriptor).unwrap(), bytes);
    let recovered_inode = fs::metadata(&descriptor).unwrap().ino();
    assert_eq!(success(run(true)), output);
    assert_eq!(
        fs::metadata(&descriptor).unwrap().ino(),
        recovered_inode
    );
    assert_eq!(fs::metadata(&cache).unwrap().ino(), cache_inode);
    assert_eq!(digest_file(&manifest), pin);
}

#[test]
fn authorize_artifacts_refuses_divergent_or_nonregular_descriptor() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path();
    let catalog = project.join("catalog");
    qualified_fixture(project, &catalog);
    let run = |with_cache| {
        authorize(project, &catalog, with_cache)
            .output()
            .unwrap()
    };
    let descriptor = project.join(".srx/evidence/artifacts.json");
    let cache = project.join(".srx/cache");
    success(run(false));
    let original = descriptor.with_extension("saved");
    fs::rename(&descriptor, &original).unwrap();
    symlink(&original, &descriptor).unwrap();
    refusal(run(true), "symlink");
    assert_eq!(fs::read_link(&descriptor).unwrap(), original);
    assert!(!cache.exists());
    fs::remove_file(&descriptor).unwrap();
    fs::create_dir(&descriptor).unwrap();
    refusal(run(true), "regular file");
    fs::remove_dir(&descriptor).unwrap();
    fs::write(&descriptor, b"previous descriptor").unwrap();
    refusal(run(true), "differs");
    assert_eq!(
        fs::read(&descriptor).unwrap(),
        b"previous descriptor"
    );
    assert!(!cache.exists());

    fs::remove_file(&descriptor).unwrap();
    success(run(true));
    let inode = fs::metadata(&cache).unwrap().ino();
    fs::write(&descriptor, b"concurrent writer").unwrap();
    refusal(run(true), "differs");
    assert_eq!(
        fs::read(&descriptor).unwrap(),
        b"concurrent writer"
    );
    assert_eq!(fs::metadata(&cache).unwrap().ino(), inode);
}

#[test]
fn authorize_artifacts_reauthenticates_cache_and_evidence_on_retry() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path();
    let catalog = project.join("catalog");
    let (pin, artifact) = qualified_fixture(project, &catalog);
    let run = || {
        authorize(project, &catalog, true)
            .output()
            .unwrap()
    };
    let descriptor = project.join(".srx/evidence/artifacts.json");
    let cache = project.join(".srx/cache");
    fs::create_dir(&cache).unwrap();
    assert!(!run().status.success());
    assert!(!descriptor.exists());
    fs::remove_dir(&cache).unwrap();
    success(run());
    let bytes = fs::read(&descriptor).unwrap();
    for file in [
        cache.join("results/sha256").join(pin.to_string()),
        cache
            .join("objects/sha256")
            .join(artifact.to_string()),
    ] {
        let original = fs::read(&file).unwrap();
        let mut corrupt = original.clone();
        corrupt[0] ^= 1;
        fs::write(&file, &corrupt).unwrap();
        refusal(run(), "cache file content differs");
        assert_eq!(fs::read(&file).unwrap(), corrupt);
        assert_eq!(fs::read(&descriptor).unwrap(), bytes);
        fs::write(&file, original).unwrap();
    }
    fs::remove_file(&descriptor).unwrap();
    let extra = cache.join("extra");
    fs::write(&extra, b"keep").unwrap();
    assert!(!run().status.success());
    assert_eq!(fs::read(&extra).unwrap(), b"keep");
    assert!(!descriptor.exists());
    fs::remove_file(extra).unwrap();

    let object = cache
        .join("objects/sha256")
        .join(artifact.to_string());
    let saved = project.join("saved-object");
    fs::rename(&object, &saved).unwrap();
    assert!(!run().status.success());
    assert!(!descriptor.exists());
    symlink(&saved, &object).unwrap();
    assert!(!run().status.success());
    assert_eq!(fs::read_link(&object).unwrap(), saved);
    assert!(!descriptor.exists());
    fs::remove_file(&object).unwrap();
    fs::rename(saved, object).unwrap();

    // An existing exact pair must still pass the original release checks.
    success(run());
    let manifest = project.join(".srx/evidence/manifest.json");
    let mut release: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest).unwrap()).unwrap();
    release["packages"][0]["native_execution"] = false.into();
    fs::write(manifest, release.to_string()).unwrap();
    refusal(run(), "successful qualification");
    assert_eq!(fs::read(&descriptor).unwrap(), bytes);
}

fn sign(project: &Path, pem: &str, public: &str) -> Output {
    let mut command = srx(project)
        .args([
            "catalog",
            "sign-artifacts",
            ".srx/artifacts.json",
            "--key-file",
            "-",
            "--public-key",
            public,
            "--output",
            ".srx/artifacts.sig",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    command
        .stdin
        .take()
        .unwrap()
        .write_all(pem.as_bytes())
        .unwrap();
    command.wait_with_output().unwrap()
}

fn serve_cache(
    directory: PathBuf,
    resources: [String; 2],
    ca_file: &Path,
) -> (String, thread::JoinHandle<()>) {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
    fs::write(ca_file, ca.pem()).unwrap();
    let key = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["127.0.0.1".into()])
        .unwrap()
        .signed_by(&key, &ca)
        .unwrap();
    let tls = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("https://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let worker = thread::spawn(move || {
        for resource in std::iter::once(None).chain(resources.iter().map(Some)) {
            let deadline = Instant::now() + Duration::from_secs(15);
            let socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "CLI did not connect");
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("accept: {error}"),
                }
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let stream = StreamOwned::new(
                ServerConnection::new(tls.clone()).unwrap(),
                socket,
            );
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let received = reader.read_line(&mut line);
            let Some(resource) = resource else {
                assert!(
                    received.is_err(),
                    "client without the CA sent an HTTP request"
                );
                continue;
            };
            received.unwrap();
            assert_eq!(line, format!("GET /{resource} HTTP/1.1\r\n"));
            while line != "\r\n" {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            }
            let body = fs::read(directory.join(resource)).unwrap();
            let mut stream = reader.into_inner();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .unwrap();
            stream.write_all(&body).unwrap();
            stream.conn.send_close_notify();
            stream.flush().unwrap();
        }
    });
    (origin, worker)
}

fn tutorial_block(name: &str, language: &str) -> &'static str {
    let marker = format!("<!-- example: {name} -->\n```{language}\n");
    let (_, rest) = include_str!("../../../docs/artifacts.md")
        .split_once(&marker)
        .unwrap();
    rest.split_once("\n```").unwrap().0
}

#[test]
fn same_export_imports_from_disk_and_private_https_with_required_publisher() {
    let temp = tempfile::tempdir().unwrap();
    let project = temp.path().join("consumer");
    fs::create_dir(&project).unwrap();
    let catalog = temp.path().join("catalog");
    let (pin, artifact) = qualified_fixture(&project, &catalog);
    success(
        authorize(&project, &catalog, true)
            .output()
            .unwrap(),
    );
    fs::rename(
        project.join(".srx/evidence/artifacts.json"),
        project.join(".srx/artifacts.json"),
    )
    .unwrap();
    fs::write(
        project.join("main.srx"),
        "inputs { pkgs = \"path:../catalog\"; }\npub let hello = pkgs::hello;\n",
    )
    .unwrap();
    success(
        srx(&project)
            .args(["project", "lock", "."])
            .output()
            .unwrap(),
    );

    let key = KeyPair::generate_for(&PKCS_ED25519).unwrap();
    let public = syrox_encoding::hex(key.public_key_raw());
    let pem = key.serialize_pem();
    let other = ContentDigest::sha256(b"not the signing key").to_string();
    let signature = project.join(".srx/artifacts.sig");
    refusal(sign(&project, &pem, &other), "does not match");
    assert!(!signature.exists());
    success(sign(&project, &pem, &public));
    let signed = digest_file(&signature);
    refusal(sign(&project, &pem, &public), "exists");
    assert_eq!(digest_file(&signature), signed);

    let descriptor = project.join(".srx/artifacts.json");
    let cache = project.join(".srx/cache");
    let config = project.join("cache.toml");
    let build = |transport: &str, publisher: &str, store: &str, offline: bool| {
        fs::write(
            &config,
            format!(
                "[artifacts]\npolicy = 'require'\ndescriptor = {descriptor:?}\n{transport}\n\
            [artifacts.publisher]\nsignature = {signature:?}\ntrusted-keys = ['{publisher}']\n"
            ),
        )
        .unwrap();
        assert!(!project.join(store).exists());
        let mut cli = srx(&project);
        cli.args([
            "build",
            ".#hello",
            "--config",
            "cache.toml",
            "--store",
            store,
        ]);
        if offline {
            cli.arg("--offline");
        }
        cli.output().unwrap()
    };
    let local = success(build(
        &format!("cache-directory = {cache:?}"),
        &public,
        ".srx/local-store",
        true,
    ));
    assert!(local.starts_with("imported "), "{local}");
    let manifest_line = format!("manifest {pin}");
    assert!(
        local.lines().any(|line| line == manifest_line),
        "{local}"
    );

    let ca = project.join(".srx/cache-ca.pem");
    let (origin, server) = serve_cache(
        cache,
        [
            format!("results/sha256/{pin}"),
            format!("objects/sha256/{artifact}"),
        ],
        &ca,
    );
    let https = format!("cache-origin = {origin:?}");
    refusal(
        build(&https, &public, ".srx/untrusted-tls", false),
        "HTTPS transport or TLS validation failed",
    );
    let trusted = format!("{https}\ncache-ca = {ca:?}");
    refusal(
        build(
            &trusted,
            &other,
            ".srx/untrusted-publisher",
            false,
        ),
        "not in the allowlist",
    );
    let settings = tutorial_block("cache-client-config", "toml")
        .replace(
            "\"/absolute/path/hello-project/.srx/authority/artifacts.json\"",
            &format!("{descriptor:?}"),
        )
        .replace(
            "\"/absolute/path/hello-project/.srx/authority/artifacts.sig\"",
            &format!("{signature:?}"),
        )
        .replace(
            "\"/absolute/path/cache-lan-ca.pem\"",
            &format!("{ca:?}"),
        )
        .replace("https://cache.lan:8443", &origin)
        .replace(
            "<reviewed raw Ed25519 public key in lowercase hex>",
            &public,
        );
    fs::write(&config, settings).unwrap();
    assert!(!project.join(".srx/store").exists());
    let command = format!(
        "srx() {{ \"$SRX_TEST_BINARY\" \"$@\"; }}\n{}",
        tutorial_block("cache-client-build", "sh")
    );
    let remote = success(
        Command::new("sh")
            .args(["-eu", "-c", &command])
            .current_dir(&project)
            .env("HOME", &project)
            .env("XDG_CONFIG_HOME", project.join("config"))
            .env("SRX_TEST_BINARY", env!("CARGO_BIN_EXE_srx"))
            .output()
            .unwrap(),
    );
    assert!(remote.starts_with("imported "), "{remote}");
    assert!(
        remote.lines().any(|line| line == manifest_line),
        "{remote}"
    );
    server.join().unwrap();
}
