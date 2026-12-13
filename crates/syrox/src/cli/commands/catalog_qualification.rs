//! Build, execute and transport one pinned catalog combination.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned, pki_types::ServerName};
use sha2::{Digest as _, Sha256};
use syrox_engine::{
    bundle::{export_bundle, import_bundle},
    cancellation::Cancellation,
    catalog::{
        Catalog, CatalogLock, HttpQualification, LOCK_FILE, LockedVersion, Qualification,
        ServiceQualification,
    },
    config::UserConfiguration,
    project::{CheckConfiguration, check_project_lock_with},
    realize::{RealizeOptions, realize_build, realize_command, resolve_build, resolve_command},
    result::{ResultCommand, ResultManifest, admit_result},
    runtime::{
        RuntimeClosure, RuntimeConfiguration, RuntimeError,
        run_runtime_configured_with_cancellation,
    },
    store::{RootName, Store},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub(super) fn qualify(
    path: &Path,
    identity: &str,
    config: &Path,
    store_path: &Path,
    output: &Path,
    checks: &CheckConfiguration,
) -> Result<()> {
    let catalog = Catalog::load(path)?;
    let old: CatalogLock = serde_json::from_slice(&fs::read(path.join(LOCK_FILE))?)?;
    let mut lock = catalog.lock(path)?;
    lock.retain_previous(&old, false)?;
    if lock != old {
        return Err("catalog lock is stale".into());
    }
    check_project_lock_with(path, checks)?;
    if catalog.schema == 2 {
        syrox_engine::project::check_catalog_with(path, &catalog, checks)?;
    }
    let entry = lock
        .versions
        .iter()
        .find(|entry| entry.identity == identity)
        .ok_or("unknown required combination")?;
    let qualification = Qualification::load(path, &entry.package)?;
    let source_catalog = Catalog {
        schema: 1,
        defaults: BTreeMap::from([(
            entry.package.name.clone(),
            entry.package.version.clone(),
        )]),
        channels: catalog
            .channels
            .iter()
            .filter(|channel| channel.name == entry.package.name)
            .cloned()
            .collect(),
        packages: vec![entry.package.clone()],
    };
    let provenance = source_catalog.verify_sources(path)?;
    let signals = crate::signals::OperationSignals::install()?;
    let cancellation = &signals.cancellation;
    let user = UserConfiguration::load_with_store(Some(config), Some(store_path))?;
    let worker = crate::cli::worker_path::build_candidate()?;
    let selection = SelectedProject::new(path, entry, checks)?;
    let reference = format!("{}#selected", selection.path().display());
    let selected = resolve_build(&reference, &user, checks)?;
    let result = realize_build(
        &selected,
        RealizeOptions {
            configuration: &user,
            worker: &worker,
            offline: false,
        },
        cancellation,
        |_| {},
    )?;
    let command = resolve_command(
        &reference,
        Some(&qualification.command),
        &user,
        checks,
    )?;
    let closure = realize_command(
        &command,
        &user,
        &worker,
        false,
        cancellation,
        |_, _| {},
    )?;
    if let Some(service) = &qualification.service {
        qualify_service_configuration(
            path,
            entry,
            service,
            checks,
            &user,
            &worker,
            cancellation,
        )?;
    }
    qualify_runtime(&closure, path, &qualification, cancellation)?;
    fs::create_dir_all(output)?;
    let producer = Store::open(store_path)?;
    let manifest = manifest(&closure, &qualification.command)?;
    let digest = manifest.digest()?;
    let root = RootName::new(format!("catalog_{identity}"))?;
    admit_result(&producer, &root, &manifest, digest, cancellation)?;
    let bundle_path = output.join(format!("{identity}.bundle"));
    let mut bundle = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&bundle_path)?;
    export_bundle(
        &producer,
        &root,
        digest,
        &mut bundle,
        cancellation,
    )?;
    bundle.sync_all()?;
    let receiver_directory = tempfile::tempdir_in(output)?;
    let receiver = Store::initialize(receiver_directory.path())?;
    let imported = import_bundle(
        &receiver,
        &root,
        digest,
        &mut File::open(&bundle_path)?,
        cancellation,
    )?;
    let imported_runtime = imported
        .command(&qualification.command)
        .ok_or("import lost runtime command")?
        .open(&receiver, cancellation)?;
    drop(imported);
    qualify_runtime(
        &imported_runtime,
        path,
        &qualification,
        cancellation,
    )?;
    let evidence = serde_json::json!({
        "schema": 1, "identity": identity, "name": entry.package.name,
        "version": entry.package.version, "variant": entry.package.variant, "system": entry.package.system,
        "action": result.action.to_string(), "artifact": result.artifact.to_string(), "receipt": result.receipt.to_string(),
        "toolchain": result.toolchain.map(|pin| pin.to_string()), "manifest": digest.to_string(),
        "bundle_sha256": file_digest(&bundle_path, cancellation)?, "provenance": provenance,
        "native_execution": true, "offline_import_and_execution": true,
        "service_preparation": qualification.service.is_some(),
    });
    let mut report = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output.join(format!("{identity}.json")))?;
    report.write_all(serde_json::to_string_pretty(&evidence)?.as_bytes())?;
    report.sync_all()?;
    Ok(())
}

pub(super) fn file_digest(path: &Path, cancellation: &Cancellation) -> Result<String> {
    let mut file = File::open(path)?;
    if !file.metadata()?.is_file()
        || file.metadata()?.len() > syrox_engine::bundle::MAX_BUNDLE_BYTES
    {
        return Err("qualification input exceeds its byte limit".into());
    }
    let mut digest = Sha256::new();
    let mut buffer = [0; 8 * 1024];
    let mut total = 0_u64;
    loop {
        cancellation.check()?;
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += u64::try_from(read)?;
        if total > syrox_engine::bundle::MAX_BUNDLE_BYTES {
            return Err("qualification input grew beyond the byte limit".into());
        }
        digest.update(&buffer[..read]);
    }
    Ok(syrox_encoding::hex(&digest.finalize()))
}

fn manifest(closure: &RuntimeClosure, name: &str) -> Result<ResultManifest> {
    let mut outputs = BTreeMap::from([(
        "application".to_owned(),
        &closure.application().output,
    )]);
    let loader = closure.loader().map(|file| {
        outputs.insert("loader".to_owned(), &file.output);
        "loader".to_owned()
    });
    let libraries = closure
        .libraries()
        .iter()
        .enumerate()
        .map(|(index, view)| {
            let key = format!("library_{index}");
            outputs.insert(key.clone(), view);
            key
        })
        .collect();
    Ok(ResultManifest::from_views(
        outputs,
        BTreeMap::from([(
            name.to_owned(),
            ResultCommand {
                application: "application".to_owned(),
                application_path: closure.application().path.clone(),
                loader,
                loader_path: closure.loader().map(|file| file.path.clone()),
                libraries,
            },
        )]),
    )?)
}

fn qualify_runtime(
    closure: &RuntimeClosure,
    path: &Path,
    qualification: &Qualification,
    cancellation: &Cancellation,
) -> Result<()> {
    let configuration = RuntimeConfiguration::default();
    let working_directory = tempfile::tempdir()?;
    if !run_runtime_configured_with_cancellation(
        closure,
        &qualification
            .version_arguments
            .iter()
            .map(OsString::from)
            .collect::<Vec<_>>(),
        working_directory.path(),
        &configuration,
        cancellation,
    )?
    .success()
    {
        return Err("native version command failed".into());
    }
    if let Some(http) = &qualification.http {
        qualify_http(closure, path, http, cancellation)?;
    }
    Ok(())
}

fn qualify_http(
    closure: &RuntimeClosure,
    path: &Path,
    http: &HttpQualification,
    cancellation: &Cancellation,
) -> Result<()> {
    let working_directory = tempfile::tempdir()?;
    let port_reservation = TcpListener::bind("127.0.0.1:0")?;
    let port = port_reservation.local_addr()?.port();
    let text =
        Qualification::text(path, &http.configuration)?.replace("@{port}", &port.to_string());
    let tls = http
        .tls
        .as_ref()
        .map(|tls| TlsProbe::new(tls.gzip))
        .transpose()?;
    let certificate_files = tls.as_ref().map(|tls| &tls.files);
    let directory = NativeConfiguration::new(
        &http.filename,
        &text,
        &http.response,
        certificate_files,
    )?;
    let configuration = directory.configuration()?;
    let config_argument = format!("/syrox/config/qualification/{}", http.filename);
    let arguments = |values: &[String]| {
        values
            .iter()
            .map(|value| OsString::from(value.replace("@{config}", &config_argument)))
            .collect::<Vec<_>>()
    };
    let valid = run_runtime_configured_with_cancellation(
        closure,
        &arguments(&http.validate_arguments),
        working_directory.path(),
        &configuration,
        cancellation,
    )?;
    if !valid.success() {
        return Err("native HTTP service validator rejected valid configuration".into());
    }
    let invalid_directory = NativeConfiguration::new(
        &http.filename,
        &Qualification::text(path, &http.invalid_configuration)?,
        &http.response,
        certificate_files,
    )?;
    let invalid_configuration = invalid_directory.configuration()?;
    let invalid = run_runtime_configured_with_cancellation(
        closure,
        &arguments(&http.validate_arguments),
        working_directory.path(),
        &invalid_configuration,
        cancellation,
    )?;
    if invalid.success() {
        return Err("native HTTP service validator accepted invalid extraConfig".into());
    }
    drop(port_reservation);
    let stop = Cancellation::default();
    let deadline = Instant::now() + Duration::from_secs(20);
    std::thread::scope(|scope| -> Result<()> {
        let server = scope.spawn(|| {
            run_runtime_configured_with_cancellation(
                closure,
                &arguments(&http.run_arguments),
                working_directory.path(),
                &configuration,
                &stop,
            )
        });
        let response = (|| -> Result<()> {
            loop {
                cancellation.check()?;
                if Instant::now() >= deadline {
                    return Err("HTTP service HTTP qualification deadline elapsed".into());
                }
                if let Ok(mut stream) = TcpStream::connect_timeout(
                    &format!("127.0.0.1:{port}").parse()?,
                    Duration::from_millis(100),
                ) {
                    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
                    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
                    if let Some(tls) = &tls {
                        let connection = ClientConnection::new(
                            Arc::clone(&tls.client),
                            ServerName::try_from("localhost")?,
                        )?;
                        return qualify_https_response(
                            StreamOwned::new(connection, stream),
                            tls.gzip,
                            &http.response,
                        );
                    }
                    stream.write_all(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
                    let mut bytes = Vec::new();
                    stream.take(4096).read_to_end(&mut bytes)?;
                    if !bytes
                        .windows(http.response.len())
                        .any(|window| window == http.response.as_bytes())
                    {
                        return Err("HTTP service HTTP response differs".into());
                    }
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
        })();
        stop.cancel();
        match server
            .join()
            .map_err(|_| "HTTP service runtime thread failed")?
        {
            Ok(_) | Err(RuntimeError::Cancelled) => {}
            Err(error) => return Err(error.into()),
        }
        response?;
        if TcpStream::connect_timeout(
            &format!("127.0.0.1:{port}").parse()?,
            Duration::from_millis(100),
        )
        .is_ok()
        {
            return Err("HTTP service listener survived runtime settlement".into());
        }
        Ok(())
    })
}

struct TlsProbe {
    client: Arc<ClientConfig>,
    files: [(&'static str, String); 2],
    gzip: bool,
}

impl TlsProbe {
    fn new(gzip: bool) -> Result<Self> {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair, KeyUsagePurpose,
        };

        // The CA never leaves this process. Only the generated server key and
        // certificate are supplied to the isolated native runtime.
        let mut ca = CertificateParams::default();
        ca.distinguished_name
            .push(DnType::CommonName, "srx qualification CA");
        ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate()?;
        let mut roots = RootCertStore::empty();
        roots.add(ca.self_signed(&ca_key)?.der().clone())?;
        let issuer = Issuer::new(ca, ca_key);
        let mut server = CertificateParams::new(vec!["localhost".into()])?;
        server
            .distinguished_name
            .push(DnType::CommonName, "localhost");
        server.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        server.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let server_key = KeyPair::generate()?;
        let certificate = server.signed_by(&server_key, &issuer)?;
        Ok(Self {
            client: Arc::new(
                ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()?
                .with_root_certificates(roots)
                .with_no_client_auth(),
            ),
            files: [
                ("server.pem", certificate.pem()),
                ("server-key.pem", server_key.serialize_pem()),
            ],
            gzip,
        })
    }
}

fn qualify_https_response(
    mut stream: impl std::io::Read + std::io::Write,
    gzip: bool,
    expected: &str,
) -> Result<()> {
    const MAX_RESPONSE: u64 = 16 * 1024;

    let encoding = if gzip {
        "Accept-Encoding: gzip\r\n"
    } else {
        ""
    };
    write!(
        stream,
        "GET / HTTP/1.0\r\nHost: localhost\r\n{encoding}Connection: close\r\n\r\n"
    )?;
    stream.flush()?;
    let mut bytes = Vec::new();
    stream
        .take(MAX_RESPONSE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_RESPONSE {
        return Err("HTTPS qualification response exceeds limit".into());
    }
    check_https_response(&bytes, gzip, expected)
}

fn check_https_response(bytes: &[u8], gzip: bool, expected: &str) -> Result<()> {
    let header_end = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("HTTPS qualification response lacks HTTP headers")?;
    let mut headers = std::str::from_utf8(&bytes[..header_end])?.split("\r\n");
    let status = headers.next().unwrap_or_default();
    if !matches!(
        status
            .split_ascii_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .as_slice(),
        ["HTTP/1.0" | "HTTP/1.1", "200"]
    ) {
        return Err("HTTPS qualification requires HTTP 200".into());
    }
    let body = &bytes[header_end + 4..];
    let mut content_length = None;
    let mut encoding = None;
    for header in headers {
        let (name, value) = header
            .split_once(':')
            .ok_or("invalid HTTPS response header")?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err("invalid HTTPS response header name".into());
        }
        let value = value.trim_matches([' ', '\t']);
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some()
                || value.is_empty()
                || !value.bytes().all(|b| b.is_ascii_digit())
            {
                return Err("invalid HTTPS Content-Length".into());
            }
            content_length = Some(value.parse::<usize>()?);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err("unsupported HTTPS transfer encoding".into());
        } else if name.eq_ignore_ascii_case("content-encoding") && encoding.replace(value).is_some()
        {
            return Err("ambiguous HTTPS content encoding".into());
        }
    }
    if content_length.is_some_and(|length| length != body.len()) {
        return Err("HTTPS response differs from its Content-Length".into());
    }
    if gzip {
        if !encoding.is_some_and(|value| value.eq_ignore_ascii_case("gzip")) {
            return Err("HTTPS qualification response is not gzip-encoded".into());
        }
        let mut decoded = Vec::new();
        flate2::read::MultiGzDecoder::new(body)
            .take(expected.len() as u64 + 1)
            .read_to_end(&mut decoded)?;
        if decoded != expected.as_bytes() {
            return Err("HTTPS qualification decoded response differs".into());
        }
    } else if encoding.is_some_and(|value| !value.eq_ignore_ascii_case("identity")) {
        return Err("unexpected HTTPS content encoding".into());
    } else if body != expected.as_bytes() {
        return Err("HTTPS qualification response differs".into());
    }
    Ok(())
}

struct NativeConfiguration(tempfile::TempDir);

/// A locked consumer invokes the shared selector with the exact matrix request.
struct SelectedProject(tempfile::TempDir);

impl SelectedProject {
    fn path(&self) -> std::path::PathBuf {
        self.0.path().join("consumer")
    }

    fn new(path: &Path, entry: &LockedVersion, checks: &CheckConfiguration) -> Result<Self> {
        Self::with_configuration(path, entry, checks, None)
    }

    fn with_configuration(
        path: &Path,
        entry: &LockedVersion,
        checks: &CheckConfiguration,
        extra: Option<&str>,
    ) -> Result<Self> {
        let temporary = tempfile::tempdir()?;
        let catalog = syrox_engine::project::open_locked_project_with(path, checks)?;
        let loaded = catalog.loaded();
        let catalog_path = temporary.path().join("pkgs");
        fs::create_dir(&catalog_path)?;
        fs::write(
            catalog_path.join("main.srx"),
            loaded.main_source().text(),
        )?;
        for input in loaded.inputs() {
            let directory = input
                .locator()
                .strip_prefix("modules:")
                .ok_or("catalog qualification requires local module inputs")?;
            for source in input.files() {
                let destination = catalog_path
                    .join(directory)
                    .join(source.relative_path());
                fs::create_dir_all(
                    destination
                        .parent()
                        .ok_or("module source has no directory")?,
                )?;
                fs::write(
                    destination,
                    loaded
                        .sources()
                        .get(source.source_id())
                        .ok_or("missing catalog source")?
                        .text(),
                )?;
            }
        }
        for asset in loaded.assets() {
            let mut bytes = Vec::new();
            File::open(loaded.path().join(asset.relative_path()))?
                .take(asset.size().saturating_add(1))
                .read_to_end(&mut bytes)?;
            if u64::try_from(bytes.len())? != asset.size()
                || <[u8; 32]>::from(Sha256::digest(&bytes)) != *asset.digest()
            {
                return Err("catalog asset changed while preparing the selected project".into());
            }
            let destination = catalog_path.join(asset.relative_path());
            fs::create_dir_all(
                destination
                    .parent()
                    .ok_or("catalog asset has no directory")?,
            )?;
            fs::write(destination, bytes)?;
        }
        syrox_engine::project::lock_project_with(&catalog_path, checks)?;
        let package = &entry.package;
        let project_path = temporary.path().join("consumer");
        fs::create_dir_all(project_path.join("recipes/selected"))?;
        fs::write(
            project_path.join("main.srx"),
            format!(
                r#"
            inputs {{ pkgs = "path:../pkgs"; catalog = "modules:recipes"; }}
            pub fn selected_recipe() -> std::Recipe {{
                std::recipe_value(std::package_recipe(pkgs.{} {{ version = {:?}; variant = {:?}; system = {:?}; }}))
            }}
            pub publish(catalog, recipe): std::Recipe;
        "#,
                package.factory, package.version, package.variant, package.system
            ),
        )?;
        fs::write(
            project_path.join("recipes/selected/package.srx"),
            "pub fn recipe() -> std::Recipe { project::selected_recipe() }\n",
        )?;
        if let Some(extra) = extra {
            let mut main = OpenOptions::new()
                .append(true)
                .open(project_path.join("main.srx"))?;
            writeln!(main, "{extra}")?;
        }
        syrox_engine::project::lock_project_with(&project_path, checks)?;
        Ok(Self(temporary))
    }
}

fn qualify_service_configuration(
    path: &Path,
    entry: &LockedVersion,
    service: &ServiceQualification,
    checks: &CheckConfiguration,
    user: &UserConfiguration,
    worker: &Path,
    cancellation: &Cancellation,
) -> Result<()> {
    use syrox_engine::{
        deployment::manifest::{DeploymentError, prepare_consumer},
        project::prepare_project_consumer_with,
    };
    for (settings, valid) in [
        (&service.valid_settings, true),
        (&service.invalid_settings, false),
    ] {
        let literal =
            |text: &str| -> Result<String> { Ok(serde_json::to_string(text)?.replace('$', "\\$")) };
        let project = Qualification::text(path, &service.project)?
            .replace("@{version}", &literal(&entry.package.version)?)
            .replace("@{variant}", &literal(&entry.package.variant)?)
            .replace("@{system}", &literal(&entry.package.system)?)
            .replace(
                "@{settings}",
                &Qualification::text(path, settings)?,
            );
        let selection = SelectedProject::with_configuration(path, entry, checks, Some(&project))?;
        let plan = prepare_project_consumer_with(&selection.path(), checks, "os")?;
        match prepare_consumer(
            plan,
            "os",
            user,
            worker,
            false,
            cancellation,
            |_, _| {},
        ) {
            Ok(_) if valid => {}
            Err(DeploymentError::ConfigurationValidation {
                ..
            }) if !valid => {}
            Ok(_) => {
                return Err(
                    "selected HTTP service accepted invalid extraConfig during service preparation"
                        .into(),
                );
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

impl NativeConfiguration {
    fn new(
        filename: &str,
        text: &str,
        response: &str,
        certificate_files: Option<&[(&str, String); 2]>,
    ) -> Result<Self> {
        let result = Self(tempfile::tempdir()?);
        for (name, content) in [
            (filename, text),
            ("index.html", response),
        ]
        .into_iter()
        .chain(
            certificate_files
                .into_iter()
                .flatten()
                .map(|(name, value)| (*name, value.as_str())),
        ) {
            let path = result.0.path().join(name);
            fs::write(&path, content)?;
            fs::set_permissions(path, fs::Permissions::from_mode(0o400))?;
        }
        fs::set_permissions(result.0.path(), fs::Permissions::from_mode(0o500))?;
        Ok(result)
    }

    fn configuration(&self) -> Result<RuntimeConfiguration> {
        Ok(RuntimeConfiguration::new(
            "qualification",
            File::open(self.0.path())?,
            BTreeMap::new(),
        )?)
    }
}

impl Drop for NativeConfiguration {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.0.path(), fs::Permissions::from_mode(0o700));
    }
}

#[cfg(test)]
mod https_tests {
    use super::*;

    #[test]
    fn https_response_requires_status_exact_body_and_decodable_gzip() {
        let body = "verified response";
        let plain = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nverified response";
        assert!(check_https_response(plain, false, body).is_ok());
        assert!(check_https_response(plain, true, body).is_err());
        assert!(check_https_response(plain, false, "verified").is_err());
        assert!(
            check_https_response(
                b"HTTP/1.0 404 Not Found\r\n\r\nverified response",
                false,
                body
            )
            .is_err()
        );
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        encoder.write_all(body.as_bytes()).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: GZip\r\nContent-Length: {}\r\n\r\n",
            compressed.len()
        )
        .into_bytes();
        response.extend_from_slice(&compressed);
        assert!(check_https_response(&response, true, body).is_ok());
        response.pop();
        assert!(check_https_response(&response, true, body).is_err());
    }

    #[test]
    fn https_response_checks_the_declared_wire_length() {
        for (header, accepted) in [
            ("Content-Length: 5", true),
            ("content-length: 6", false),
            ("Content-Length: 4", false),
            ("Content-Length: +5", false),
            ("Content-Length : 6", false),
            ("Content-Length: 5\r\nContent-Length: 5", false),
            ("Transfer-Encoding: chunked", false),
            ("Content-Encoding: identity", true),
            ("Content-Encoding: gzip", false),
        ] {
            let response = format!("HTTP/1.0 200 OK\r\n{header}\r\n\r\nready");
            assert_eq!(
                check_https_response(response.as_bytes(), false, "ready").is_ok(),
                accepted
            );
        }
    }

    #[test]
    fn https_response_checks_the_decoded_body_across_gzip_members() {
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n\r\n".to_vec();
        for member in [
            "verified response",
            " with extra content",
        ] {
            let mut encoder =
                flate2::write::GzEncoder::new(&mut response, flate2::Compression::fast());
            encoder.write_all(member.as_bytes()).unwrap();
            encoder.finish().unwrap();
        }
        assert!(
            check_https_response(
                &response,
                true,
                "verified response with extra content"
            )
            .is_ok()
        );
        assert!(check_https_response(&response, true, "verified response").is_err());
    }

    #[test]
    fn https_uses_its_ephemeral_ca_and_validates_hostname() {
        use rustls::{
            ServerConfig, ServerConnection,
            pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject as _},
        };

        let fixture = TlsProbe::new(false).unwrap();
        let unrelated = TlsProbe::new(false).unwrap();
        let certificate = CertificateDer::from_pem_slice(fixture.files[0].1.as_bytes()).unwrap();
        let key = PrivateKeyDer::from_pem_slice(fixture.files[1].1.as_bytes()).unwrap();
        let server = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate], key)
            .unwrap(),
        );
        for (client, hostname, accepted) in [
            (&fixture.client, "localhost", true),
            (&fixture.client, "wrong.example", false),
            (&unrelated.client, "localhost", false),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (mut peer, _) = listener.accept().unwrap();
            std::thread::scope(|scope| {
                let server = Arc::clone(&server);
                let worker = scope.spawn(move || {
                    let timeout = Some(Duration::from_secs(2));
                    peer.set_read_timeout(timeout).unwrap();
                    peer.set_write_timeout(timeout).unwrap();
                    let mut connection = ServerConnection::new(server).unwrap();
                    while connection.is_handshaking() {
                        connection.complete_io(&mut peer)?;
                    }
                    let mut stream = StreamOwned::new(connection, peer);
                    let mut request = Vec::new();
                    let mut byte = [0_u8; 1];
                    while !request.ends_with(b"\r\n\r\n") && request.len() < 256 {
                        stream.read_exact(&mut byte)?;
                        request.push(byte[0]);
                    }
                    assert!(request.starts_with(b"GET / HTTP/1.0\r\nHost: localhost\r\n"));
                    stream.write_all(b"HTTP/1.0 200 OK\r\n\r\nready")?;
                    stream.conn.send_close_notify();
                    stream.flush()
                });
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let client = ClientConnection::new(
                    Arc::clone(client),
                    ServerName::try_from(hostname).unwrap(),
                )
                .unwrap();
                let result =
                    qualify_https_response(StreamOwned::new(client, socket), false, "ready");
                assert_eq!(result.is_ok(), accepted, "{hostname}: {result:?}");
                assert_eq!(worker.join().unwrap().is_ok(), accepted);
            });
        }
    }
}
