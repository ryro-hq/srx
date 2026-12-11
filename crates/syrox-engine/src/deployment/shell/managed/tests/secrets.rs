use super::*;
use std::os::unix::fs::MetadataExt as _;

fn prepared_process(
    payload: &[u8],
    version: &str,
    store: Option<&Path>,
) -> (tempfile::TempDir, PreparedConsumer) {
    let args = format!(
        r#"std::CommandArgument::Literal("secret-wait"), std::CommandArgument::SecretFile("token"), std::CommandArgument::Literal("{version}")"#
    );
    crate::deployment::manifest::tests::prepared_service_payload_fixture_with_source(
        payload,
        &args,
        "Shell",
        store,
        |text| {
            text.replace("std::Shell {", "std::Shell { private_secret_files = true;")
                .replace(r#"id = "probe";"#, r#"id = "probe"; secrets = ["token"];"#)
                .replace("commands = [std::ServiceCommand {", r#"commands = [
                    std::ServiceCommand {
                        name = "inspect"; expose = std::Option::Some("secret");
                        command = std::recipe_command(first, "run");
                        arguments = [std::CommandArgument::Literal("secret"), std::CommandArgument::SecretFile("token")];
                    },
                    std::ServiceCommand {"#)
        },
    )
}

#[test]
fn background_shell_process_requests_private_shell_file() {
    use crate::execution::{configuration::SecretDelivery, resources::ServiceMountKind};
    let payload = crate::runtime::tests::elf(2, None, &[], None, None);
    let (root, prepared) = prepared_process(&payload, "1", None);
    let cwd = root.path().join("work");
    fs::create_dir(&cwd).unwrap();
    let source = root.path().join("granted");
    fs::write(&source, b"fixture").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
    let grants =
        crate::config::ShellSecretSources::new([("probe".into(), "token".into(), source)]).unwrap();
    let cancel = Cancellation::default();
    let shell = ShellSession {
        secrets: crate::deployment::shell::secrets::SessionSecrets::snapshot(
            prepared.consumer(),
            &grants,
            &cwd,
            &cancel,
        )
        .unwrap(),
        files: SessionFiles::new(prepared.consumer(), &cancel).unwrap(),
        prepared,
        state: None,
    };
    let launches = prepare_services(&shell, &cwd, &cancel).unwrap();
    let [service] = launches.as_slice() else {
        panic!("expected one background process");
    };
    assert_eq!(service.role, "service:probe:worker");
    let launch = &service.prepared;
    let target = "/syrox/secrets/probe/token";
    assert_eq!(
        launch.spec.arguments,
        ["secret-wait", target, "1"]
    );
    let mount = launch
        .spec
        .mounts
        .iter()
        .find(|mount| mount.target == target)
        .unwrap();
    assert_eq!(mount.kind, ServiceMountKind::PrivateShellFile);
    let request = launch
        .spec
        .worker_request(&launch.descriptors)
        .unwrap();
    assert_eq!(
        request.secret_delivery,
        SecretDelivery::PrivateShellFile
    );
    let binding = request
        .mounts
        .iter()
        .find(|mount| mount.target == Path::new(target))
        .unwrap();
    assert_eq!(fs::read(&binding.source).unwrap(), b"fixture");
    drop(launches);
    shell.close().unwrap();
}

struct Instance {
    session: Option<ManagedShellSession>,
    journal: Arc<SessionJournal>,
    version: &'static str,
}
impl Instance {
    fn start(
        root: &Path,
        worker: &Path,
        pin: ContentDigest,
        bus: &Path,
        payload: &[u8],
        (source, version): (&Path, &'static str),
        cancel: &Cancellation,
    ) -> Self {
        fs::create_dir(root).unwrap();
        fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
        let (project, prepared) = prepared_process(payload, version, Some(&root.join("store")));
        let project = project.keep();
        fs::write(
            root.join("project-evidence"),
            project.as_os_str().as_encoded_bytes(),
        )
        .unwrap();
        let journal_path = root.join("journal");
        let private = root.join("private");
        let cwd = root.join("work");
        for path in [&journal_path, &private, &cwd] {
            fs::create_dir(path).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let journal = Arc::new(SessionJournal::open(&journal_path).unwrap());
        let retention = ObjectLease::combine(
            &prepared
                .outputs()
                .values()
                .map(crate::result::MaterializedArtifact::object_lease)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let secrets = crate::config::ShellSecretSources::new([(
            "probe".into(),
            "token".into(),
            source.to_owned(),
        )])
        .unwrap();
        let session = ManagedShellSession::start(
            prepared,
            &ManagedShellStart {
                worker,
                worker_digest: pin,
                bus_socket: bus,
                private_directory: &private,
                journal: &journal,
                retention: &retention,
                cwd: &cwd,
                secrets: &secrets,
            },
            cancel,
            Instant::now() + Duration::from_secs(30),
        )
        .unwrap();
        let instance = Self {
            session: Some(session),
            journal,
            version,
        };
        // A running unit alone does not attest that its payload read the snapshot.
        let deadline = Instant::now() + Duration::from_secs(30);
        let ready = cwd.join("secret-ready");
        while fs::read(&ready).unwrap_or_default() != version.as_bytes() {
            assert!(
                !cancel.is_cancelled() && Instant::now() < deadline,
                "background secret read timed out"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        instance
    }
    fn run(&self, version: &str, cancel: &Cancellation) {
        assert!(
            self.session
                .as_ref()
                .unwrap()
                .run_command("secret", &[version.into()], cancel)
                .unwrap()
                .success()
        );
    }
    fn close(&mut self) {
        let session = self.session.take().unwrap();
        let stopped = session.cwd.join("secret-stopped");
        session
            .close(
                &self.journal,
                &Cancellation::default(),
                Instant::now() + Duration::from_secs(30),
            )
            .unwrap();
        assert_eq!(
            fs::read(stopped).unwrap(),
            self.version.as_bytes()
        );
    }
}
impl Drop for Instance {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            eprintln!(
                "exact-session cleanup: {:?}",
                session.close(
                    &self.journal,
                    &Cancellation::default(),
                    Instant::now() + Duration::from_secs(30)
                )
            );
        }
    }
}
#[test]
#[ignore = "explicit static SYROX_OWNER_WORKER/SYROX_SESSION_PAYLOAD + _SHA256, SYROX_SYSTEMD_USER_BUS, owned0700 SYROX_SESSION_SECRET_PARENT; real manager and namespace runner"]
fn secret_snapshot_rotation_isolated_between_sessions_and_delivered_readonly() {
    let (_, worker) = state::candidate("SYROX_OWNER_WORKER");
    let (_, payload) = state::candidate("SYROX_SESSION_PAYLOAD");
    let bus = PathBuf::from(std::env::var_os("SYROX_SYSTEMD_USER_BUS").unwrap());
    let parent = PathBuf::from(std::env::var_os("SYROX_SESSION_SECRET_PARENT").unwrap());
    let meta = fs::symlink_metadata(&parent).unwrap();
    assert!(
        bus.is_absolute()
            && parent.is_absolute()
            && meta.is_dir()
            && meta.mode() & 0o7777 == 0o700
            && meta.uid() == crate::platform::linux::fd::effective_uid()
    );
    let root = tempfile::Builder::new()
        .prefix("secret-gate-")
        .tempdir_in(parent)
        .unwrap()
        .keep();
    eprintln!("Secret gate evidence {}", root.display());
    let worker_path = state::copy_worker(&root, &worker);
    let pin = ContentDigest::sha256(&worker);
    let source = root.join("public-fixture-source");
    fs::write(&source, b"syrox-secret-fixture-v1\n").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
    let cancel = Cancellation::default();
    let _deadline = state::Deadline::start(&cancel);
    let mut first = Instance::start(
        &root.join("a"),
        &worker_path,
        pin,
        &bus,
        &payload,
        (&source, "1"),
        &cancel,
    );
    first.run("1", &cancel);
    fs::write(&source, b"syrox-secret-fixture-v2\n").unwrap();
    first.run("1", &cancel);
    let mut second = Instance::start(
        &root.join("b"),
        &worker_path,
        pin,
        &bus,
        &payload,
        (&source, "2"),
        &cancel,
    );
    second.run("2", &cancel);
    first.close();
    second.run("2", &cancel);
    second.close();
    assert!(!cancel.is_cancelled());
}
