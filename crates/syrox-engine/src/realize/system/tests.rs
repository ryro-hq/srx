use super::*;
use crate::{
    acquire::local::LocalSourceError,
    build::BuildError,
    project::{
        AuthenticatedStandardLibrary, CheckConfiguration, lock_project_with,
        prepare_project_consumer_with,
    },
    store::{ContentDigest, StoreError},
};
use std::{fs, os::unix::fs::PermissionsExt as _, path::Path};

fn user(store: &Path, source_ceiling: u64) -> UserConfiguration {
    let policy = format!(
        "[build.system]\nworker='/absent-worker'\nworker-sha256='{}'\nscope='system'\nsocket-parent='/absent-sockets'\nhelper-socket='/absent-helper.sock'\n[build.system.maximum]\nmemory-bytes=1073741824\ncpu-percent=100\nprocesses=256\ndescriptors=1024\nscratch-bytes=1073741824\nfiles=100000\noutput-bytes=268435456\nduration-seconds=7200\nsource-bytes={source_ceiling}\n",
        ContentDigest::sha256(b"not opened by acquisition")
    );
    UserConfiguration::parse(&policy, store.to_path_buf()).unwrap()
}

#[test]
fn source_acquisition_admits_transitive_requests_before_opening_the_store() {
    let directory = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let project = directory.path().join("project");
    fs::create_dir(&project).unwrap();
    let first_pin = ContentDigest::sha256(b"first");
    let dependency_pin = ContentDigest::sha256(b"dependency");
    let fixture = include_str!("../../../../syrox/tests/system/plan-system.srx");
    let (_, system) = fixture.split_once("let selected =").unwrap();
    let component = |function, id, pin, limit, inputs| {
        format!(
            r#"fn {function}() -> std::Recipe {{ std::Recipe {{
                package = std::Package {{ id = "{id}"; dependencies = []; }};
                acquisition = std::Option::Some(std::Acquisition {{
                    sources = [std::source_request("project:{id}", "{pin}", {limit})];
                }});
                build = std::Option::Some(std::Build {{ profile = std::BuildProfile::Managed;
                    source_directory = "source"; timeout_seconds = 60; source_format = std::BuildSourceFormat::Raw;
                    steps = [std::BuildStep::Copy(std::BuildPath::Source, std::BuildPath::Output("out", "data"))];
                }});
                {inputs}
            }} }}"#
        )
    };
    fs::write(
        project.join("main.srx"),
        format!(
            "{}\n{}\nlet selected ={system}",
            component("dependency", "z-input", dependency_pin, 167_772_160, ""),
            component(
                "component",
                "a-root",
                first_pin,
                8,
                "build_inputs = std::Option::Some(std::BuildInputs { selected = [std::recipe_output(std::recipe_ref(dependency), \"out\")]; });"
            ),
        ),
    )
    .unwrap();
    fs::write(project.join("a-root"), b"first").unwrap();
    fs::write(project.join("z-input"), b"dependency").unwrap();
    let checks = CheckConfiguration {
        standard_library: Some(AuthenticatedStandardLibrary::bundled()),
        ..CheckConfiguration::default()
    };
    lock_project_with(&project, &checks).unwrap();
    let prepared = prepare_project_consumer_with(&project, &checks, "system").unwrap();
    let store = directory.path().join("store");
    let cancellation = Cancellation::default();
    let denied = user(&store, 167_772_159);
    assert!(matches!(
        acquire_system_build_sources(&prepared, "system", &denied, true, &cancellation),
        Err(RealizeError::Build(BuildError::SystemSourceBudget {
            package, requested: 167_772_160, maximum: 167_772_159
        })) if package.as_str() == "z-input"
    ));
    assert!(
        !store.exists(),
        "even the in-budget first source must not start"
    );

    let admitted = user(&store, 167_772_160);
    fs::write(
        project.join("a-root"),
        b"above the eight-byte limit",
    )
    .unwrap();
    assert!(matches!(
        acquire_system_build_sources(
            &prepared,
            "system",
            &admitted,
            true,
            &cancellation
        ),
        Err(RealizeError::Local(LocalSourceError::Store(
            StoreError::BlobTooLarge {
                limit: 8
            }
        )))
    ));
    fs::write(project.join("a-root"), b"first").unwrap();
    let held = acquire_system_build_sources(
        &prepared,
        "system",
        &admitted,
        true,
        &cancellation,
    )
    .unwrap();
    assert_eq!(held.len(), 2);
    let store = Store::initialize(&store).unwrap();
    let lease = store.operation().unwrap();
    assert!(lease.verify(first_pin).unwrap().is_some());
    assert!(lease.verify(dependency_pin).unwrap().is_some());
}
