//! SPDX inventories and byte-bound, fail-closed release scanning.
use super::Result;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::fmt::Write as _;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read as _,
    path::{Path, PathBuf},
    process::Command,
};

fn output(program: &str, args: &[&str]) -> Result<String> {
    let result = Command::new(program).args(args).output()?;
    if !result.status.success() {
        return Err(format!(
            "{program}: {}",
            String::from_utf8_lossy(&result.stderr)
        )
        .into());
    }
    Ok(String::from_utf8(result.stdout)?)
}
fn read(path: &Path) -> Result<Value> {
    if fs::symlink_metadata(path)?.len() > 64 * 1024 * 1024 {
        return Err("oversized release metadata".into());
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
fn digest(path: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > 4 * 1024 * 1024 * 1024 {
        return Err("expected bounded regular release artifact".into());
    }
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    let mut total = 0;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > meta.len() {
            return Err("release artifact changed".into());
        }
        hash.update(&buffer[..count]);
    }
    if total != meta.len() {
        return Err("release artifact changed".into());
    }
    Ok(syrox_encoding::hex(&hash.finalize()))
}
fn encode(path: &Path, value: &Value) -> Result {
    fs::write(path, serde_json::to_vec_pretty(value)?)?;
    Ok(())
}
fn text(value: &Value, key: &str) -> Result<String> {
    Ok(value[key]
        .as_str()
        .ok_or_else(|| format!("missing {key}"))?
        .into())
}
fn copy_license(source: &Path, destination: &Path) -> Result {
    // Rust's aggregate COPYRIGHT.html includes its third-party notices.
    let meta = fs::symlink_metadata(source)?;
    if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
        return Err(format!(
            "invalid release license file: {}",
            source.display()
        )
        .into());
    }
    fs::copy(source, destination)?;
    Ok(())
}
fn legal_files(source: &Path, destination: &Path) -> Result {
    fs::create_dir_all(destination)?;
    for entry in fs::read_dir(source)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if [
            "LICENSE",
            "LICENCE",
            "COPYING",
            "COPYRIGHT",
            "NOTICE",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
            && entry.file_type()?.is_file()
        {
            copy_license(&entry.path(), &destination.join(name.as_ref()))?;
        }
    }
    Ok(())
}
fn package(id: &str, name: &str, version: &str, license: &str, url: &str, purl: &str) -> Value {
    json!({"SPDXID":id,"name":name,"versionInfo":version,"downloadLocation":url,"filesAnalyzed":false,
        "licenseDeclared":license,"licenseConcluded":license,"copyrightText":"NOASSERTION",
        "externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":purl}]})
}
fn document(
    repository: &str,
    namespace: &str,
    packages: Vec<Value>,
    relations: Vec<Value>,
) -> Value {
    json!({"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT",
        "name":repository,"documentNamespace":namespace,"creationInfo":{"creators":["Tool: srx-xtask"],"created":format!("{}T00:00:00Z", crate::policy::today().expect("release clock must follow the Unix epoch"))},
        "packages":Value::Array(packages),"relationships":Value::Array(relations)})
}
fn relation(from: &str, kind: &str, to: &str) -> Value {
    json!({"spdxElementId":from,"relationshipType":kind,"relatedSpdxElement":to})
}

struct CargoInventory {
    root: String,
    packages: Vec<Value>,
    relations: Vec<Value>,
}

// Workspace metadata unifies features from development dependencies. Select the actual
// packages and edges from Cargo's target-specific production tree before attaching metadata.
fn cargo_inventory(directory: &Path, target: &str, commit: &str) -> Result<CargoInventory> {
    let metadata: Value = serde_json::from_str(&output(
        "cargo",
        &[
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--filter-platform",
            target,
        ],
    )?)?;
    let all = metadata["packages"]
        .as_array()
        .ok_or("missing Cargo packages")?;
    let tree = output(
        "cargo",
        &[
            "tree",
            "--locked",
            "-p",
            "syrox",
            "--target",
            target,
            "--edges",
            "normal,no-proc-macro",
            "--prefix",
            "depth",
            "--format",
            " {p}",
            "--color",
            "never",
        ],
    )?;
    let mut ancestors = Vec::new();
    let mut selected = BTreeMap::new();
    let mut dependencies = BTreeSet::new();
    for line in tree.lines() {
        // With a numeric prefix and our separator, even a repeated node starts
        // with "depth name vVERSION". Cargo can append a local path or "(*)".
        let mut fields = line.split_whitespace();
        let depth: usize = fields
            .next()
            .ok_or("missing Cargo tree depth")?
            .parse()?;
        let name = fields
            .next()
            .ok_or("missing Cargo tree package")?;
        let version = fields
            .next()
            .and_then(|v| v.strip_prefix('v'))
            .ok_or("missing Cargo tree version")?;
        let mut matches = all
            .iter()
            .filter(|p| p["name"] == name && p["version"] == version);
        let source = matches
            .next()
            .ok_or("Cargo tree package has no metadata")?;
        if matches.next().is_some() {
            return Err(format!("ambiguous Cargo tree identity: {name} {version}").into());
        }
        let id = source["id"]
            .as_str()
            .ok_or("missing Cargo package ID")?;
        if depth > ancestors.len() || (depth == 0 && (!ancestors.is_empty() || name != "syrox")) {
            return Err("invalid Cargo runtime tree".into());
        }
        ancestors.truncate(depth);
        if let Some(&parent) = ancestors.last() {
            dependencies.insert((parent, id));
        }
        ancestors.push(id);
        selected.insert(id, source);
    }
    let root = *ancestors
        .first()
        .ok_or("empty Cargo runtime tree")?;
    let workspace = Path::new(
        metadata["workspace_root"]
            .as_str()
            .ok_or("missing Cargo workspace root")?,
    );
    let cargo_lock: toml::Value =
        toml::from_str(&fs::read_to_string(workspace.join("Cargo.lock"))?)?;
    let mut ids = BTreeMap::new();
    let mut packages = Vec::new();
    for (index, (id, source)) in selected.into_iter().enumerate() {
        let name = text(source, "name")?;
        let version = text(source, "version")?;
        let license = text(source, "license")?;
        if license.trim().is_empty() || license.contains("NOASSERTION") {
            return Err(format!("unresolved release license: {name}").into());
        }
        let spdx = format!("SPDXRef-Cargo-{index}");
        ids.insert(id, spdx.clone());
        let manifest = PathBuf::from(text(source, "manifest_path")?);
        let crate_dir = manifest
            .parent()
            .ok_or("invalid crate manifest")?;
        let licenses = directory
            .join("licenses")
            .join(format!("{name}-{version}"));
        legal_files(crate_dir, &licenses)?;
        if name == "aws-lc-sys" {
            // The crate ships AWS-LC and Fiat sources alongside its Rust bindings.
            for native in ["aws-lc", "aws-lc/third_party/fiat"] {
                let dest = licenses.join(native);
                fs::create_dir_all(&dest)?;
                copy_license(
                    &crate_dir.join(native).join("LICENSE"),
                    &dest.join("LICENSE"),
                )?;
            }
        }
        let mut entry = if source["source"].is_null() {
            package(
                &spdx,
                &name,
                &version,
                &license,
                &format!("https://github.com/ryro-hq/srx/tree/{commit}"),
                &format!("pkg:generic/ryro-hq/srx@{commit}?component={name}"),
            )
        } else {
            let origin = text(source, "source")?;
            if origin != "registry+https://github.com/rust-lang/crates.io-index" {
                return Err("unapproved release registry".into());
            }
            let checksum = cargo_lock["package"]
                .as_array()
                .ok_or("missing lock packages")?
                .iter()
                .find(|item| {
                    item["name"].as_str() == Some(&name)
                        && item["version"].as_str() == Some(&version)
                })
                .and_then(|item| item.get("checksum"))
                .and_then(toml::Value::as_str)
                .ok_or("dependency lacks source checksum")?;
            let registry = manifest
                .parent()
                .and_then(Path::parent)
                .ok_or("invalid Cargo registry source path")?;
            let registry_name = registry
                .file_name()
                .ok_or("invalid Cargo registry name")?;
            let registry_root = registry
                .parent()
                .and_then(Path::parent)
                .ok_or("invalid Cargo registry root")?;
            let archive = registry_root
                .join("cache")
                .join(registry_name)
                .join(format!("{name}-{version}.crate"));
            if digest(&archive)? != checksum {
                return Err("Cargo source archive differs from locked checksum".into());
            }
            let source_directory = directory.join("sources/cargo");
            fs::create_dir_all(&source_directory)?;
            fs::copy(
                &archive,
                source_directory.join(format!("{name}-{version}.crate")),
            )?;
            let mut entry = package(
                &spdx,
                &name,
                &version,
                &license,
                &format!("https://crates.io/api/v1/crates/{name}/{version}/download"),
                &format!("pkg:cargo/{name}@{version}"),
            );
            entry["checksums"] = json!([{"algorithm":"SHA256","checksumValue":checksum}]);
            entry
        };
        entry["sourceInfo"] = json!(format!(
            "Locked runtime dependency of srx at {commit}; development and build-only dependencies are covered separately by cargo-deny."
        ));
        packages.push(entry);
    }
    let root = ids[root].clone();
    let mut relations = vec![relation(
        "SPDXRef-DOCUMENT",
        "DESCRIBES",
        &root,
    )];
    for (parent, child) in dependencies {
        relations.push(relation(&ids[parent], "DEPENDS_ON", &ids[child]));
    }
    Ok(CargoInventory {
        root,
        packages,
        relations,
    })
}

pub(super) fn core(directory: &Path, target: &str) -> Result {
    if ![
        "x86_64-unknown-linux-gnu",
        "x86_64-unknown-linux-musl",
    ]
    .contains(&target)
    {
        return Err("unsupported release platform".into());
    }
    let os = fs::read_to_string("/etc/os-release")?;
    if !os
        .lines()
        .any(|line| matches!(line, "ID=ubuntu" | "ID=\"ubuntu\""))
        || !os
            .lines()
            .any(|line| matches!(line, "VERSION_ID=24.04" | "VERSION_ID=\"24.04\""))
    {
        return Err(
            "core release preflight requires the qualified Ubuntu 24.04 build runner".into(),
        );
    }
    let commit = output("git", &["rev-parse", "HEAD"])?;
    let commit = commit.trim();
    let CargoInventory {
        root,
        mut packages,
        mut relations,
    } = cargo_inventory(directory, target, commit)?;
    // These static native libraries come from the build runner, not Cargo.
    // Record the exact installed package versions and preserve their copyright files.
    let gcc_archive = output("gcc", &["-print-file-name=libgcc.a"])?;
    let owner = output("dpkg-query", &["--search", gcc_archive.trim()])?;
    let owner = owner
        .split_once(": ")
        .ok_or("compiler runtime has no native package owner")?
        .0;
    let owner = owner
        .split(':')
        .next()
        .ok_or("invalid compiler runtime package owner")?;
    let mut native = if target.ends_with("musl") {
        vec![("musl-dev", "musl", "MIT")]
    } else {
        vec![("libc6-dev", "libc6", "LGPL-2.1-or-later")]
    };
    native.push(("liblzma-dev", "liblzma5", "0BSD"));
    native.push((
        owner,
        owner,
        "GPL-3.0-or-later WITH GCC-exception-3.1",
    ));
    for (index, (name, docs, license)) in native.iter().enumerate() {
        let version = output(
            "dpkg-query",
            &[
                "--show",
                "--showformat=${Version}",
                name,
            ],
        )?;
        let native_source = output(
            "dpkg-query",
            &[
                "--show",
                "--showformat=${source:Package}\t${source:Version}",
                name,
            ],
        )?;
        let (source_name, source_version) = native_source
            .split_once('\t')
            .ok_or("native source identity is unavailable")?;
        if source_name.is_empty() || source_version.is_empty() {
            return Err("native source identity is incomplete".into());
        }
        let source_directory = directory.join("sources/native");
        fs::create_dir_all(&source_directory)?;
        for (command, selection) in [
            (
                "source",
                format!("{source_name}={source_version}"),
            ),
            ("download", format!("{name}={version}")),
        ] {
            let mut apt = Command::new("apt-get");
            apt.arg(command);
            if command == "source" {
                apt.args(["--download-only", "--only-source"]);
            }
            if !apt
                .arg(selection)
                .current_dir(&source_directory)
                .status()?
                .success()
            {
                return Err("exact native sources unavailable; use authenticated deb-src indices and updated build packages".into());
            }
        }
        let mut native_archives = Vec::new();
        for entry in fs::read_dir(&source_directory)? {
            let entry = entry?;
            let file = entry.file_name();
            let file = file.to_string_lossy();
            if file.starts_with(&format!("{name}_"))
                && Path::new(file.as_ref())
                    .extension()
                    .is_some_and(|extension| extension == "deb")
            {
                native_archives.push(entry.path());
            }
        }
        let [native_archive] = native_archives.as_slice() else {
            return Err("native package archive is missing or ambiguous".into());
        };
        let native_checksum = digest(native_archive)?;
        let id = format!("SPDXRef-Native-{index}");
        let purl = format!(
            "pkg:deb/ubuntu/{name}@{}?arch=amd64&distro=ubuntu-24.04",
            percent(&version)
        );
        packages.push(package(
            &id,
            name,
            &version,
            license,
            "NOASSERTION",
            &purl,
        ));
        packages
            .last_mut()
            .ok_or("missing native inventory entry")?["checksums"] =
            json!([{"algorithm":"SHA256","checksumValue":native_checksum}]);
        packages
            .last_mut()
            .ok_or("missing native inventory entry")?["sourceInfo"] = json!(format!(
            "Static runtime objects from {source_name}={source_version}; exact signed-index source and package archives accompany this release."
        ));
        relations.push(relation(&root, "DEPENDS_ON", &id));
        let copyright = Path::new("/usr/share/doc")
            .join(docs)
            .join("copyright");
        let bytes = fs::read(copyright)?;
        if bytes.len() > 4 * 1024 * 1024 {
            return Err("oversized native copyright".into());
        }
        fs::create_dir_all(directory.join("licenses"))?;
        fs::write(
            directory
                .join("licenses")
                .join(format!("{name}-copyright")),
            bytes,
        )?;
    }
    let rust = output("rustc", &["--version"])?;
    let rust_version = rust
        .split_whitespace()
        .nth(1)
        .ok_or("unidentified Rust runtime")?;
    let rust_id = "SPDXRef-Rust-Standard-Library";
    packages.push(package(
        rust_id,
        "rust-std",
        rust_version,
        "MIT OR Apache-2.0",
        &format!("https://github.com/rust-lang/rust/tree/{rust_version}/library"),
        &format!("pkg:generic/rust-lang/rust@{rust_version}?component=std"),
    ));
    packages.last_mut().ok_or("missing Rust runtime entry")?["externalRefs"].as_array_mut().ok_or("missing Rust identity")?.push(json!({"referenceCategory":"SECURITY","referenceType":"cpe23Type","referenceLocator":format!("cpe:2.3:a:rust-lang:rust:{rust_version}:*:*:*:*:*:*:*")}));
    relations.push(relation(&root, "DEPENDS_ON", rust_id));
    let sysroot = output("rustc", &["--print", "sysroot"])?;
    legal_files(
        &Path::new(sysroot.trim()).join("share/doc/rust"),
        &directory.join("licenses/rust-std"),
    )?;
    legal_files(Path::new("."), &directory.join("licenses/srx"))?;
    let sbom = document(
        "ryro-hq/srx",
        &format!("https://github.com/ryro-hq/srx/sbom/{commit}/{target}"),
        packages,
        relations,
    );
    encode(&directory.join("sbom.spdx.json"), &sbom)?;
    scan(directory)
}
fn percent(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b".-_~".contains(&b) {
                char::from(b).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

pub(super) fn catalog(directory: &Path) -> Result {
    let policy = read(Path::new("security/package-licenses.json"))?;
    let lock = read(Path::new("Catalog.lock"))?;
    let manifest = read(&directory.join("manifest.json"))?;
    let commit = output("git", &["rev-parse", "HEAD"])?;
    let commit = commit.trim();
    let mut packages = Vec::new();
    let mut relations = Vec::new();
    let mut seen = BTreeSet::new();
    let mut gnu = false;
    let mut musl = false;
    for report in manifest["packages"]
        .as_array()
        .filter(|rows| !rows.is_empty())
        .ok_or("empty release manifest")?
    {
        let identity = text(report, "identity")?;
        let locked = lock["versions"]
            .as_array()
            .ok_or("missing locked versions")?
            .iter()
            .find(|entry| entry["identity"] == identity)
            .ok_or("manifest identity absent from current lock")?;
        let name = text(&locked["package"], "name")?;
        let version = text(&locked["package"], "version")?;
        if report["system"] == "linux-x86_64-gnu" {
            gnu = true;
        } else if report["system"] == "linux-x86_64-musl" {
            musl = true;
        } else {
            return Err("unreviewed release ABI".into());
        }
        let bundle = directory.join(format!("{identity}.bundle"));
        if report["bundle_sha256"] != digest(&bundle)? {
            return Err("release bundle changed after qualification".into());
        }
        if seen.insert(format!("{name}@{version}")) {
            let pin = policy["packages"]
                .as_array()
                .ok_or("missing native package policy")?
                .iter()
                .find(|entry| entry["name"] == name && entry["version"] == version)
                .ok_or("package lacks reviewed source/license policy")?;
            if pin["sha256"] != locked["package"]["source_sha256"]
                || pin["url"] != locked["package"]["source_url"]
            {
                return Err("license policy differs from qualified source".into());
            }
            packages.push(upstream(directory, pin, packages.len())?);
        }
    }
    if gnu {
        let libc = policy["packages"]
            .as_array()
            .ok_or("missing package license policy")?
            .iter()
            .find(|entry| entry["role"] == "gnu-runtime")
            .ok_or("missing GNU runtime license/source policy")?;
        let source = fs::read_to_string(text(libc, "recipe_source")?)?;
        if !source.contains(&format!("\"{}\"", text(libc, "sha256")?))
            || !source.contains(&format!("\"{}\"", text(libc, "url")?))
        {
            return Err("runtime source differs from reviewed license policy".into());
        }
        packages.push(upstream(directory, libc, packages.len())?);
    }
    if musl {
        let host = read(&directory.join("host-debian.json"))?;
        let sbom_path = directory.join("host-debian.spdx.json");
        if host["sbom_sha256"] != digest(&sbom_path)? {
            return Err("host SBOM differs from its bound qualification environment".into());
        }
        let host_sbom = read(&sbom_path)?;
        let runtime = host_sbom["packages"]
            .as_array()
            .ok_or("missing host package inventory")?
            .iter()
            .find(|package| package["name"] == "musl-dev")
            .ok_or("actual musl development/runtime version is unknown")?;
        let mut runtime = runtime.clone();
        runtime["SPDXID"] = json!(format!("SPDXRef-Upstream-{}", packages.len()));
        runtime["licenseDeclared"] = json!("MIT");
        runtime["licenseConcluded"] = json!("MIT");
        if !runtime["externalRefs"]
            .as_array()
            .is_some_and(|refs| {
                refs.iter()
                    .any(|reference| reference["referenceType"] == "purl")
            })
        {
            return Err("musl SBOM lacks package identity for vulnerability matching".into());
        }
        packages.push(runtime);
        let license_path = directory.join("musl-debian.copyright");
        if host["musl_copyright_sha256"] != digest(&license_path)? {
            return Err("musl copyright differs from the qualified guest".into());
        }
        let license = fs::read(license_path)?;
        fs::create_dir_all(directory.join("licenses"))?;
        fs::write(directory.join("licenses/musl-MIT.txt"), license)?;
    }
    for package in &packages {
        relations.push(relation(
            "SPDXRef-DOCUMENT",
            "DESCRIBES",
            package["SPDXID"]
                .as_str()
                .ok_or("missing SPDX identity")?,
        ));
    }
    legal_files(
        Path::new("."),
        &directory.join("licenses/srx-pkgs"),
    )?;
    encode(
        &directory.join("sbom.spdx.json"),
        &document(
            "ryro-hq/srx-pkgs",
            &format!("https://github.com/ryro-hq/srx-pkgs/sbom/{commit}"),
            packages,
            relations,
        ),
    )?;
    scan(directory)
}
fn upstream(directory: &Path, policy: &Value, index: usize) -> Result<Value> {
    let name = text(policy, "name")?;
    let version = text(policy, "version")?;
    let url = text(policy, "url")?;
    let pin = text(policy, "sha256")?;
    let sources = directory.join("sources");
    fs::create_dir_all(&sources)?;
    if !name.bytes().all(|b| b.is_ascii_lowercase())
        || !version
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'.')
    {
        return Err("unsafe upstream filename".into());
    }
    let archive = sources.join(format!("{name}-{version}.tar"));
    if !url.starts_with("https://") || url.contains(['\n', '\r', '\0']) {
        return Err("unsafe upstream source URL".into());
    }
    if !Command::new("curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-filesize",
            "134217728",
            "--max-time",
            "180",
            "--url",
            &url,
            "--output",
        ])
        .arg(&archive)
        .status()?
        .success()
        || digest(&archive)? != pin
    {
        return Err("upstream source download or checksum failed".into());
    }
    let legal = directory
        .join("licenses")
        .join(format!("{name}-{version}"));
    fs::create_dir_all(&legal)?;
    for file in policy["license_files"]
        .as_array()
        .filter(|files| !files.is_empty())
        .ok_or("missing upstream license files")?
    {
        let file = file
            .as_str()
            .ok_or("invalid upstream license file")?;
        if file.contains('/')
            || !file
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            return Err("unsafe license file path".into());
        }
        let path = format!("{name}-{version}/{file}");
        let result = Command::new("tar")
            .arg("-xOf")
            .arg(&archive)
            .arg("--")
            .arg(&path)
            .output()?;
        if !result.status.success()
            || result.stdout.is_empty()
            || result.stdout.len() > 4 * 1024 * 1024
        {
            return Err("upstream license missing from pinned archive".into());
        }
        fs::write(legal.join(file), result.stdout)?;
    }
    let mut result = package(
        &format!("SPDXRef-Upstream-{index}"),
        &name,
        &version,
        &text(policy, "license")?,
        &url,
        &text(policy, "purl")?,
    );
    result["checksums"] = json!([{"algorithm":"SHA256","checksumValue":pin}]);
    if let Some(cpe) = policy["cpe"].as_str() {
        result["externalRefs"].as_array_mut().ok_or("invalid SPDX references")?.push(json!({"referenceCategory":"SECURITY","referenceType":"cpe23Type","referenceLocator":cpe}));
    }
    Ok(result)
}
fn validate_sbom(document: &Value) -> Result {
    if document["spdxVersion"] != "SPDX-2.3" {
        return Err("unsupported release SBOM".into());
    }
    for package in document["packages"]
        .as_array()
        .filter(|packages| !packages.is_empty())
        .ok_or("release inventory is empty")?
    {
        if package["name"].as_str().is_none()
            || package["versionInfo"].as_str().is_none()
            || package["licenseDeclared"]
                .as_str()
                .is_none_or(|license| {
                    license.is_empty() || license == "NOASSERTION" || license == "NONE"
                })
            || !package["externalRefs"]
                .as_array()
                .is_some_and(|refs| {
                    refs.iter().any(|reference| {
                        reference["referenceType"] == "purl"
                            || reference["referenceType"] == "cpe23Type"
                    })
                })
        {
            return Err(
                "unknown release identity, license or vulnerability matching information".into(),
            );
        }
        let references = package["externalRefs"]
            .as_array()
            .ok_or("missing package references")?;
        let known = references.iter().any(|reference| {
            reference["referenceLocator"]
                .as_str()
                .is_some_and(|locator| {
                    (reference["referenceType"] == "purl"
                        && [
                            "pkg:cargo/",
                            "pkg:deb/",
                            "pkg:generic/ryro-hq/srx@",
                        ]
                        .iter()
                        .any(|prefix| locator.starts_with(prefix))
                        && locator.contains('@'))
                        || (reference["referenceType"] == "cpe23Type"
                            && locator.starts_with("cpe:2.3:a:")
                            && locator.split(':').count() == 13)
                })
        });
        if !known {
            return Err(
                "release component has no supported vulnerability matching identity".into(),
            );
        }
    }
    Ok(())
}
fn scan(directory: &Path) -> Result {
    let sbom = directory.join("sbom.spdx.json");
    validate_sbom(&read(&sbom)?)?;
    let report = directory.join("grype.json");
    let status = Command::new("grype")
        .arg(format!("sbom:{}", sbom.display()))
        .args([
            "--fail-on",
            "high",
            "--output",
            "json",
            "--file",
        ])
        .arg(&report)
        .status()?;
    if !status.success() {
        return Err(
            "release blocked: vulnerability threshold or scanner failure; retain Grype evidence"
                .into(),
        );
    }
    validate_scan(&read(&report)?)?;
    checksums(directory)
}
fn validate_scan(report: &Value) -> Result {
    if !report["matches"].is_array() {
        return Err("scanner did not produce a complete report".into());
    }
    for item in report["matches"]
        .as_array()
        .ok_or("missing vulnerability results")?
    {
        if !matches!(
            item["vulnerability"]["severity"].as_str(),
            Some("Negligible" | "Low" | "Medium")
        ) {
            return Err("release has high, critical or unknown-severity vulnerability".into());
        }
    }
    Ok(())
}
pub(super) fn checksums(directory: &Path) -> Result {
    fn visit(base: &Path, relative: &Path, result: &mut Vec<(String, String)>) -> Result {
        for entry in fs::read_dir(base.join(relative))? {
            let entry = entry?;
            let path = relative.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                visit(base, &path, result)?;
            } else if path != Path::new("SHA256SUMS") {
                let name = path.to_str().ok_or("invalid release filename")?;
                if name.contains(['\n', '\r', '\\']) {
                    return Err("unsafe release filename".into());
                }
                result.push((name.into(), digest(&entry.path())?));
            }
        }
        Ok(())
    }
    let mut files = Vec::new();
    visit(directory, Path::new(""), &mut files)?;
    files.sort();
    let mut text = String::new();
    for (name, digest) in files {
        writeln!(&mut text, "{digest}  {name}")?;
    }
    fs::write(directory.join("SHA256SUMS"), text)?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cargo_inventory_tracks_the_release_tls_provider() -> Result {
        for target in [
            "x86_64-unknown-linux-gnu",
            "x86_64-unknown-linux-musl",
        ] {
            let dir = tempfile::tempdir()?;
            let inventory = cargo_inventory(dir.path(), target, "test")?;
            let package = |name: &str| {
                inventory
                    .packages
                    .iter()
                    .find(|p| p["name"] == name)
                    .unwrap()
            };
            let id = |name: &str| package(name)["SPDXID"].as_str().unwrap();
            assert!(
                inventory
                    .packages
                    .iter()
                    .all(|p| p["name"] != "ring")
            );
            assert_eq!(inventory.root, id("syrox"));
            for (from, to) in [
                ("rustls", "aws-lc-rs"),
                ("rustls-webpki", "aws-lc-rs"),
                ("aws-lc-rs", "aws-lc-sys"),
            ] {
                assert!(
                    inventory
                        .relations
                        .contains(&relation(id(from), "DEPENDS_ON", id(to))),
                    "{target}: {from} -> {to}"
                );
            }
            let sys = package("aws-lc-sys");
            let version = text(sys, "versionInfo")?;
            let crate_name = format!("aws-lc-sys-{version}");
            let archive = dir
                .path()
                .join("sources/cargo")
                .join(format!("{crate_name}.crate"));
            let sha = digest(&archive)?;
            assert_eq!(sys["checksums"][0]["checksumValue"], sha);
            for path in [
                "LICENSE",
                "aws-lc/LICENSE",
                "aws-lc/third_party/fiat/LICENSE",
            ] {
                let notice = dir
                    .path()
                    .join("licenses")
                    .join(&crate_name)
                    .join(path);
                assert!(
                    fs::metadata(notice)?.len() > 0,
                    "{target}: {path}"
                );
            }
            eprintln!(
                "{target}: {} Cargo packages, {} DEPENDS_ON, aws-lc-sys {version} SHA256 {sha}, ring absent",
                inventory.packages.len(),
                inventory.relations.len() - 1
            );
            validate_sbom(&document(
                "srx",
                "https://example.org/sbom",
                inventory.packages,
                inventory.relations,
            ))?;
        }
        Ok(())
    }

    #[test]
    fn unknown_matching_and_licenses_never_become_a_safe_release() {
        assert!(validate_sbom(&json!({"spdxVersion":"SPDX-2.3", "packages":[]})).is_err());
        let mut value = document(
            "fixture",
            "https://example.org/sbom",
            vec![package(
                "SPDXRef-Test",
                "hello",
                "1",
                "MIT",
                "NOASSERTION",
                "pkg:cargo/fixture@1",
            )],
            vec![],
        );
        validate_sbom(&value).unwrap();
        value["packages"][0]["licenseDeclared"] = json!("NOASSERTION");
        assert!(validate_sbom(&value).is_err());
        assert_eq!(
            percent("2.39-0ubuntu8.1+test"),
            "2.39-0ubuntu8.1%2Btest"
        );
    }
    #[test]
    fn release_scanner_cannot_hide_unknown_or_malformed_findings() {
        for severity in [
            "High",
            "Critical",
            "Unknown",
            "",
            "unexpected",
        ] {
            assert!(
                validate_scan(&json!({"matches":[{"vulnerability":{"severity":severity}}]}))
                    .is_err()
            );
        }
        assert!(validate_scan(&json!({"matches":[{"vulnerability":{}}]})).is_err());
        assert!(validate_scan(&json!({})).is_err());
        validate_scan(&json!({"matches":[]})).unwrap();
        validate_scan(&json!({"matches":[{"vulnerability":{"severity":"Low"}}]})).unwrap();
    }
    #[test]
    fn release_checksums_bind_bytes_and_reject_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("artifact"), "first").unwrap();
        checksums(temp.path()).unwrap();
        let first = fs::read(temp.path().join("SHA256SUMS")).unwrap();
        fs::write(temp.path().join("artifact"), "changed").unwrap();
        checksums(temp.path()).unwrap();
        assert_ne!(
            first,
            fs::read(temp.path().join("SHA256SUMS")).unwrap()
        );
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("artifact", temp.path().join("link")).unwrap();
            assert!(checksums(temp.path()).is_err());
        }
    }
}
