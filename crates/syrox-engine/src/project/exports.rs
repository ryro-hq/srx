//! The declarations a catalog exposes from its root `main.srx`, with their descriptions.
use super::{CheckConfiguration, LoadedProject, loader};
use crate::catalog::CatalogError;
use serde::Serialize;
use std::path::Path;
use syrox_lang::syntax::{Item, ItemKind, ParsedSources, parse_sources};

/// Re-exports are followed through this many modules before the search stops.
const MAX_REEXPORT_DEPTH: usize = 8;

/// One public declaration reachable from the root of a catalog.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct CatalogExport {
    /// The name consumers write after the catalog input.
    pub name: String,
    pub kind: &'static str,
    /// The module that declares it, starting at the input name; `main` for the root file.
    pub module: String,
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<CatalogExportField>,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct CatalogExportField {
    pub name: String,
    pub description: Option<String>,
}

impl CatalogExport {
    /// Names that still need a description, fields written as `Type.field`.
    fn undescribed(&self) -> impl Iterator<Item = String> + '_ {
        self.description
            .is_none()
            .then(|| self.name.clone())
            .into_iter()
            .chain(
                self.fields
                    .iter()
                    .filter(|field| field.description.is_none())
                    .map(|field| format!("{}.{}", self.name, field.name)),
            )
    }
}

/// List the exports of the catalog at `root`, sorted by name.
pub fn describe_catalog_with(
    root: &Path,
    configuration: &CheckConfiguration,
) -> Result<Vec<CatalogExport>, CatalogError> {
    let loaded = loader::load_project_linux(root, configuration).map_err(|error| {
        CatalogError::Invalid(format!(
            "catalog project admission failed: {error}"
        ))
    })?;
    let parsed = parse_sources(&loaded.sources)
        .map_err(|errors| CatalogError::Invalid(format!("catalog syntax: {errors:?}")))?;
    Ok(exports(&loaded, &parsed))
}

/// Reject a catalog that exports a declaration or a struct field without a description.
pub(super) fn require_descriptions(
    loaded: &LoadedProject,
    parsed: &ParsedSources,
) -> Result<(), CatalogError> {
    let missing = exports(loaded, parsed)
        .iter()
        .flat_map(CatalogExport::undescribed)
        .collect::<Vec<_>>();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(CatalogError::Invalid(format!(
            "catalog exports need #[description(\"...\")]: {}",
            missing.join(", ")
        )))
    }
}

struct Modules<'a>(Vec<(Vec<String>, &'a [Item])>);

fn exports(loaded: &LoadedProject, parsed: &ParsedSources) -> Vec<CatalogExport> {
    let mut modules = Vec::new();
    for input in loaded.inputs() {
        for file in input.files() {
            let Some(source) = parsed
                .iter()
                .find(|candidate| candidate.source_id() == file.source_id())
            else {
                continue;
            };
            modules.push((
                std::iter::once(input.name().to_owned())
                    .chain(source.module().iter().cloned())
                    .collect(),
                source.program().items.as_slice(),
            ));
        }
    }
    let modules = Modules(modules);
    let mut exports = Vec::new();
    let Some(main) = parsed.get(loaded.main_source) else {
        return exports;
    };
    for item in main.items.iter().filter(|item| item.public) {
        if let ItemKind::Use(import) = &item.kind {
            let path = import
                .path
                .segments
                .iter()
                .map(|segment| segment.text.clone())
                .collect::<Vec<_>>();
            match &import.names {
                Some(names) => {
                    for name in names {
                        exports.extend(modules.find(&path, &name.text, 0));
                    }
                }
                None => {
                    if let Some((name, module)) = path.split_last() {
                        exports.extend(modules.find(module, name, 0));
                    }
                }
            }
        } else {
            exports.extend(export(item, "main".to_owned()));
        }
    }
    exports.sort_by(|left, right| left.name.cmp(&right.name));
    exports.dedup_by(|left, right| left.name == right.name);
    exports
}

impl Modules<'_> {
    /// A public declaration named `name` in `module`; declarations outside the
    /// catalog's own inputs, such as the standard library, are not exports to describe.
    fn find(&self, module: &[String], name: &str, depth: usize) -> Option<CatalogExport> {
        for (qualified, items) in &self.0 {
            let Some(inner) = module.strip_prefix(qualified.as_slice()) else {
                continue;
            };
            let Some(items) = inline_module(items, inner) else {
                continue;
            };
            for item in items.iter().filter(|item| item.public) {
                if let ItemKind::Use(import) = &item.kind {
                    let path = import
                        .path
                        .segments
                        .iter()
                        .map(|segment| segment.text.as_str())
                        .collect::<Vec<_>>();
                    let target = match &import.names {
                        Some(names) => names
                            .iter()
                            .any(|candidate| candidate.text == name)
                            .then_some(path.as_slice()),
                        None => path
                            .split_last()
                            .filter(|(last, _)| **last == name)
                            .map(|(_, module)| module),
                    };
                    if let Some(target) = target.filter(|_| depth < MAX_REEXPORT_DEPTH) {
                        let target = target
                            .iter()
                            .map(|segment| (*segment).to_owned())
                            .collect::<Vec<_>>();
                        if let Some(found) = self.find(&target, name, depth + 1) {
                            return Some(found);
                        }
                    }
                } else if declared_name(&item.kind).is_some_and(|(declared, _)| declared == name) {
                    return export(item, module.join("::"));
                }
            }
        }
        None
    }
}

/// Follow `mod a::b { ... }` blocks declared inside one file.
fn inline_module<'a>(items: &'a [Item], path: &[String]) -> Option<&'a [Item]> {
    if path.is_empty() {
        return Some(items);
    }
    items.iter().find_map(|item| {
        let ItemKind::Module(module) = &item.kind else {
            return None;
        };
        if module.contract.is_some() {
            return None;
        }
        let declared = module
            .path
            .segments
            .iter()
            .map(|segment| segment.text.as_str())
            .collect::<Vec<_>>();
        let (head, rest) = path.split_at_checked(declared.len())?;
        head.iter()
            .map(String::as_str)
            .eq(declared)
            .then(|| inline_module(&module.items, rest))
            .flatten()
    })
}

fn declared_name(kind: &ItemKind) -> Option<(&str, &'static str)> {
    Some(match kind {
        ItemKind::TypeAlias(alias) => (&alias.name.text, "type"),
        ItemKind::Struct(declaration) => (&declaration.name.text, "struct"),
        ItemKind::Enum(declaration) => (&declaration.name.text, "enum"),
        ItemKind::Resource(declaration) => (&declaration.name.text, "resource"),
        ItemKind::Value(declaration) => (&declaration.name.text, "value"),
        ItemKind::Function(function) => (&function.name.text, "function"),
        ItemKind::Binding(binding) => (&binding.name.text, "binding"),
        ItemKind::Module(_)
        | ItemKind::Use(_)
        | ItemKind::Inputs(_)
        | ItemKind::Outputs(_)
        | ItemKind::Publication(_) => return None,
    })
}

fn export(item: &Item, module: String) -> Option<CatalogExport> {
    let (name, kind) = declared_name(&item.kind)?;
    let fields = match &item.kind {
        ItemKind::Struct(declaration) => declaration
            .fields
            .iter()
            .map(|field| CatalogExportField {
                name: field.name.text.clone(),
                description: field
                    .description
                    .as_ref()
                    .map(|description| description.text.clone()),
            })
            .collect(),
        _ => Vec::new(),
    };
    Some(CatalogExport {
        name: name.to_owned(),
        kind,
        module,
        description: item
            .description
            .as_ref()
            .map(|description| description.text.clone()),
        fields,
    })
}
