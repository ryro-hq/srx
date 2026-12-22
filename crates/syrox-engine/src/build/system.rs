//! Authenticated component inputs and action identities for complete System builds.
//!
//! This preparation is separate from ordinary Managed execution. It binds the
//! selected System budget, program, source and retained inputs without launching
//! a worker, creating an operation, allocating scratch or publishing a receipt.
//! A System executor must still authenticate its helper/resources, enforce the
//! budget and settle processes before publishing outputs.

use super::{
    BuildError, BuildProfile, BuildSpecification,
    managed::{preparation, source::Source},
    records::{Action, InputIdentity},
};
use crate::{
    cancellation::Cancellation,
    config::SystemBuildConfiguration,
    plan::{Plan, PlanPackageId, PlanPackageSelection, PlanService, PlanSourceRequest, PlanSystem},
    result::MaterializedArtifact,
    store::{ContentDigest, ObjectLease, Store},
    system::budget::AdmittedBudget,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    os::fd::OwnedFd,
};

mod records;
pub use records::SystemBuildAction;
mod limits;
pub use limits::{SystemBuildServiceLimits, SystemBuildUnitObservation};
mod scratch;
pub use scratch::SystemBuildScratch;
#[cfg(target_arch = "x86_64")]
mod workspace;
#[cfg(target_arch = "x86_64")]
pub use workspace::SystemBuildWorkspace;
#[cfg(target_arch = "x86_64")]
pub(crate) mod namespace;
#[cfg(target_arch = "x86_64")]
pub use namespace::{PreparedSystemBuildNamespace, SystemBuildNamespaceResources};
mod input_descriptors;
mod resources;
#[cfg(target_arch = "x86_64")]
mod source_archive;
pub use resources::SystemBuildInputResources;
mod input_transfer;
pub use input_transfer::{SystemBuildInputPeer, SystemBuildInputTransfer};

/// Owns verified source/input custody without a global Store barrier. There is
/// no conversion to an ordinary Managed attempt or implicit execution method.
pub struct SystemBuildInputs {
    action: SystemBuildAction,
    source: Source,
    worker: Vec<u8>,
    inputs: Vec<MaterializedArtifact>,
    interest: ObjectLease,
    configuration: SystemBuildConfiguration,
}

impl std::fmt::Debug for SystemBuildInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemBuildInputs")
            .field("action", &self.action.digest())
            .finish_non_exhaustive()
    }
}

impl SystemBuildInputs {
    pub const fn action(&self) -> &SystemBuildAction {
        &self.action
    }
    pub const fn source_size(&self) -> u64 {
        self.source.size()
    }

    /// Rehash the source and verify every retained input view. A successful
    /// inspection is not a worker handshake, execution gate or settlement proof.
    pub fn revalidate(&self, cancellation: &Cancellation) -> Result<(), BuildError> {
        cancellation.check()?;
        drop(self.interest.operation()?);
        self.source.verify(cancellation)?;
        if ContentDigest::sha256(&self.worker) != self.action.worker_digest()
            || self.inputs.len() != self.action.selected_inputs().len()
        {
            return Err(BuildError::InputChanged);
        }
        for (input, expected) in self
            .inputs
            .iter()
            .zip(self.action.selected_inputs())
        {
            input
                .verify_view(cancellation)
                .map_err(|e| super::materialization_error(&e))?;
            if InputIdentity::from(input.identity()) != *expected {
                return Err(BuildError::InputChanged);
            }
        }
        Ok(())
    }

    /// Descriptor-based handoff material only. The caller retains this owner and
    /// must independently authenticate the receiver, action and current bytes.
    pub fn source_descriptor(&self, cancellation: &Cancellation) -> Result<OwnedFd, BuildError> {
        self.revalidate(cancellation)?;
        Ok(self.source.duplicate_readonly_descriptor()?)
    }
}

/// Policy admission of the selected System's workspace budget and Managed
/// component source requests. This is not permission to fetch or execute them.
#[derive(Debug)]
pub struct SystemBuildAdmission<'a> {
    budget: AdmittedBudget,
    sources: BTreeMap<&'a PlanPackageId, &'a PlanSourceRequest>,
}

impl<'a> SystemBuildAdmission<'a> {
    pub const fn budget(&self) -> &AdmittedBudget {
        &self.budget
    }

    pub fn sources(
        &self,
    ) -> impl ExactSizeIterator<Item = (&'a PlanPackageId, &'a PlanSourceRequest)> + '_ {
        self.sources
            .iter()
            .map(|(&package, &source)| (package, source))
    }
}

/// Refuse over-budget requests for the entire selected closure before opening
/// the Store or starting acquisition. `HostBootstrap` and imported results are
/// outside System execution; their own admission contracts are unchanged.
pub fn admit_system_build<'a>(
    plan: &'a Plan,
    system: &str,
    configuration: &SystemBuildConfiguration,
) -> Result<SystemBuildAdmission<'a>, BuildError> {
    let system = plan
        .systems()
        .find(|s| s.name == system)
        .ok_or(BuildError::UnsupportedInputs)?;
    let budget = configuration.admit(system.budget)?;
    let maximum = configuration
        .maximum_source_bytes()
        .min(budget.request().scratch_bytes);
    let builds = plan
        .builds()
        .map(|build| (build.package(), build))
        .collect::<BTreeMap<_, _>>();
    let acquisitions = plan
        .acquisitions()
        .map(|acquisition| (acquisition.package(), acquisition))
        .collect::<BTreeMap<_, _>>();
    let mut sources = BTreeMap::new();
    for package in system_packages(plan, system, &builds) {
        if !builds
            .get(package)
            .is_some_and(|build| build.program().profile == BuildProfile::Managed)
        {
            continue;
        }
        let source = acquisitions
            .get(package)
            .filter(|acquisition| acquisition.sources().len() == 1)
            .and_then(|acquisition| acquisition.sources().next())
            .ok_or(BuildError::UnsupportedInputs)?;
        let requested = source.maximum_bytes();
        if requested == 0 {
            return Err(BuildError::InvalidSystemSourceLimit(
                package.clone(),
            ));
        }
        if requested > maximum {
            return Err(BuildError::SystemSourceBudget {
                package: package.clone(),
                requested,
                maximum,
            });
        }
        sources.insert(package, source);
    }
    Ok(SystemBuildAdmission {
        budget,
        sources,
    })
}

/// Prepare one component belonging to the selected System's declared closure.
/// The System's admitted budget replaces ordinary recipe profile ceilings and
/// attempt timeout for this distinct execution context. The recipe program,
/// source directory, source identity and selected input declarations remain exact.
/// Ordinary `prepare_managed_build_inputs` keeps all existing caps and identities.
pub fn prepare_system_build_inputs(
    plan: &Plan,
    system: &str,
    request: &BuildSpecification,
    store: &Store,
    configuration: &SystemBuildConfiguration,
    worker: &[u8],
    cancellation: &Cancellation,
) -> Result<SystemBuildInputs, BuildError> {
    cancellation.check()?;
    let admission = admit_system_build(plan, system, configuration)?;
    let source_request = admission
        .sources
        .get(&request.package)
        .ok_or(BuildError::UnsupportedInputs)?;
    request.program.validate()?;
    if request.program.profile != BuildProfile::Managed
        || worker.is_empty()
        || worker.len() > 128 * 1024 * 1024
        || ContentDigest::sha256(worker) != configuration.worker().worker_digest()
    {
        return Err(BuildError::InvalidRequest);
    }
    crate::runtime::validate_static_worker_image(worker).map_err(|_| BuildError::InvalidRequest)?;
    let declared = plan
        .builds()
        .find(|b| b.package() == &request.package)
        .ok_or(BuildError::UnsupportedInputs)?;
    if declared.program() != &request.program
        || declared.source_directory() != request.source_directory
        || declared.timeout_seconds() != request.timeout_seconds
        || declared.inputs().len() != request.inputs.len()
    {
        return Err(BuildError::UnsupportedInputs);
    }
    let source_limit = source_request.maximum_bytes();
    let source_digest = source_request.digest();
    let mut template = Action::new(
        request,
        source_digest,
        None,
        ContentDigest::sha256(worker),
    );
    let operation = store.operation()?;
    let reader = operation
        .open_verified_checked(source_digest, source_limit, || {
            cancellation
                .check()
                .map_err(|_| crate::cancellation::cancellation_io())
        })
        .map_err(|e| {
            if cancellation.is_cancelled() {
                BuildError::Cancelled
            } else {
                e.into()
            }
        })?
        .ok_or(BuildError::MissingSource)?;
    let source = Source::capture(&reader, source_digest, source_limit, cancellation)?;
    let inputs = preparation::prepare_inputs_with_policy(
        plan,
        request,
        store,
        &operation,
        &mut template,
        cancellation,
        preparation::InputPolicy::System,
    )?;
    let action = SystemBuildAction::new(template, source_limit, admission.budget)?;
    let interest = operation.retain_objects(&[source_digest], &[])?;
    drop((reader, operation));
    let prepared = SystemBuildInputs {
        action,
        source,
        worker: worker.to_vec(),
        inputs,
        interest,
        configuration: configuration.clone(),
    };
    prepared.revalidate(cancellation)?;
    Ok(prepared)
}

fn system_packages<'a>(
    plan: &'a Plan,
    system: &'a PlanSystem,
    builds: &BTreeMap<&PlanPackageId, &'a crate::plan::PlanBuild>,
) -> BTreeSet<&'a PlanPackageId> {
    let mut pending = vec![
        &system.kernel.image.output.package,
        &system.kernel.configuration.output.package,
        &system.kernel.modules.package,
        &system.kernel.headers.package,
    ];
    pending.extend(system.userspace.iter().map(|o| &o.package));
    pending.extend(
        system
            .layout
            .exposures
            .iter()
            .map(|e| &e.source.output.package),
    );
    pending.extend(
        system
            .services
            .pkgs()
            .iter()
            .map(PlanPackageSelection::package),
    );
    pending.extend(
        system
            .services
            .services()
            .iter()
            .flat_map(PlanService::pkgs)
            .map(PlanPackageSelection::package),
    );
    let packages = plan
        .packages()
        .map(|p| (p.id(), p))
        .collect::<BTreeMap<_, _>>();
    let mut visited = BTreeSet::new();
    while let Some(next) = pending.pop() {
        if !visited.insert(next) {
            continue;
        }
        if let Some(p) = packages.get(next) {
            pending.extend(p.dependencies());
        }
        if let Some(b) = builds.get(next) {
            pending.extend(b.inputs().iter().map(|i| &i.package));
        }
    }
    visited
}

#[cfg(test)]
mod tests;
