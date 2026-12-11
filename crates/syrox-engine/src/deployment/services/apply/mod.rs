//! Applying a generation while recording each resource's effects.
//!
//! The result can be partial. One applied resource neither makes the whole
//! generation applied nor allows collection of an older generation. Each execution
//! must settle before releasing resources it still uses. [`recovery`] reconciles
//! interrupted effects with the installation and observed execution.

use super::{
    activation::{ActivationJournal, ActivationSnapshot, ExecutionEpoch},
    installation::GenerationInstallation,
    launch_binding::ServicesLaunchContext,
    paths::ServicesExecutionPaths,
    unit_files::UnitFiles,
};
use crate::{cancellation::Cancellation, store::ContentDigest, systemd::SystemdScope};
use crate::{platform::linux::fd as linux_fd, store::Store, systemd::SystemdManager};
use std::path::PathBuf;
use std::time::{Duration, Instant};
mod conservation;
mod coordinator;
mod manager;
mod preparation;
#[cfg(test)]
#[path = "tests/profile_authority.rs"]
mod profile_authority_tests;
pub(crate) mod recovery;

/// Apply an already retained candidate using an explicitly selected manager.
/// Success reports observations per resource, never cleanup or application health.
pub fn apply_services_generation(
    request: &ServicesApplyRequest,
    cancellation: &Cancellation,
    deadline: Instant,
) -> Result<ServicesApplyReport, ServicesApplyError> {
    execute_generation(request, false, None, cancellation, deadline)
}

/// Restore an explicitly selected retained generation. This uses the same
/// ownership, stop/start and retention rules as apply; it does not reverse data
/// migrations or promise health of the complete generation.
pub fn rollback_services_generation(
    request: &ServicesRollbackRequest,
    cancellation: &Cancellation,
    deadline: Instant,
) -> Result<ServicesApplyReport, ServicesApplyError> {
    if request.target == request.expected {
        return Err(failure(
            "rollback target equals desired generation",
        ));
    }
    let apply = ServicesApplyRequest {
        installation: request.installation.clone(),
        store: request.store.clone(),
        units: request.units.clone(),
        cwd: request.cwd.clone(),
        candidate: request.target,
        expected: Some(request.expected),
        scope: request.scope.clone(),
        uid: request.uid,
        gid: request.gid,
        start_timeout: request.start_timeout,
        stop_timeout: request.stop_timeout,
    };
    execute_generation(&apply, true, None, cancellation, deadline)
}

/// The profile identity and journal selection captured before preparation.
#[derive(Clone, Debug)]
pub struct ServicesSelectionAuthority {
    pub installation: String,
    pub active_operation: Option<String>,
}

/// Apply with profile identity and operation comparison under execution authority.
/// With `rollback` selected, record a rollback of a retained candidate through
/// the same coordinator, retaining the existing rollback checks.
pub fn apply_services_generation_with_authority(
    request: &ServicesApplyRequest,
    authority: &ServicesSelectionAuthority,
    rollback: bool,
    cancellation: &Cancellation,
    deadline: Instant,
) -> Result<ServicesApplyReport, ServicesApplyError> {
    if rollback && request.expected == Some(request.candidate) {
        return Err(failure(
            "rollback target equals desired generation",
        ));
    }
    execute_generation(
        request,
        rollback,
        Some(authority),
        cancellation,
        deadline,
    )
}

fn execute_generation(
    request: &ServicesApplyRequest,
    rollback: bool,
    authority: Option<&ServicesSelectionAuthority>,
    cancellation: &Cancellation,
    deadline: Instant,
) -> Result<ServicesApplyReport, ServicesApplyError> {
    let context = execution_context(request, cancellation, deadline)?;
    let paths = ServicesExecutionPaths::open(
        &request.installation,
        &request.store,
        &request.cwd,
        cancellation,
        deadline,
    )
    .map_err(|_| failure("execution paths"))?;
    let installation =
        GenerationInstallation::open_existing(paths.installation(), cancellation, deadline)
            .map_err(|_| failure("open installation"))?;
    let _execution = installation
        .execution(cancellation, deadline)
        .map_err(|_| failure("acquire installation execution authority"))?;
    let store = Store::open_existing(paths.store()).map_err(|_| failure("open Store"))?;
    let candidate = installation
        .open(&store, request.candidate, cancellation, deadline)
        .map_err(|_| failure("open retained candidate"))?;
    let journal = ActivationJournal::open_existing(paths.installation(), cancellation, deadline)
        .map_err(|_| failure("open activation journal"))?;
    let snapshot = journal
        .snapshot(cancellation, deadline)
        .map_err(|_| failure("read activation journal"))?;
    if let Some(authority) = authority {
        if installation.id() != authority.installation
            || snapshot.installation != authority.installation
        {
            return Err(failure(
                "profile installation identity comparison",
            ));
        }
        if snapshot.active_operation != authority.active_operation {
            return Err(failure("profile active operation comparison"));
        }
    }
    selection_preflight(&snapshot, request.expected)?;
    let (mut manager, epoch) = observe_manager(&request.scope, &context, cancellation, deadline)?;
    epoch_preflight(&snapshot, &epoch)?;
    let unit_paths = manager
        .unit_paths(remaining(cancellation, deadline)?, cancellation)
        .map_err(|_| failure("observe manager unit paths"))?;
    if !unit_paths.contains(&request.units) {
        return Err(failure(
            "units directory is absent from manager UnitPath",
        ));
    }
    let input = preparation::ResourcePreparation {
        installation: &installation,
        generation: &candidate,
        store: &store,
        paths: &paths,
        units: &request.units,
        epoch: &epoch,
        scope: request.scope.clone(),
        uid: request.uid,
        gid: request.gid,
        start_timeout: request.start_timeout,
        stop_timeout: request.stop_timeout,
    };
    let resources =
        preparation::prepare_resources(&input, cancellation, deadline).map_err(|error| {
            if let preparation::PreparationError::Credential(error) = error {
                ServicesApplyError {
                    stage: "credential preflight",
                    detail: format!(": {error}"),
                }
            } else {
                failure("prepare resources")
            }
        })?;
    let preserved = conservation::prepare_conservation(
        &input,
        &resources,
        &snapshot,
        cancellation,
        deadline,
    )
    .map_err(|_| failure("verify prior execution choices"))?;
    let units = UnitFiles::open(
        &request.units,
        installation.id(),
        cancellation,
        deadline,
    )
    .map_err(|_| failure("open unit publisher"))?;
    units
        .check_capacity(
            &resources
                .values()
                .map(|resource| resource.contract.unit().clone())
                .collect::<Vec<_>>(),
            cancellation,
            deadline,
        )
        .map_err(|_| failure("unit publication capacity or ownership"))?;
    paths
        .revalidate(cancellation, deadline)
        .map_err(|_| failure("execution paths changed"))?;
    let operation = if rollback {
        journal.begin_rollback(
            &candidate,
            request
                .expected
                .ok_or_else(|| failure("rollback requires desired generation"))?,
            epoch.clone(),
            cancellation,
            deadline,
        )
    } else {
        journal.begin(
            &candidate,
            request.expected,
            epoch.clone(),
            cancellation,
            deadline,
        )
    }
    .map_err(|_| failure("select desired generation"))?;
    let driver = manager::ApplyManager {
        manager: &mut manager,
        journal: &journal,
        operation: &operation,
        epoch: &epoch,
        cancellation,
        deadline,
    };
    Ok(coordinator::apply(
        driver,
        &installation,
        &candidate,
        &paths,
        &units,
        &resources,
        &preserved,
    ))
}

fn selection_preflight(
    snapshot: &ActivationSnapshot,
    expected: Option<ContentDigest>,
) -> Result<(), ServicesApplyError> {
    if snapshot.desired != expected.map(|pin| pin.to_string()) {
        return Err(failure("desired generation comparison"));
    }
    if snapshot
        .operations
        .values()
        .any(|operation| !operation.terminal())
    {
        return Err(failure("prior effects require reconciliation"));
    }
    Ok(())
}

fn epoch_preflight(
    snapshot: &ActivationSnapshot,
    epoch: &ExecutionEpoch,
) -> Result<(), ServicesApplyError> {
    if snapshot.operations.values().any(|operation| {
        operation.epoch.scope != epoch.scope
            || (operation.epoch.boot != epoch.boot
                && !snapshot.boot_fenced(&operation.epoch, epoch)
                && !snapshot.manager_fenced(&operation.epoch, epoch))
    }) || snapshot.bindings.values().any(|binding| {
        binding.epoch != *epoch
            && !snapshot.boot_fenced(&binding.epoch, epoch)
            && !snapshot.manager_fenced(&binding.epoch, epoch)
    }) {
        return Err(failure("prior epoch requires explicit recovery"));
    }
    Ok(())
}

fn observe_manager(
    scope: &SystemdScope,
    context: &ServicesLaunchContext,
    cancellation: &Cancellation,
    deadline: Instant,
) -> Result<(SystemdManager, ExecutionEpoch), ServicesApplyError> {
    let mut manager = SystemdManager::connect(
        scope.clone(),
        remaining(cancellation, deadline)?,
        cancellation,
    )
    .map_err(|_| failure("connect manager"))?;
    let identity = manager
        .observe_identity(remaining(cancellation, deadline)?, cancellation)
        .map_err(|_| failure("observe manager"))?;
    let epoch = ExecutionEpoch {
        boot: crate::platform::linux::boot::BootId::current(cancellation, deadline)
            .map_err(|_| failure("observe boot"))?,
        manager: identity.fingerprint().to_string(),
        scope: context.scope_key(),
    };
    Ok((manager, epoch))
}

fn execution_context(
    request: &ServicesApplyRequest,
    cancellation: &Cancellation,
    deadline: Instant,
) -> Result<ServicesLaunchContext, ServicesApplyError> {
    if request.uid == 0
        || request.gid == 0
        || request.uid != linux_fd::real_uid()
        || request.uid != linux_fd::effective_uid()
        || request.gid != linux_fd::real_gid()
        || request.gid != linux_fd::effective_gid()
        || request.uid == u32::MAX
        || request.gid == u32::MAX
    {
        return Err(failure("credentials"));
    }
    remaining(cancellation, deadline)?;
    ServicesLaunchContext::new(
        request.scope.clone(),
        request.store.clone(),
        request.units.join("scope.service"),
        request.uid,
        request.gid,
        request.start_timeout,
        request.stop_timeout,
    )
    .map_err(|_| failure("execution context"))
}

fn remaining(
    cancellation: &Cancellation,
    deadline: Instant,
) -> Result<Duration, ServicesApplyError> {
    if cancellation.is_cancelled() {
        return Err(failure("cancellation"));
    }
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| failure("deadline"))
}

#[derive(Debug)]
pub struct ServicesRollbackRequest {
    pub installation: PathBuf,
    pub store: PathBuf,
    pub units: PathBuf,
    pub cwd: PathBuf,
    pub target: ContentDigest,
    pub expected: ContentDigest,
    pub scope: SystemdScope,
    pub uid: u32,
    pub gid: u32,
    pub start_timeout: Duration,
    pub stop_timeout: Duration,
}
#[derive(Debug)]
pub struct ServicesApplyRequest {
    pub installation: PathBuf,
    pub store: PathBuf,
    pub units: PathBuf,
    pub cwd: PathBuf,
    pub candidate: ContentDigest,
    pub expected: Option<ContentDigest>,
    pub scope: SystemdScope,
    pub uid: u32,
    pub gid: u32,
    pub start_timeout: Duration,
    pub stop_timeout: Duration,
}
#[derive(Debug, thiserror::Error)]
#[error("Services application failed during {stage}{detail}; retained evidence was preserved")]
pub struct ServicesApplyError {
    stage: &'static str,
    detail: String,
}
fn failure(stage: &'static str) -> ServicesApplyError {
    ServicesApplyError {
        stage,
        detail: String::new(),
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServicesApplyResourceState {
    Started,
    Stopped,
    Unchanged,
    Pending,
}
impl ServicesApplyResourceState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Started => "started",
            Self::Stopped => "stopped",
            Self::Unchanged => "unchanged",
            Self::Pending => "pending",
        }
    }
}
#[derive(Debug)]
pub struct ServicesApplyResource {
    pub resource: String,
    pub unit: String,
    pub state: ServicesApplyResourceState,
    pub stage: Option<&'static str>,
}
#[derive(Debug)]
pub struct ServicesApplyReport {
    pub operation: String,
    pub candidate: ContentDigest,
    pub resources: Vec<ServicesApplyResource>,
    pub needs_reconciliation: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rollback_rejects_same_selection_and_invalid_credentials_before_filesystem_effects() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("missing");
        let pin = ContentDigest::sha256(b"same");
        let mut request = ServicesRollbackRequest {
            installation: missing.clone(),
            store: missing.clone(),
            units: missing.clone(),
            cwd: missing.clone(),
            target: pin,
            expected: pin,
            scope: SystemdScope::System,
            uid: u32::MAX,
            gid: u32::MAX,
            start_timeout: Duration::from_secs(30),
            stop_timeout: Duration::from_secs(5),
        };
        let cancel = Cancellation::default();
        let deadline = Instant::now() + Duration::from_secs(10);
        let error = rollback_services_generation(&request, &cancel, deadline).unwrap_err();
        assert_eq!(
            error.stage,
            "rollback target equals desired generation"
        );
        request.target = ContentDigest::sha256(b"different");
        let error = rollback_services_generation(&request, &cancel, deadline).unwrap_err();
        assert_eq!(error.stage, "credentials");
        assert!(!missing.exists());
    }
}
