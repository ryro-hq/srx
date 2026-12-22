//! Source acquisition for a locked System, before worker or helper startup.

use super::{RealizeError, source::SourceAcquisition};
use crate::{
    build::system::admit_system_build,
    cancellation::Cancellation,
    config::UserConfiguration,
    project::PreparedPlan,
    store::{ObjectLease, Store},
};

/// Admit the whole System source closure before any recipe source acquisition
/// or Store initialization. Fetch only pinned project files or explicitly
/// permitted HTTPS sources and retain verified objects for later preparation.
/// A transport failure may leave earlier verified objects cached. This API does
/// not launch a worker, contact the helper or execute any build.
pub fn acquire_system_build_sources(
    prepared: &PreparedPlan,
    system: &str,
    user: &UserConfiguration,
    offline: bool,
    cancellation: &Cancellation,
) -> Result<Vec<ObjectLease>, RealizeError> {
    cancellation.check()?;
    let config = user
        .system_build()
        .ok_or(RealizeError::MissingSystemConfiguration)?;
    let admission = admit_system_build(prepared.plan(), system, config)?;
    if admission.sources().len() == 0 {
        return Ok(Vec::new());
    }
    cancellation.check()?;
    let store = Store::initialize(user.store())?;
    let acquisition = SourceAcquisition {
        prepared,
        user,
        store: &store,
        offline,
    };
    admission
        .sources()
        .map(|(_, source)| {
            acquisition.ensure(
                source,
                source.maximum_bytes(),
                cancellation,
                |_| {},
            )
        })
        .collect()
}

#[cfg(test)]
mod tests;
