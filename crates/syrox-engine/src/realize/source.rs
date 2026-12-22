//! Shared source transport for ordinary Managed and System builds.

use super::{BuildProgress, RealizeError};
use crate::{
    cancellation::Cancellation,
    config::UserConfiguration,
    plan::PlanSourceRequest,
    project::PreparedPlan,
    store::{ObjectLease, RootName, Store},
};

pub(super) struct SourceAcquisition<'a> {
    pub prepared: &'a PreparedPlan,
    pub user: &'a UserConfiguration,
    pub store: &'a Store,
    pub offline: bool,
}

impl SourceAcquisition<'_> {
    pub fn ensure(
        &self,
        source: &PlanSourceRequest,
        limit: u64,
        cancellation: &Cancellation,
        mut progress: impl FnMut(BuildProgress),
    ) -> Result<ObjectLease, RealizeError> {
        cancellation.check()?;
        let digest = source.digest();
        let url = source.url();
        {
            let lease = self.store.operation()?;
            if super::source_cached(&lease, digest, limit, cancellation)? {
                let interest = lease.retain_objects(&[digest], &[])?;
                progress(BuildProgress::SourceCacheHit);
                return Ok(interest);
            }
        }
        if url.starts_with("https://") {
            if self.offline {
                return Err(RealizeError::OfflineMissing(digest));
            }
            if !self.user.permits_https(url) {
                return Err(RealizeError::SourceDenied(url.to_owned()));
            }
        } else if !url.starts_with("project:") {
            return Err(RealizeError::UnsupportedSource);
        }
        progress(BuildProgress::AcquiringSource);
        cancellation.check()?;
        let root = RootName::new(format!("source_{digest}")).expect("bounded digest root");
        if let Some(relative) = url.strip_prefix("project:") {
            let origin = source
                .owner()
                .and_then(|owner| self.prepared.project_root(owner))
                .ok_or(RealizeError::UnsupportedSource)?;
            super::acquire_build_local(
                self.store,
                origin,
                relative,
                digest,
                limit,
                &root,
                cancellation,
            )?;
        } else {
            super::acquire_build_https(
                self.store,
                url,
                digest,
                limit,
                &root,
                self.user.https_redirect_origins(),
                cancellation,
            )?;
        }
        let lease = self.store.operation()?;
        Ok(lease.retain_objects(&[digest], &[])?)
    }
}
