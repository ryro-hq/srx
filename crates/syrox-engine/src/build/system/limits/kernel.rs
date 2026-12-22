//! Independent readback from the process and unified cgroup kernel interfaces.

use super::SystemBuildServiceLimits;
use crate::{
    build::BuildError,
    cancellation::Cancellation,
    platform::linux::fd,
    systemd::{SystemdBuildLimits, SystemdUnitStatus, quiescence::relative_group},
};
use std::{
    io::{self, Read as _},
    os::fd::{AsFd as _, OwnedFd},
    path::{Path, PathBuf},
    time::Instant,
};

const CGROUP2: u64 = 0x6367_7270;
const PROCFS: u64 = 0x9fa0;
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

pub(super) struct ServiceProcess {
    pid: u32,
    pidfd: OwnedFd,
    process: fd::OpenedPath,
    root: fd::OpenedPath,
    cgroup: fd::OpenedPath,
    membership: String,
    relative: PathBuf,
}

impl ServiceProcess {
    pub(super) fn pin(
        status: &SystemdUnitStatus,
        cancellation: &Cancellation,
        deadline: Instant,
    ) -> Result<Self, BuildError> {
        super::super::scratch::check(cancellation, deadline)?;
        let pid = status.main_pid;
        if pid <= 1 {
            return Err(BuildError::InputChanged);
        }
        let relative =
            relative_group(&status.control_group).map_err(|_| BuildError::InputChanged)?;
        let pidfd = fd::pidfd_open(pid)?;
        let process =
            fd::open_top_directory(Path::new(&format!("/proc/{pid}"))).map_err(open_error)?;
        let root = fd::open_top_directory(Path::new(CGROUP_ROOT)).map_err(open_error)?;
        let cgroup = fd::open_beneath(root.fd(), &relative, true).map_err(open_error)?;
        require_filesystem(&process, PROCFS)?;
        require_filesystem(&root, CGROUP2)?;
        require_filesystem(&cgroup, CGROUP2)?;
        let pins = Self {
            pid,
            pidfd,
            process,
            root,
            cgroup,
            membership: format!("0::{}\n", status.control_group),
            relative,
        };
        pins.verify(cancellation, deadline)?;
        Ok(pins)
    }

    pub(super) fn read(
        &self,
        limits: &SystemBuildServiceLimits,
        cancellation: &Cancellation,
        deadline: Instant,
    ) -> Result<CgroupReadback, BuildError> {
        self.verify(cancellation, deadline)?;
        let read = |name| {
            super::super::scratch::check(cancellation, deadline)?;
            read_property(
                &self.cgroup,
                CGROUP2,
                name,
                64,
                cancellation,
                deadline,
            )
        };
        let observed = CgroupReadback {
            memory: number(line(&read("memory.max")?)?)?,
            swap: number(line(&read("memory.swap.max")?)?)?,
            processes: number(line(&read("pids.max")?)?)?,
            cpu: cpu(line(&read("cpu.max")?)?)?,
        };
        observed.verify(limits)?;
        verify_rlimits(self.pid, limits.process)?;
        self.verify(cancellation, deadline)?;
        Ok(observed)
    }

    fn verify(&self, cancellation: &Cancellation, deadline: Instant) -> Result<(), BuildError> {
        super::super::scratch::check(cancellation, deadline)?;
        let cgroup = fd::open_beneath(self.root.fd(), &self.relative, true).map_err(open_error)?;
        require_filesystem(&cgroup, CGROUP2)?;
        if cgroup.metadata().identity() != self.cgroup.metadata().identity()
            || read_property(
                &self.process,
                PROCFS,
                "cgroup",
                8192,
                cancellation,
                deadline,
            )? != self.membership.as_bytes()
            || fd::pidfd_exited(self.pidfd.as_fd())?
        {
            return Err(BuildError::InputChanged);
        }
        Ok(())
    }
}

fn require_filesystem(file: &fd::OpenedPath, expected: u64) -> Result<(), BuildError> {
    if fd::filesystem_type(file.fd())? != expected {
        return Err(BuildError::InputChanged);
    }
    Ok(())
}

fn open_error(error: fd::OpenError) -> BuildError {
    match error {
        fd::OpenError::Other(error) | fd::OpenError::Unsupported(error) => error.into(),
        fd::OpenError::Symlink => BuildError::InputChanged,
    }
}

fn read_property(
    parent: &fd::OpenedPath,
    filesystem: u64,
    name: &str,
    maximum: u64,
    cancellation: &Cancellation,
    deadline: Instant,
) -> Result<Vec<u8>, BuildError> {
    super::super::scratch::check(cancellation, deadline)?;
    let file = fd::open_beneath(parent.fd(), Path::new(name), false).map_err(open_error)?;
    require_filesystem(&file, filesystem)?;
    if file.metadata().file_type() != fd::FileType::Regular {
        return Err(BuildError::InputChanged);
    }
    let mut bytes = Vec::new();
    file.into_file()
        .take(maximum + 1)
        .read_to_end(&mut bytes)?;
    super::super::scratch::check(cancellation, deadline)?;
    if bytes.len() as u64 > maximum {
        return Err(BuildError::InputChanged);
    }
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CgroupReadback {
    memory: u64,
    swap: u64,
    processes: u64,
    cpu: [u64; 2],
}

impl CgroupReadback {
    fn verify(self, limits: &SystemBuildServiceLimits) -> Result<(), BuildError> {
        let budget = limits.budget().request();
        let [quota, period] = self.cpu;
        // A stricter finite memory/CPU ceiling is safe (e.g. kernel page rounding).
        if self.memory == 0
            || self.memory > budget.memory_bytes
            || self.swap != 0
            || self.processes != u64::from(budget.processes)
            || quota == 0
            || period == 0
            || u128::from(quota) * 100 > u128::from(period) * u128::from(budget.cpu_percent)
        {
            return Err(BuildError::Execution(
                "live System build cgroup limits differ from the admitted budget".into(),
            ));
        }
        Ok(())
    }
}

fn line(bytes: &[u8]) -> Result<&str, BuildError> {
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|record| record.strip_suffix('\n'))
        .ok_or(BuildError::InputChanged)
}

fn number(text: &str) -> Result<u64, BuildError> {
    if text.is_empty()
        || (text.starts_with('0') && text.len() > 1)
        || !text.bytes().all(|byte| byte.is_ascii_digit())
    {
        // In particular, an unlimited "max" is never valid.
        return Err(BuildError::InputChanged);
    }
    text.parse().map_err(|_| BuildError::InputChanged)
}

fn cpu(text: &str) -> Result<[u64; 2], BuildError> {
    let (quota, period) = text
        .split_once(' ')
        .ok_or(BuildError::InputChanged)?;
    Ok([number(quota)?, number(period)?])
}

#[expect(
    unsafe_code,
    reason = "read-only prlimit64 on a pinned live PID or the current process"
)]
pub(super) fn verify_rlimits(pid: u32, expected: SystemdBuildLimits) -> Result<(), BuildError> {
    let pid = i32::try_from(pid).map_err(|_| BuildError::InputChanged)?;
    for (resource, name, value) in [
        (
            libc::RLIMIT_NOFILE,
            "RLIMIT_NOFILE",
            expected.nofile,
        ),
        (
            libc::RLIMIT_FSIZE,
            "RLIMIT_FSIZE",
            expected.file_size,
        ),
        (libc::RLIMIT_CORE, "RLIMIT_CORE", 0),
    ] {
        let mut limits = [0_u64; 2];
        // SAFETY: null new-limit pointer makes this read-only. The initialized
        // 16-byte buffer is the Linux prlimit64 soft/hard u64 result layout.
        if unsafe {
            libc::syscall(
                libc::SYS_prlimit64,
                pid,
                resource,
                std::ptr::null::<()>(),
                limits.as_mut_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
        if limits != [value; 2] {
            return Err(BuildError::Execution(format!(
                "live System build process {name} differs from the admitted budget"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
