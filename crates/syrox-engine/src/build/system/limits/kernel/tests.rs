use super::*;
use crate::{
    store::ContentDigest,
    system::budget::{BuildBudget, BuilderLimits},
};

fn limits() -> SystemBuildServiceLimits {
    let request = BuildBudget {
        memory_bytes: 128 * 1024 * 1024,
        cpu_percent: 125,
        processes: 16,
        descriptors: 64,
        scratch_bytes: 128 * 1024 * 1024,
        files: 4096,
        output_bytes: 64 * 1024 * 1024,
        duration_seconds: 30,
    };
    SystemBuildServiceLimits {
        action: ContentDigest::sha256(b"test action"),
        budget: BuilderLimits::new(request)
            .unwrap()
            .admit(request)
            .unwrap(),
        process: SystemdBuildLimits {
            cpu_percent: request.cpu_percent,
            nofile: u64::from(request.descriptors),
            file_size: request.scratch_bytes,
        },
    }
}

#[test]
fn cgroup_values_reject_unlimited_malformed_and_oversized_numbers() {
    for invalid in [
        "max",
        "01",
        "-1",
        "+1",
        " 1",
        "1 ",
        "18446744073709551616",
        "",
    ] {
        assert!(number(invalid).is_err(), "{invalid:?}");
    }
    for invalid in [
        "max 100000",
        "1",
        "1 2 3",
        "1\t2",
        "1  2",
        "1 2\n",
    ] {
        assert!(cpu(invalid).is_err(), "{invalid:?}");
    }
    assert_eq!(
        cpu(line(b"125000 100000\n").unwrap()).unwrap(),
        [125_000, 100_000]
    );
    assert_eq!(number(line(b"0\n").unwrap()).unwrap(), 0);
    assert!(line(b"20").is_err());
}

#[test]
fn each_kernel_dimension_must_be_enforced() {
    let limits = limits();
    let expected = CgroupReadback {
        memory: limits.budget().request().memory_bytes,
        swap: 0,
        processes: 16,
        cpu: [125_000, 100_000],
    };
    expected.verify(&limits).unwrap();
    CgroupReadback {
        memory: expected.memory - 4096,
        cpu: [100_000, 100_000],
        ..expected
    }
    .verify(&limits)
    .unwrap();
    for invalid in [
        CgroupReadback {
            memory: expected.memory + 1,
            ..expected
        },
        CgroupReadback {
            swap: 1,
            ..expected
        },
        CgroupReadback {
            processes: 17,
            ..expected
        },
        CgroupReadback {
            cpu: [125_001, 100_000],
            ..expected
        },
        CgroupReadback {
            cpu: [0, 100_000],
            ..expected
        },
        CgroupReadback {
            cpu: [125_000, 0],
            ..expected
        },
        CgroupReadback {
            cpu: [u64::MAX, u64::MAX / 4],
            ..expected
        },
    ] {
        assert!(matches!(
            invalid.verify(&limits),
            Err(BuildError::Execution(_))
        ));
    }
}

#[test]
fn cancellation_precedes_the_kernel_process_lookup() {
    let status = SystemdUnitStatus {
        unit: crate::systemd::SystemdUnitName::new("syrox-fixture.service").unwrap(),
        invocation: vec![1; 16],
        active_state: "active".into(),
        sub_state: "running".into(),
        control_group: "/fixture".into(),
        result: "success".into(),
        main_pid: u32::MAX,
        exec_main_code: 0,
        exec_main_status: 0,
    };
    let cancellation = Cancellation::default();
    cancellation.cancel();
    assert!(matches!(
        ServiceProcess::pin(&status, &cancellation, Instant::now()),
        Err(BuildError::Cancelled)
    ));
    assert!(matches!(
        ServiceProcess::pin(&status, &Cancellation::default(), Instant::now()),
        Err(BuildError::Timeout)
    ));
}
