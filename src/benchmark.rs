//! REQ-QURM-19: external comparative measurement (manual Native / Qurm Native /
//! Docker Compose on the same Mac). This is a measurement procedure, not a runtime
//! path; v0.1 does not fabricate results when the workload cannot be run.
use crate::types::*;

pub fn measure_workloads(cmd: &Command) -> Report {
    let _ = cmd;
    Report {
        schema_version: 1, project: None, result: "not_measured".into(),
        diagnostic_codes: vec!["benchmark_not_run".into()], exit_code: 5, history: None, current: None, recovery_blockers: None,
        diagnostics: vec![Diagnostic {
            code: "benchmark_not_run".into(), severity: "warning".into(),
            message: "REQ-19 comparison (5+ runs each, host-baseline deltas, Docker Desktop stopped vs running) is an external procedure and was not executed by this build; no reduction claim is made".into(),
            subject: None }],
    }
}
