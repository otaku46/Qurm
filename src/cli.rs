//! Coordinator-owned CLI dispatch (func.evaluate_current / func.render_report).
//! Read-only verbs (plan/status/inspect/explain) never write, start, or reserve
//! (REQ-05/13/16/18, A21/A36). Current evaluation is kept distinct from recorded
//! history; divergences found by a query are reported unrecorded.
use crate::compiler;
use crate::journal;
use crate::native::NativeAgent;
use crate::planner;
use crate::reconciler;
use crate::types::*;

pub fn normalize_root(root: &str) -> String {
    let p = std::path::Path::new(if root.is_empty() { "." } else { root });
    let abs = std::path::absolute(p).unwrap_or_else(|_| p.to_path_buf());
    let mut out = std::path::PathBuf::new();
    for c in abs.components() {
        use std::path::Component::*;
        match c { CurDir => {}, ParentDir => { out.pop(); }, other => out.push(other.as_os_str()) }
    }
    out.to_string_lossy().to_string()
}
pub fn config_path(root: &str) -> String {
    let r = normalize_root(root);
    if r.ends_with(".toml") { r } else { format!("{}/qurm.toml", r.trim_end_matches('/')) }
}
fn report(project: Option<String>, result: &str, exit: i64, diags: Vec<Diagnostic>) -> Report {
    Report { schema_version: 1, project, diagnostic_codes: diags.iter().map(|d| d.code.clone()).collect(),
        result: result.into(), exit_code: exit, history: None, current: None, recovery_blockers: None, diagnostics: diags }
}
fn print_report(rep: &Report, json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(rep).unwrap_or_default());
    } else {
        println!("result: {} (exit {})", rep.result, rep.exit_code);
        for d in &rep.diagnostics { println!("{} [{}] {}", d.severity, d.code, d.message); }
        if let Some(h) = &rep.history {
            println!("store_state: {}", h.store_state);
            if let Some(r) = &h.run { println!("run: {} plan: {} endpoint: {}", r.id, r.plan, r.control_endpoint); }
            if let Some(d) = &h.desired { println!("desired: {} generation={}", d.target, d.generation); }
            for e in &h.executions { println!("execution {} service-instance {} phase {} port {:?}", e.id, e.instance, e.phase, e.port); }
            for d in &h.divergence { if d.resolved.is_none() { println!("divergence: {} ({})", d.category, d.target); } }
        }
        if let Some(c) = &rep.current {
            for s in &c.services { println!("observed {} subject={} state={} pid={:?} rss={:?} scope={}", s.execution.clone().unwrap_or_default(), s.subject, s.observed, s.pid, s.rss_bytes, s.measurement_scope); }
            for d in &c.unrecorded_divergences { println!("unrecorded divergence: {} ({})", d.category, d.target); }
        }
    }
}

pub fn evaluate_current(cmd: &Command, view: &ReadView, mut inputs: CurrentInputs) -> CurrentEvaluation {
    let now = crate::reconciler::now_ts();
    let mut services: Vec<ProcessStatus> = vec![];
    let run_id = view.run.as_ref().map(|r| r.id.clone()).unwrap_or_default();
    for e in &view.executions {
        // Live read-only probe only when a pid was recorded at spawn (REQ-13).
        // PID reuse is guarded by a comm check against the artifact basename;
        // anything unverifiable stays unknown with null measurement.
        let pid_obs = view.observations.iter().rev().find(|o| o.attribute == "pid" && o.execution.as_deref() == Some(e.id.as_str()));
        let mut pid: Option<i64> = None; let mut rss: Option<i64> = None; let mut observed = "unknown".to_string();
        let mut scope = "store_projection:no_live_sample".to_string();
        if let Some(po) = pid_obs {
            if let Some(v) = po.value.as_deref().and_then(|x| x.parse::<i64>().ok()) {
                pid = Some(v);
                let krc = unsafe { libc::kill(v as libc::pid_t, 0) };
                let alive = krc == 0;
                let esrch = krc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH);
                if alive {
                    if let Ok(out) = std::process::Command::new("/bin/ps").args(["-o", "rss=,comm=", "-p", &v.to_string()]).output() {
                        let text = String::from_utf8_lossy(&out.stdout).to_string();
                        let mut it = text.split_whitespace();
                        if let (Some(r), Some(comm)) = (it.next(), it.next()) {
                            // comm basename must match the artifact basename to trust this pid.
                            let art_base = e.measured_artifact.as_ref().map(|m| m.path.rsplit('/').next().unwrap_or("").to_string())
                                .filter(|b| !b.is_empty())
                                .or_else(|| inputs.contract.as_ref().and_then(|c| {
                                    let svc_id = e.instance.rsplit_once('#').map(|(a, _)| a.to_string()).unwrap_or_default();
                                    c.services.iter().find(|sp| sp.id == svc_id || e.instance.starts_with(&sp.id))
                                        .map(|sp| sp.artifact.path.rsplit('/').next().unwrap_or("").to_string())
                                })).unwrap_or_default();
                            let comm_base = comm.rsplit('/').next().unwrap_or(comm).to_string();
                            let svc_short = e.instance.rsplit('#').nth(1).unwrap_or("");
                            if (!art_base.is_empty() && comm_base == art_base) || comm.contains(svc_short) {
                                rss = r.parse::<i64>().ok().map(|kb| kb * 1024);
                                observed = "alive".into();
                                scope = "ps:pid,rss,comm at query".into();
                            } else { scope = "pid recorded; comm unverified".into(); }
                        }
                    }
                } else if esrch { observed = "exited".into(); scope = "kill(pid,0)=ESRCH at query".into(); }
                else { scope = "pid recorded; kill(pid,0) inconclusive".into(); }
            }
        }
        services.push(ProcessStatus { execution: Some(e.id.clone()), run: e.run.clone(), subject: "service".into(),
            observed, pid, port: e.port, uptime_ms: None, rss_bytes: rss,
            acquired: now.clone(), measurement_scope: scope });
    }
    let mut divergences: Vec<Divergence> = vec![];
    if let (Some(contract), Some(plan)) = (&inputs.contract, &view.plan) {
        if contract.digest != plan.contract_digest {
            divergences.push(Divergence { target: view.run.as_ref().map(|r| r.id.clone()).unwrap_or_default(), generation: view.desired.as_ref().map(|d| d.generation), revision: None, category: "REVISION_DIFF".into(), evidence: vec![], opened: now.clone(), resolved: None });
        }
    }
    if view.desired.as_ref().map(|d| d.target.as_str()) == Some("stopped")
        && view.executions.iter().any(|e| matches!(e.phase.as_str(), "starting" | "ready" | "stopping")) {
        divergences.push(Divergence { target: run_id.clone(), generation: view.desired.as_ref().map(|d| d.generation), revision: None, category: "STOP_UNCONFIRMED".into(), evidence: vec![], opened: now.clone(), resolved: None });
    }
    // Carry config diagnostics into current evaluation (A36), keep history separate source.
    let mut diagnostics = inputs.diagnostics.clone();
    diagnostics.extend(view.diagnostics.clone());
    // Supervisor frame (separate from services, A34): recorded supervisor pid
    // probed read-only; comm must look like the qurm binary.
    let mut supervisor: Option<ProcessStatus> = None;
    if let Some(po) = view.observations.iter().rev().find(|o| o.attribute == "supervisor_pid") {
        if let Some(v) = po.value.as_deref().and_then(|x| x.parse::<i64>().ok()) {
            let krc = unsafe { libc::kill(v as libc::pid_t, 0) };
            let (obs, scope, rss) = if krc == 0 {
                match std::process::Command::new("/bin/ps").args(["-o", "rss=,comm=", "-p", &v.to_string()]).output() {
                    Ok(out) => {
                        let text = String::from_utf8_lossy(&out.stdout).to_string();
                        let mut it = text.split_whitespace();
                        match (it.next(), it.next()) {
                            (Some(r), Some(comm)) if comm.contains("qurm") => ("alive", "ps:supervisor pid,rss,comm at query", r.parse::<i64>().ok().map(|kb| kb * 1024)),
                            _ => ("unknown", "supervisor pid recorded; comm unverified", None),
                        }
                    }
                    Err(_) => ("unknown", "supervisor pid recorded; ps unavailable", None),
                }
            } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                ("exited", "kill(supervisor_pid,0)=ESRCH at query", None)
            } else { ("unknown", "supervisor pid recorded; kill inconclusive", None) };
            supervisor = Some(ProcessStatus { execution: None, run: run_id.clone(), subject: "supervisor".into(), observed: obs.into(), pid: Some(v), port: None, uptime_ms: None, rss_bytes: rss, acquired: now.clone(), measurement_scope: scope.into() });
        }
    }
    // Recovery evaluation for explain/status when history shows unresolved state.
    let recovery = match inputs.recovery.clone() {
        Some(r) => Some(r),
        None => {
            let unresolved = view.observations.iter().any(|o| o.attribute == "attempt_result" && o.value.as_deref() == Some("unknown"))
                || view.executions.iter().any(|e| matches!(e.phase.as_str(), "starting" | "ready" | "stopping"));
            if unresolved {
                let ctx = PlanContext { desired: view.desired.clone(), observations: vec![], resources: vec![], assumptions: vec![], policy: "local-safe-stop/v1".into(), os: std::env::consts::OS.into(), arch: std::env::consts::ARCH.into() };
                let (rec, _d) = crate::observer::evaluate_recovery(view, &inputs.evidence, &ctx);
                Some(rec)
            } else { None }
        }
    };
    CurrentEvaluation { assessed_at: now, observations: inputs.observations.clone(), checks: inputs.checks.clone(),
        recovery, decision: None, unrecorded_divergences: divergences,
        supervisor, services, diagnostics }
}

fn latest_basis(view: &ReadView, execution: &str, attrs: &[&str]) -> Option<RecoveryBasis> {
    view.observations
        .iter()
        .rev()
        .find(|o| o.execution.as_deref() == Some(execution) && attrs.contains(&o.attribute.as_str()))
        .map(|o| RecoveryBasis {
            attribute: o.attribute.clone(),
            source: o.source.clone(),
            method: o.method.clone(),
            value: o.value.clone(),
            acquired: o.acquired.clone(),
        })
}

/// Derive per-condition recovery blockers from the evaluated recovery
/// assessment (§4.4.2 read-only diagnosis). Each unmet condition names the
/// executions it blocks and the latest recorded basis for each.
pub fn recovery_blockers(view: &ReadView, current: &CurrentEvaluation) -> Option<Vec<RecoveryBlocker>> {
    let rec = current.recovery.as_ref()?;
    let mut out = Vec::new();
    for cond in &rec.conditions {
        if cond.verdict == "confirmed" {
            continue;
        }
        let mut executions = Vec::new();
        match cond.kind.as_str() {
            "previous_exited" => {
                for pe in &cond.previous_exits {
                    if pe.verdict != "confirmed" {
                        executions.push(RecoveryBlockerExecution {
                            execution: pe.execution.clone(),
                            outcome: pe.outcome.clone(),
                            last_basis: latest_basis(view, &pe.execution, &["liveness", "identity_snapshot", "attempt_result", "pid"]),
                        });
                    }
                }
            }
            "effects_resolved" => {
                for e in &view.executions {
                    let basis = latest_basis(view, &e.id, &["attempt_result"]);
                    if basis.as_ref().is_some_and(|b| b.value.as_deref() == Some("unknown")) {
                        executions.push(RecoveryBlockerExecution {
                            execution: e.id.clone(),
                            outcome: "unknown".into(),
                            last_basis: basis,
                        });
                    }
                }
            }
            "resources_released" => {
                for e in &view.executions {
                    if e.port.is_some() {
                        executions.push(RecoveryBlockerExecution {
                            execution: e.id.clone(),
                            outcome: "port_recorded".into(),
                            last_basis: latest_basis(view, &e.id, &["port", "identity_snapshot"]),
                        });
                    }
                }
            }
            _ => {}
        }
        out.push(RecoveryBlocker {
            condition: cond.kind.clone(),
            reason_code: cond.reason_code.clone(),
            scope: if cond.kind == "previous_exited" { "persisted_evidence".into() } else { "startup_rechecked".into() },
            verification_steps: cond.verification_steps.clone(),
            executions,
        });
    }
    Some(out)
}

pub fn render_report(cmd: &Command, view: ReadView, current: CurrentEvaluation) -> Report {
    let _ = cmd;
    let mut diags = view.diagnostics.clone(); diags.extend(current.diagnostics.clone());
    let project = view.run.as_ref().map(|r| r.project.clone());
    let state = view.store_state.clone();
    let blockers = recovery_blockers(&view, &current);
    let mut r = report(project, if state == "unavailable" || state == "schema_mismatch" { "store_unavailable" } else { "ok" },
        if state == "unavailable" || state == "schema_mismatch" || state == "recovery_required" { 5 } else { 0 }, diags);
    r.history = Some(view); r.current = Some(current); r.recovery_blockers = blockers; r
}

fn read_or_compile(cmd: &Command) -> (Option<Contract>, Option<Report>, String) {
    let root = normalize_root(&cmd.root);
    let path = config_path(&root);
    match std::fs::read_to_string(&path) {
        Ok(content) => {
            let (contract, rep) = compiler::compile_contract(&SourceConfig { path: path.clone(), content });
            if contract.is_none() { (None, Some(rep), "invalid".into()) } else { (contract, None, "available".into()) }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (None, None, "missing".into()),
        Err(e) => (None, Some(report(None, "config_unavailable", 2, vec![Diagnostic { code: "config_unavailable".into(), severity: "error".into(), message: e.to_string(), subject: Some(path.clone()) }])), "unavailable".into()),
    }
}

pub fn run(cmd: Command) -> i32 {
    let root_norm = normalize_root(&cmd.root);
    let cmd = Command { root: root_norm.clone(), ..cmd };
    let locations = crate::types::storage_locations(&root_norm);
    let db_path = locations.state_db.clone();
    let verb = cmd.verb.as_str();
    let rep: Report = match verb {
        "init" => {
            let mut c = cmd.clone(); c.root = config_path(&root_norm);
            compiler::init_config(&c)
        }
        "plan" => {
            let (contract, crep, _st) = read_or_compile(&cmd);
            match (contract, crep) {
                (None, Some(r)) => r,
                (None, None) => report(None, "config_missing", 2, vec![Diagnostic { code: "config_missing".into(), severity: "error".into(), message: "qurm.toml not found".into(), subject: None }]),
                (Some(contract), _) => {
                    // Read-only static evaluation; no version probing, no writes (REQ-05).
                    let agent = NativeAgent::new(); let _ = &agent;
                    let ctx = PlanContext { desired: None, observations: vec![], resources: vec![], assumptions: vec![
                        Assumption { id: "local-trusted".into(), scope: "project".into(), condition: "trusted local code".into() }],
                        policy: "local-safe-stop/v1".into(), os: std::env::consts::OS.into(), arch: std::env::consts::ARCH.into() };
                    let (plan, decision, _obs) = planner::plan_native(&cmd, &contract, &ctx);
                    let mut r = if decision.verdict == "reject" {
                        report(Some(contract.project.clone()), "rejected", 3, vec![Diagnostic { code: "plan_rejected".into(), severity: "error".into(), message: decision.reason.clone(), subject: None }])
                    } else {
                        let pending: Vec<String> = plan.checks.iter().filter(|c| c.verdict == "unknown" || c.verdict == "pending").map(|c| format!("{}={} ({})", c.requirement, c.verdict, c.reason)).collect();
                        let mut diags: Vec<Diagnostic> = pending.iter().map(|m| Diagnostic { code: "confirmation_pending".into(), severity: "info".into(), message: m.clone(), subject: None }).collect();
                        if diags.is_empty() { diags.push(Diagnostic { code: "plan_ok".into(), severity: "info".into(), message: format!("ordered={:?} digest={}", plan.ordered, plan.digest), subject: None }); }
                        report(Some(contract.project.clone()), "ok", 0, diags)
                    };
                    r.diagnostics.push(Diagnostic { code: "plan_digest".into(), severity: "info".into(), message: plan.digest.clone(), subject: None });
                    r
                }
            }
        }
        "up" => {
            let (contract, crep, _st) = read_or_compile(&cmd);
            match (contract, crep) {
                (None, Some(r)) => r,
                (None, None) => report(None, "config_missing", 2, vec![Diagnostic { code: "config_missing".into(), severity: "error".into(), message: "qurm.toml not found".into(), subject: None }]),
                (Some(contract), _) => reconciler::run_up(&cmd, &contract, locations.clone(), &root_norm),
            }
        }
        "down" => reconciler::request_down(&cmd, &locations),
        "status" | "inspect" | "explain" => {
            let view = journal::read_history(&cmd, &db_path);
            let (contract, crep, state) = read_or_compile(&cmd);
            let mut inputs = CurrentInputs { contract: contract.clone(), config_state: state.clone(),
                observations: vec![], evidence: vec![], checks: vec![], process_samples: vec![], recovery: None, diagnostics: vec![] };
            // Read-only: persisted exit receipts let inspect evaluate the same
            // previous_exited conditions the recovery gate will face.
            if let Some(run) = &view.run {
                match journal::read_exit_receipts(&db_path, run) {
                    Ok(receipts) => inputs.evidence.extend(receipts),
                    Err(e) => inputs.diagnostics.push(Diagnostic { code: "exit_receipts_unavailable".into(), severity: "warning".into(), message: e, subject: None }),
                }
            }
            if let Some(r) = &crep { inputs.diagnostics.extend(r.diagnostics.clone()); }
            if state == "missing" { inputs.diagnostics.push(Diagnostic { code: "config_missing".into(), severity: "warning".into(), message: "config missing; returning recorded history only".into(), subject: None }); }
            let current = evaluate_current(&cmd, &view, inputs);
            render_report(&cmd, view, current)
        }
        other => report(None, "unknown_verb", 2, vec![Diagnostic { code: "unknown_verb".into(), severity: "error".into(), message: format!("unknown verb: {}", other), subject: None }]),
    };
    let code = rep.exit_code;
    print_report(&rep, cmd.json);
    code as i32
}
