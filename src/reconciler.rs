//! Coordinator-owned integration: foreground supervisor (func.reconcile_run).
//! Sequential local convergence only (REQ-07/10/11/14/15): lock -> commit_run ->
//! record_intent -> spawn -> check_ready (publish only after Ready) -> supervise ->
//! commit_stop_goal -> reverse-order stop. Auto-port collision retries use the same
//! OperationId with a new AttemptId/ExecutionId only after the prior child exited.
use crate::journal;
use crate::native::NativeAgent;
use crate::observer;
use crate::planner;
use crate::types::*;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
extern "C" fn on_signal(_sig: libc::c_int) { STOP_REQUESTED.store(true, Ordering::SeqCst); }

pub fn now_ts() -> String {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs().to_string()).unwrap_or_default()
}
pub fn new_id(prefix: &str) -> String {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let mut rnd = [0u8; 4];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") { let _ = f.read_exact(&mut rnd); }
    format!("{}-{}-{}-{}", prefix, std::process::id(), n, hex::encode(rnd))
}
pub fn short_name(service_id: &str) -> String {
    service_id.rsplit('#').next().unwrap_or(service_id).to_string()
}
fn report(project: Option<String>, result: &str, exit: i64, diags: Vec<Diagnostic>) -> Report {
    Report { schema_version: 1, project, diagnostic_codes: diags.iter().map(|d| d.code.clone()).collect(),
        result: result.to_string(), exit_code: exit, history: None, current: None, recovery_blockers: None,
        diagnostics: diags }
}
fn diag(code: &str, msg: &str) -> Diagnostic { Diagnostic { code: code.into(), severity: "error".into(), message: msg.into(), subject: None } }

/// Exclusive project lock held for the whole supervision (flock on the lock file).
pub struct ProjectGuard { _file: std::fs::File, pub lock: ProjectLock }
pub fn acquire_lock(locations: &StorageLocations, project: &str) -> Result<ProjectGuard, Report> {
    let path = locations.lock_file.clone().unwrap_or_else(|| locations.project_data.clone() + "/lock");
    if let Some(parent) = Path::new(&path).parent() { let _ = std::fs::create_dir_all(parent); }
    let _ = std::fs::set_permissions(&locations.project_data, std::fs::Permissions::from_mode(0o700));
    let file = std::fs::OpenOptions::new().create(true).write(true).open(&path)
        .map_err(|e| report(Some(project.into()), "lock_failed", 4, vec![diag("lock_failed", &e.to_string())]))?;
    let fd = unsafe { std::os::unix::io::AsRawFd::as_raw_fd(&file) };
    let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(report(Some(project.into()), "lock_conflict", 4,
            vec![diag("lock_conflict", "another qurm supervisor holds the project lock; no effect")]));
    }
    Ok(ProjectGuard { lock: ProjectLock { project: project.into(), live_guard: format!("pid:{}", std::process::id()) }, _file: file })
}

fn ensure_mode(path: &str, mode: u32) { let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)); }

/// Exact control match: tokens must be exactly ["STOP", run_id] (no substring match).
fn control_stop_requested(listener: &Option<UnixListener>, run_id: &str) -> bool {
    if let Some(l) = listener {
        match l.accept() {
            Ok((mut stream, _)) => {
                // Accepted sockets from a nonblocking listener may inherit
                // O_NONBLOCK; read until newline with an overall deadline.
                let _ = stream.set_nonblocking(false);
                let mut data: Vec<u8> = vec![];
                let deadline = Instant::now() + std::time::Duration::from_secs(2);
                let mut chunk = [0u8; 256];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => { data.extend_from_slice(&chunk[..n]); if data.contains(&b'\n') || data.len() >= 512 { break; } }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => { std::thread::sleep(Duration::from_millis(20)); }
                        Err(_) => break,
                    }
                    if Instant::now() >= deadline { break; }
                }
                let text = String::from_utf8_lossy(&data).to_string();
                let toks: Vec<&str> = text.split_whitespace().collect();
                if toks.len() == 2 && toks[0] == "STOP" && toks[1] == run_id {
                    let _ = stream.write_all(b"STOPPING\n"); return true;
                }
                let _ = stream.write_all(b"REFUSED wrong run\n");
            }
            Err(_) => {}
        }
    }
    false
}
fn bind_collision(tail: &str) -> bool {
    let t = tail.to_lowercase();
    t.contains("could not bind") || t.contains("address already in use") || t.contains("only one usage of each socket") || t.contains("bind() failed")
}
/// Journal requires persisted Evidence to reference an Observation (FK).
/// Assign ids to observations lacking them and link evidences to the first one.
fn link_evidence(observations: &mut [Observation], evidences: &mut [Evidence]) {
    for o in observations.iter_mut() { if o.id.is_none() { o.id = Some(new_id("obs")); } }
    let anchor = observations.first().and_then(|o| o.id.clone());
    if let Some(a) = anchor { for e in evidences.iter_mut() { if e.observation_id.is_none() { e.observation_id = Some(a.clone()); } } }
}
fn lifecycle_event(run_id: &str, exec: &Execution, from: &str, to: &str, kind: &str) -> Event {
    Event { run: run_id.into(), generation: None, execution: Some(exec.id.clone()), attempt: None, kind: kind.into(), occurred: now_ts(),
        transition: Some(LifecycleTransition { from_phase: from.into(), to_phase: to.into(), reason_code: kind.into() }) }
}

/// Persist the outcome of waiting on the registered Child, never a PID-only probe.
fn record_child_exit(
    exec: &Execution,
    attempt: &str,
    status: (Option<i64>, Option<i64>),
    reason: &str,
    db_path: &str,
) -> Report {
    let now = now_ts();
    let obs_id = new_id("obs");
    let observation = Observation {
        id: Some(obs_id.clone()), execution: Some(exec.id.clone()), attribute: "liveness".into(),
        value: Some("exited".into()), error: None, source: "native".into(),
        method: "child_wait".into(), acquired: now.clone(), sequence: None,
        scope: exec.id.clone(), clock_epoch: "boot".into(),
    };
    let receipt = Evidence {
        id: None, kind: "ExitReceipt".into(), observation_id: Some(obs_id.clone()),
        target: exec.id.clone(), source: "native".into(), acquired: now.clone(),
        scope: exec.id.clone(), invalidation_conditions: vec![],
    };
    let mut ended = exec.clone();
    ended.phase = "stopped".into();
    ended.termination = Some(Termination {
        reason_code: reason.into(), recorded_at: now, exit_code: status.0, signal: status.1,
        observations: vec![obs_id],
    });
    let outcome = EffectResult {
        attempt: attempt.into(), result: "effect".into(), observations: vec![observation],
        reason: reason.into(),
    };
    let event = lifecycle_event(&exec.run, &ended, &exec.phase, &ended.phase, reason);
    journal::record_result(&outcome, &[receipt], None, None, Some(&event), Some(&ended), None, db_path).1
}

/// Adapt preflight observations (scope = full ServiceId) to planner convention (scope = short name).
pub fn planner_ctx(ctx: &PlanContext) -> PlanContext {
    let mut c = ctx.clone();
    let mut extra = Vec::new();
    for o in &ctx.observations {
        if o.scope.contains('#') {
            let mut dup = o.clone(); dup.scope = short_name(&o.scope); extra.push(dup);
        }
    }
    c.observations.extend(extra); c
}

struct Started {
    spec: ServiceSpec, exec: Execution, evidence: Vec<Evidence>, port: Option<i64>, spawn_attempt: String,
}

pub fn run_up(cmd: &Command, contract: &Contract, locations: StorageLocations, config_root: &str) -> Report {
    let db_path = locations.state_db.clone();
    let project = contract.project.clone();
    let guard = match acquire_lock(&locations, &project) { Ok(g) => g, Err(r) => return r };
    ensure_mode(&locations.project_data, 0o700);
    if let Some(p) = Path::new(&db_path).parent() { let _ = std::fs::create_dir_all(p); ensure_mode(p.to_str().unwrap_or(""), 0o700); }

    unsafe {
        libc::signal(libc::SIGINT, on_signal as usize as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as usize as libc::sighandler_t);
    }
    STOP_REQUESTED.store(false, Ordering::SeqCst);

    // Recovery gate: previous executions / unresolved effects (REQ-12).
    let view = journal::read_history(cmd, &db_path);
    if !matches!(view.store_state.as_str(), "available" | "unrecorded") {
        let mut r = report(Some(project), "deferred_recovery", 6, view.diagnostics.clone());
        r.history = Some(view);
        return r;
    }
    let node_id = view.run.as_ref().map(|r| r.node.clone()).unwrap_or_else(|| new_id("node"));
    let prev_gen = view.desired.as_ref().map(|d| d.generation).unwrap_or(0);
    let prev_unresolved = view.executions.iter().any(|e| matches!(e.phase.as_str(), "starting" | "ready" | "stopping"))
        || view.observations.iter().any(|o| o.attribute == "attempt_result" && o.value.as_deref() == Some("unknown"));
    let mut recovery_probe_obs: Vec<Observation> = vec![];
    let mut recovery_decision_obs: Vec<crate::types::ObservationId> = vec![];
    let mut recovery_receipts = Vec::new();
    if prev_unresolved || view.desired.as_ref().is_some_and(|d| d.cause.starts_with("failure_safe_stop")) {
        let mut receipts = match view.run.as_ref().map(|run| journal::read_exit_receipts(&db_path, run)).transpose() {
            Ok(receipts) => receipts.unwrap_or_default(),
            Err(err) => return report(Some(project), "deferred_recovery", 6, vec![diag("exit_receipts_unavailable", &err)]),
        };
        // Supervisor-loss path (§4.4.2): executions without a recorded exit
        // receipt may still be independently proven exited by re-probing the
        // spawn-time identity snapshot. A snapshot matching a live pid is
        // never treated as exited; without a snapshot no evidence is made.
        for exec in &view.executions {
            if receipts.iter().any(|r| r.target == exec.id) {
                continue;
            }
            let snap = view
                .observations
                .iter()
                .rev()
                .filter(|o| o.execution.as_deref() == Some(exec.id.as_str()) && o.attribute == "identity_snapshot"
                    && o.source == "native" && o.method == "proc_pidinfo" && o.error.is_none())
                .find_map(|o| o.value.as_deref().and_then(crate::native::ProcIdentity::from_json_value));
            let Some(snap) = snap else { continue };
            let boot_now = crate::native::boot_time_us();
            let current = crate::native::proc_identity(snap.pid);
            let reason = match crate::native::classify_snapshot(&snap, boot_now, current.as_ref()) {
                crate::native::SnapshotProbe::AliveSame | crate::native::SnapshotProbe::Unknown => None,
                crate::native::SnapshotProbe::Exited => Some(
                    if snap.boot_us > 0 && boot_now > 0 && snap.boot_us != boot_now {
                        "boot_changed"
                    } else if matches!(current, Err(crate::native::ProcProbeError::Absent)) {
                        "pid_absent"
                    } else {
                        "pid_reused"
                    },
                ),
            };
            let Some(reason) = reason else { continue };
            let obs_id = new_id("obs");
            let now = now_ts();
            let obs = Observation {
                id: Some(obs_id.clone()),
                execution: Some(exec.id.clone()),
                attribute: "liveness".into(),
                value: Some("exited".into()),
                error: None,
                source: "recovery_probe".into(),
                method: format!("pid_identity_probe/{reason}"),
                acquired: now.clone(),
                sequence: None,
                scope: format!("execution:{}", exec.id),
                clock_epoch: "boot".into(),
            };
            let receipt = Evidence {
                id: None,
                kind: "ExitReceipt".into(),
                observation_id: Some(obs_id),
                target: exec.id.clone(),
                source: "recovery_probe".into(),
                acquired: now,
                scope: exec.id.clone(),
                invalidation_conditions: vec![],
            };
            receipts.push(receipt.clone());
            recovery_receipts.push(receipt);
            recovery_probe_obs.push(obs);
        }
        // Live probes for the 5 recovery conditions (REQ-12); the disposition
        // from evaluate_recovery gates whether a replacement may start.
        let unresolved_effects = view.observations.iter().any(|o| o.attribute == "attempt_result" && o.value.as_deref() == Some("unknown"));
        let ports_free = view.executions.iter().filter_map(|e| e.port).all(|port| {
            u16::try_from(port).ok().filter(|p| *p > 0).is_some_and(|port| {
                std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
            })
        });
        // The old plan identifies PG executions even if the current config removed the service.
        let sockets_free = view.executions.iter().all(|exec| {
            let Some((service, _)) = exec.instance.rsplit_once('#') else { return false; };
            let pg = view.plan.as_ref().and_then(|plan| plan.artifacts.iter().find(|a| a.service == service))
                .is_some_and(|artifact| artifact.path == "postgres"
                    || artifact.verification_conditions.iter().any(|c| c.kind == "tool_version"));
            let directory = view.observations.iter().rev().find(|o| {
                o.execution.as_deref() == Some(exec.id.as_str()) && o.attribute == "postgres_socket_dir"
                    && o.source == "native" && o.error.is_none()
            }).and_then(|o| o.value.as_deref());
            match (directory, exec.port.and_then(|port| u16::try_from(port).ok())) {
                (Some(directory), Some(port)) => crate::native::recovery_socket_released(directory, port),
                _ => !pg || exec.port.is_none(),
            }
        });
        let storage_safe = contract.services.iter().filter(|sp| sp.kind == "postgres").all(|sp| {
            let data = format!("{}/{}/data", locations.project_data, short_name(&sp.id));
            crate::native::recovery_pg_storage_safe(std::path::Path::new(&data), sp)
        });
        let probe = |attr: &str, ok: bool, err: &str| Observation { id: None, execution: None, attribute: attr.into(),
            value: if ok { Some("confirmed".into()) } else { None }, error: if ok { None } else { Some(err.into()) },
            source: "live_lock_probe".into(), method: "reconciler_gate".into(), acquired: now_ts(), sequence: None,
            scope: view.run.as_ref().map(|r| r.id.clone()).unwrap_or_default(), clock_epoch: "boot".into() };
        let mut ctx_obs = vec![
            probe("recovery.lock_held", true, ""),
            probe("recovery.effects_resolved", !unresolved_effects, "unresolved attempt effect"),
            probe("recovery.resources_released", ports_free && sockets_free, "old TCP port or Unix socket release unconfirmed"),
            probe("recovery.storage_safe", storage_safe, "PostgreSQL storage identity or exclusive use unconfirmed"),
        ];
        ctx_obs.extend(recovery_probe_obs.iter().cloned());
        let ctx = PlanContext { desired: view.desired.clone(), observations: ctx_obs, resources: vec![], assumptions: vec![], policy: "local-safe-stop/v1".into(), os: std::env::consts::OS.into(), arch: std::env::consts::ARCH.into() };
        let (rec, gate_dec) = observer::evaluate_recovery(&view, &receipts, &ctx);
        recovery_decision_obs = gate_dec.observations.clone();
        if rec.disposition != "resume" {
            let mut diags = vec![diag("previous_execution_unconfirmed", &format!("recovery disposition={}; inspect required, replacement start deferred", rec.disposition))];
            for c in &rec.conditions { if c.verdict != "confirmed" { diags.push(Diagnostic { code: format!("recovery_{}", c.kind), severity: "warning".into(), message: format!("{}: {} steps={:?}", c.kind, c.reason_code, c.verification_steps), subject: None }); } }
            let mut r = report(Some(project.clone()), "deferred_recovery", 6, diags); r.history = Some(view); return r;
        }
        // disposition == resume: all five conditions confirmed; proceed.
    }

    let mut agent = NativeAgent::new();
    let base_ctx = PlanContext { desired: None, observations: vec![], resources: vec![], assumptions: vec![
        Assumption { id: "local-trusted".into(), scope: "project".into(), condition: "trusted local code on this host; no daemonization".into() },
    ], policy: "local-safe-stop/v1".into(), os: std::env::consts::OS.into(), arch: std::env::consts::ARCH.into() };
    let (pre_ctx, _pre_report) = agent.preflight_native(contract, &base_ctx);
    let apply_cmd = Command { verb: "up".into(), ..cmd.clone() };
    let (plan, decision, plan_obs) = planner::plan_native(&apply_cmd, contract, &planner_ctx(&pre_ctx));
    if decision.verdict == "reject" {
        return report(Some(project), "rejected", 3, vec![diag("plan_rejected", &decision.reason)]);
    }

    let run_id = new_id("run");
    let generation = prev_gen + 1;
    let mut targets = Vec::new();
    for sid in &plan.ordered {
        if let Some(art) = plan.artifacts.iter().find(|a| &a.service == sid) {
            targets.push(DesiredTarget { service: sid.clone(), instance: format!("{}#0", sid), revision: art.revision.clone(), required_conditions: vec![] });
        }
    }
    let desired = Desired { run: run_id.clone(), generation, target: "running".into(), targets, cause: "up".into() };
    let proj_hash: String = locations.project_data.rsplit('/').next().unwrap_or("x").chars().take(12).collect();
    let sock_dir = std::env::temp_dir().join(format!("qurm-{}", proj_hash));
    let _ = std::fs::create_dir_all(&sock_dir);
    ensure_mode(&sock_dir.to_string_lossy(), 0o700);
    let sock_path = sock_dir.join("c.sock").to_string_lossy().to_string();
    let run = Run { id: run_id.clone(), project: project.clone(), node: node_id.clone(), plan: plan.id.clone().unwrap_or_default(), control_endpoint: sock_path.clone(), failure: None, termination: None };
    let mut commit_obs = vec![plan_obs, Observation { id: None, execution: None, attribute: "supervisor_pid".into(), value: Some(std::process::id().to_string()), error: None, source: "reconciler".into(), method: "registry".into(), acquired: now_ts(), sequence: None, scope: run_id.clone(), clock_epoch: "boot".into() }];
    commit_obs.extend(recovery_probe_obs);
    // Pre-commit recheck (§4.4.2): the gate probed resources before preflight
    // and planning; re-verify while still holding the project lock so a port
    // or socket taken in the interval cannot be silently claimed by the new
    // executions. Any doubt defers instead of committing a replacement run.
    if prev_unresolved || view.desired.as_ref().is_some_and(|d| d.cause.starts_with("failure_safe_stop")) {
        let ports_free_now = view.executions.iter().filter_map(|e| e.port).all(|port| {
            u16::try_from(port).ok().filter(|p| *p > 0).is_some_and(|port| {
                std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
            })
        });
        let sockets_free_now = view.executions.iter().all(|exec| {
            let Some((service, _)) = exec.instance.rsplit_once('#') else { return false; };
            let pg = view.plan.as_ref().and_then(|plan| plan.artifacts.iter().find(|a| a.service == service))
                .is_some_and(|artifact| artifact.path == "postgres"
                    || artifact.verification_conditions.iter().any(|c| c.kind == "tool_version"));
            let directory = view.observations.iter().rev().find(|o| {
                o.execution.as_deref() == Some(exec.id.as_str()) && o.attribute == "postgres_socket_dir"
                    && o.source == "native" && o.error.is_none()
            }).and_then(|o| o.value.as_deref());
            match (directory, exec.port.and_then(|port| u16::try_from(port).ok())) {
                (Some(directory), Some(port)) => crate::native::recovery_socket_released(directory, port),
                _ => !pg || exec.port.is_none(),
            }
        });
        let storage_safe_now = contract.services.iter().filter(|sp| sp.kind == "postgres").all(|sp| {
            let data = format!("{}/{}/data", locations.project_data, short_name(&sp.id));
            crate::native::recovery_pg_storage_safe(std::path::Path::new(&data), sp)
        });
        if !(ports_free_now && sockets_free_now && storage_safe_now) {
            return report(Some(project), "deferred_recovery", 6, vec![diag("recovery_resources_rebound", "resources changed between gate probe and commit; replacement start deferred")]);
        }
    }
    let mut commit_decision = decision.clone();
    commit_decision.observations.extend(recovery_decision_obs.iter().cloned());
    let commit = RunCommit { run, desired: desired.clone(), plan: plan.clone(), decision: commit_decision, lock: guard.lock.clone(), observations_to_record: commit_obs };
    let (committed, crep) = journal::commit_run(&commit, &recovery_receipts, &db_path);
    let Some(committed) = committed else { return crep };
    let plan_id = committed.plan.clone();

    // Control endpoint (owner-only dir).
    let _ = std::fs::remove_file(&sock_path);
    let listener = match UnixListener::bind(&sock_path) { Ok(l) => { ensure_mode(&sock_path, 0o600); l.set_nonblocking(true).ok(); Some(l) }, Err(_) => None };

    let mut started: Vec<Started> = Vec::new();
    let mut ports: HashMap<String, i64> = HashMap::new();
    let mut failure: Option<(i64, String)> = None;

    'services: for sid in &plan.ordered {
        let Some(spec0) = contract.services.iter().find(|s| &s.id == sid) else { continue };
        let mut spec = spec0.clone();
        if spec.kind == "postgres" {
            let data = format!("{}/{}/data", locations.project_data, short_name(sid));
            let _ = std::fs::create_dir_all(&data); ensure_mode(&data, 0o700);
            spec.artifact.path = data; // native: artifact.path carries the dedicated data dir for postgres
        }
        // Resolve dependency env outputs from already-started executions (publish-after-ready).
        for eb in spec.environment.iter_mut() {
            if eb.literal.is_none() && eb.secret.is_none() {
                if let (Some(dep), Some(out)) = (eb.dependency.clone(), eb.output.clone()) {
                    let val = match out.as_str() {
                        "host" => Some("127.0.0.1".to_string()),
                        "port" => ports.get(&dep).map(|p| p.to_string()),
                        "database" => Some("postgres".to_string()),
                        "user" => Some("qurm".to_string()),
                        _ => None,
                    };
                    if let Some(v) = val { eb.literal = Some(v); }
                }
            }
        }
        // Hand the owner-only auth file path to dependents of a postgres service.
        {
            let pg_deps: Vec<String> = spec.environment.iter().filter_map(|eb| eb.dependency.clone()).filter(|d| contract.services.iter().any(|sp| &sp.id == d && sp.kind == "postgres")).collect();
            for dep in pg_deps {
                if !spec.environment.iter().any(|eb| eb.name == "QURM_DB_AUTH_FILE") {
                    let auth = format!("{}/{}/.qurm-auth.json", locations.project_data, short_name(&dep));
                    spec.environment.push(EnvBinding { name: "QURM_DB_AUTH_FILE".into(), literal: Some(auth), dependency: None, output: None, secret: None });
                }
            }
        }
        let art = plan.artifacts.iter().find(|a| &a.service == sid).cloned()
            .unwrap_or(PlannedArtifact { service: sid.clone(), revision: String::new(), path: spec.artifact.path.clone(), digest: String::new(), version: String::new(), verification_conditions: vec![] });
        let instance = format!("{}#0", sid);
        let exec_id = new_id("exec");
        let exec = Execution { id: exec_id.clone(), run: run_id.clone(), instance: instance.clone(), revision: art.revision.clone(), node: node_id.clone(), phase: "starting".into(), port: None, measured_artifact: None, termination: None };
        let actx = |target: Option<String>| ActuationContext { committed: committed.clone(), lock: guard.lock.clone(), target, generation, artifact: art.clone(), resources: vec![], assumptions: base_ctx.assumptions.clone() };

        let mut evidence: Vec<Evidence> = Vec::new();
        // prepare_storage (postgres only)
        if spec.kind == "postgres" {
            let op = Operation { id: new_id("op"), run: run_id.clone(), generation, kind: "initialize".into(), instance: instance.clone(), execution: Some(exec_id.clone()), revision: art.revision.clone(), resources: vec![] };
            let att = Attempt { id: new_id("att"), operation: op.id.clone(), execution: Some(exec_id.clone()), ordinal: 1, result: "unissued".into() };
            let (permit, irep) = journal::record_intent(&committed, &op, &att, &actx(Some(exec_id.clone())), &db_path);
            let Some(permit) = permit else { failure = Some((5, format!("intent record failed: {}", irep.result))); break 'services };
            let (eff, ev) = agent.prepare_storage(&permit, &spec);
            if !ev.kind.is_empty() { evidence.push(ev.clone()); }
            let mut eff_p = eff.clone();
            let mut ev_p = ev.clone();
            if ev_p.kind.is_empty() { let _ = &mut eff_p; } else {
                if eff_p.observations.is_empty() {
                    eff_p.observations = vec![Observation { id: None, execution: Some(exec.id.clone()), attribute: "storage".into(), value: Some(eff.reason.clone()), error: None, source: "reconciler".into(), method: "prepare_storage".into(), acquired: now_ts(), sequence: None, scope: exec.id.clone(), clock_epoch: "boot".into() }];
                }
                let mut evs_p = vec![ev_p.clone()];
                link_evidence(&mut eff_p.observations, &mut evs_p);
                ev_p = evs_p.into_iter().next().unwrap();
            }
            let ev_slice: &[Evidence] = if ev_p.kind.is_empty() { &[] } else { std::slice::from_ref(&ev_p) };
            let (view2, rrep) = journal::record_result(&eff_p, ev_slice, None, None, None, Some(&exec), None, &db_path);
            let _ = view2;
            if rrep.exit_code != 0 && eff.result != "effect" && eff.result != "no_effect" {
                failure = Some((5, format!("storage: {}", eff.reason))); break 'services;
            }
            if eff.result == "unknown" { failure = Some((5, format!("storage: {}", eff.reason))); break 'services; }
        }

        // Pre-action artifact recheck against the real file; a changed artifact
        // invalidates the plan and this spawn must not proceed (REQ-05/A12).
        if !art.digest.is_empty() {
            let digest_spec = if spec.kind == "postgres" {
                // spec.artifact.path is the data dir here; digest the binary instead.
                let mut sp = spec.clone();
                if let Some(paths) = std::env::var_os("PATH") {
                    if let Some(cand) = std::env::split_paths(&paths).map(|d| d.join("postgres")).find(|c| c.exists()) {
                        sp.artifact.path = cand.to_string_lossy().to_string();
                    }
                }
                sp
            } else { spec.clone() };
            match crate::compiler::artifact_file_digest(&digest_spec, config_root) {
                Some(now_digest) if now_digest == art.digest => {}
                _ => {
                    failure = Some((3, format!("artifact for {} changed or unreadable since plan; replan required, not spawned", short_name(sid))));
                    break 'services;
                }
            }
        }
        // Publish-before-spawn recheck: every already-started dependency must
        // still be Ready immediately before a dependent is spawned (REQ-17/A35).
        {
            let mut stale: Option<String> = None;
            for st in started.iter() {
                if !agent.check_ready(&st.exec, &st.spec, &st.evidence).healthy { stale = Some(st.exec.id.clone()); break; }
            }
            if let Some(id) = stale { failure = Some((5, format!("dependency {} no longer ready at publish; dependent not spawned", id))); break 'services; }
        }
        // spawn, with auto-port collision retries (same OperationId, new Attempt/Execution).
        let op = Operation { id: new_id("op"), run: run_id.clone(), generation, kind: "spawn".into(), instance: instance.clone(), execution: Some(exec_id.clone()), revision: art.revision.clone(), resources: vec![] };
        let mut exec_cur = exec.clone();
        let mut spawned = false;
        let mut spawn_attempt_id = String::new();
        let mut record_failed = false;
        let mut last_reason = String::new();
        for try_no in 1..=3_i64 {
            if try_no > 1 {
                exec_cur = Execution { id: new_id("exec"), run: run_id.clone(), instance: instance.clone(), revision: art.revision.clone(), node: node_id.clone(), phase: "starting".into(), port: None, measured_artifact: None, termination: None };
            }
            let att = Attempt { id: new_id("att"), operation: op.id.clone(), execution: Some(exec_cur.id.clone()), ordinal: try_no, result: "unissued".into() };
            let att_id = att.id.clone();
            let (permit, irep) = journal::record_intent(&committed, &op, &att, &actx(Some(exec_cur.id.clone())), &db_path);
            let Some(permit) = permit else { last_reason = format!("intent: {}", irep.result); break };
            if STOP_REQUESTED.load(Ordering::SeqCst) { last_reason = "cancelled_before_spawn".into(); break; }
            let (eff, obs, ev) = agent.spawn_native(&permit, &spec, &actx(Some(exec_cur.id.clone())));
            let port: Option<i64> = obs.value.as_deref().and_then(|v| v.parse().ok()).filter(|_| obs.attribute == "port");
            if port.is_some() { exec_cur.port = port; }
            let mut evs: Vec<Evidence> = vec![];
            if !ev.kind.is_empty() { evs.push(ev.clone()); }
            // ChildHandle evidence only. EndpointBinding is NOT inferred from the
            // candidate port; native check_ready must prove it from the live
            // child (postmaster.pid / real connection) before Ready (REQ-17).
            if eff.result == "effect" {
                evs.push(Evidence { id: None, kind: "ChildHandle".into(), observation_id: obs.id.clone(), target: exec_cur.id.clone(), source: "native-registry".into(), acquired: now_ts(), scope: "in_process".into(), invalidation_conditions: vec!["supervisor_exited".into()] });
            }
            let mut eff_obs = if eff.observations.is_empty() { vec![obs.clone()] } else { eff.observations.clone() };
            if eff.result == "effect" {
                if let Some(pid) = agent.child_pid(&exec_cur.id) {
                    eff_obs.push(Observation { id: None, execution: Some(exec_cur.id.clone()), attribute: "pid".into(), value: Some(pid.to_string()), error: None, source: "coordinator".into(), method: "registry".into(), acquired: now_ts(), sequence: None, scope: exec_cur.id.clone(), clock_epoch: "boot".into() });
                }
                if let Some(ident) = agent.child_identity(&exec_cur.id) {
                    eff_obs.push(Observation { id: None, execution: Some(exec_cur.id.clone()), attribute: "identity_snapshot".into(), value: Some(ident.to_json_value()), error: None, source: "native".into(), method: "proc_pidinfo".into(), acquired: now_ts(), sequence: None, scope: exec_cur.id.clone(), clock_epoch: "boot".into() });
                }
            }
            if eff.result == "effect" {
                exec_cur.measured_artifact = Some(MeasuredArtifact { path: art.path.clone(), digest: art.digest.clone(), version: if art.version.is_empty() { None } else { Some(art.version.clone()) }, measured_at: now_ts(), evidence: vec![] });
            }
            let mut eff_obs_mut = eff_obs.clone();
            let mut evs_mut = evs.clone();
            link_evidence(&mut eff_obs_mut, &mut evs_mut);
            // Track the child BEFORE recording its spawn result, so a recording
            // failure still safe-stops it (REQ-15/16).
            {
                let mut pre_evidence = evidence.clone();
                if !ev.kind.is_empty() { pre_evidence.push(ev.clone()); }
                pre_evidence.extend(evs.iter().filter(|e| e.kind != "SpawnReceipt").cloned());
                pre_evidence.extend(evs.iter().filter(|e| e.kind == "SpawnReceipt").cloned());
                started.push(Started { spec: spec.clone(), exec: exec_cur.clone(), evidence: pre_evidence, port, spawn_attempt: att_id.clone() });
            }
            let (_v, rrep) = journal::record_result(&EffectResult { attempt: eff.attempt.clone(), result: eff.result.clone(), observations: eff_obs_mut, reason: eff.reason.clone() }, &evs_mut, None, None, None, Some(&exec_cur), None, &db_path);
            if eff.result != "effect" { last_reason = eff.reason.clone(); break; }
            if rrep.exit_code != 0 {
                // Result could not be recorded: do not proceed. The child is
                // tracked below and safe-stopped by the failure path.
                last_reason = format!("spawn result recording failed: {}", rrep.result);
                spawned = true; spawn_attempt_id = att_id.clone();
                record_failed = true;
                break;
            }
            if !ev.kind.is_empty() { evidence.push(ev); }
            evidence.extend(evs.iter().filter(|e| e.kind != "SpawnReceipt").cloned());
            started.last_mut().map(|st| st.evidence = evidence.clone());
            spawned = true; spawn_attempt_id = att_id.clone();
            // Early-exit grace: only a classified bind collision may retry
            // (same OperationId, new Attempt/Execution after exit is recorded).
            let grace = Instant::now();
            let mut early_exit = None;
            while grace.elapsed() < Duration::from_millis(800) {
                if let Some(status) = agent.child_exited(&exec_cur.id) { early_exit = Some(status); break; }
                std::thread::sleep(Duration::from_millis(50));
            }
            if let Some(status) = early_exit {
                started.pop();
                let tail = agent.stderr_tail(&exec_cur.id);
                let crep = record_child_exit(&exec_cur, &att_id, status, "exited_before_ready", &db_path);
                if crep.exit_code != 0 {
                    last_reason = "collision exit recording failed; retry deferred".into();
                    failure = Some((5, format!("spawn {}: {}", short_name(sid), last_reason)));
                    break;
                }
                last_reason = "child_exited_before_ready".into();
                if spec.kind == "postgres" && spec.lifecycle.auto_port && bind_collision(&tail) && try_no < 3 { spawned = false; continue; }
                failure = Some((5, format!("spawn {}: exited before ready (bind_collision={})", short_name(sid), bind_collision(&tail))));
                break;
            }
            break;
        }
        if failure.is_some() { break 'services; }
        if !spawned { failure = Some((5, format!("spawn {}: {}", short_name(sid), last_reason))); break 'services; }
        if record_failed { failure = Some((5, format!("spawn {}: {}", short_name(sid), last_reason))); break 'services; }
        let exec_id = exec_cur.id.clone();

        // Ready loop (monotonic deadline inside native via started Instant).
        let deadline = Duration::from_millis(if spec.readiness.timeout_ms > 0 { spec.readiness.timeout_ms as u64 } else { 5000 });
        let t0 = Instant::now();
        let mut ready = false;
        loop {
            if control_stop_requested(&listener, &run_id) || STOP_REQUESTED.load(Ordering::SeqCst) {
                last_reason = "stop_requested_during_startup".into(); break;
            }
            if let Some((code, sig)) = agent.child_exited(&exec_id) {
                last_reason = format!("exited_before_ready code={:?} signal={:?}", code, sig);
                break;
            }
            let chk = agent.check_ready(&exec_cur, &spec, &evidence);
            if chk.healthy { ready = true; break; }
            if t0.elapsed() >= deadline { last_reason = format!("ready_timeout: {}", chk.reason); break; }
            std::thread::sleep(Duration::from_millis(100));
        }
        if !ready { failure = Some((5, format!("ready {}: {}", short_name(sid), last_reason))); break 'services; }
        let mut exec_ready = exec_cur.clone(); exec_ready.phase = "ready".into();
        let ready_event = lifecycle_event(&run_id, &exec_ready, "starting", "ready", "ready");
        let (_rv, rrep2) = journal::record_result(&EffectResult { attempt: spawn_attempt_id.clone(), result: "effect".into(), observations: vec![Observation { id: None, execution: Some(exec_ready.id.clone()), attribute: "ready".into(), value: Some("true".into()), error: None, source: "reconciler".into(), method: "check_ready".into(), acquired: now_ts(), sequence: None, scope: exec_ready.id.clone(), clock_epoch: "boot".into() }], reason: "ready".into() }, &[], None, None, Some(&ready_event), Some(&exec_ready), None, &db_path);
        if rrep2.exit_code != 0 {
            failure = Some((5, format!("ready recording failed for {}: {}", short_name(sid), rrep2.result)));
            break 'services;
        }
        if let Some(p) = exec_ready.port { ports.insert(sid.clone(), p); }
        if let Some(last) = started.last_mut() { if last.exec.id == exec_ready.id { last.exec = exec_ready.clone(); last.evidence = evidence.clone(); } }
        // Auth-file handoff for dependents (owner-only; never argv/log/result).
        if spec.kind == "postgres" {
            let data = std::path::Path::new(&spec.artifact.path);
            if let (Some(parent), Ok(secret_raw)) = (data.parent(), std::fs::read_to_string(data.join("../.qurm-secret"))) {
                let auth_path: std::path::PathBuf = parent.join(".qurm-auth.json");
                if let Ok(sec) = serde_json::from_str::<serde_json::Value>(&secret_raw) {
                    let doc = serde_json::json!({"host":"127.0.0.1","port":exec_ready.port,"database":sec.get("database").cloned().unwrap_or(serde_json::json!("postgres")),"user":sec.get("user").cloned().unwrap_or(serde_json::json!("qurm")),"auth_file":auth_path.with_file_name(".qurm-pgpass").to_string_lossy()});
                    let _ = std::fs::write(&auth_path, doc.to_string());
                    ensure_mode(&auth_path.to_string_lossy(), 0o600);
                }
            }
        }
        let _ = &plan_id;
    }

    let failure_cause = failure.as_ref().map(|f| f.1.clone()).unwrap_or_default();
    if let Some((code, reason)) = failure {
        let stop_report = stop_all(&mut agent, &committed, &started, &db_path, &run_id, generation, &guard.lock, true, &failure_cause);
        let mut diags = vec![diag("run_failed", &reason)];
        diags.extend(stop_report.diagnostics.clone());
        let mut r = report(Some(project), "failed", if stop_report.exit_code == 6 { 6 } else { code }, diags);
        r.history = Some(journal::read_history(cmd, &db_path)); return r;
    }

    // Supervise: poll children, control socket, signals.
    let mut stop_reason = "supervisor_stop".to_string();
    'supervise: loop {
        if STOP_REQUESTED.load(Ordering::SeqCst) { stop_reason = "ctrl_c".into(); break; }
        if control_stop_requested(&listener, &run_id) { stop_reason = "down_request".into(); break 'supervise; }
        for st in &started {
            // child_exited needs &mut agent; peek via a cloned id list
            let _ = &st.exec.id;
        }
        let ids: Vec<String> = started.iter().map(|s| s.exec.id.clone()).collect();
        for id in ids {
            if agent.child_exited(&id).is_some() { stop_reason = format!("child_exited:{}", id); break 'supervise; }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let stop_report = stop_all(&mut agent, &committed, &started, &db_path, &run_id, generation, &guard.lock, stop_reason.starts_with("child_exited"), &stop_reason.clone());
    let unexpected = stop_reason.starts_with("child_exited");
    let (result, code) = match (stop_report.exit_code, unexpected) {
        (0, true) => ("failed", 5),
        (0, false) => ("stopped", 0),
        (code, _) => ("stop_unconfirmed", code),
    };
    let mut r = report(Some(project), result, code, stop_report.diagnostics.clone());
    if unexpected { r.diagnostics.push(diag("run_failed", &stop_reason)); }
    if stop_report.exit_code != 0 { r.diagnostics.push(diag("stop_unconfirmed", &stop_reason)); }
    r.history = Some(journal::read_history(cmd, &db_path));
    r
}

fn stop_all(agent: &mut NativeAgent, committed: &CommittedRun, started: &[Started], db_path: &str, run_id: &str, generation: i64, lock: &ProjectLock, failed: bool, cause: &str) -> Report {
    // Durable stop goal first; on failure, emergency path with in-memory goal.
    let stop_desired = Desired { run: run_id.into(), generation: generation + 1, target: "stopped".into(), targets: vec![], cause: format!("{}:{}", if failed { "failure_safe_stop" } else { "down" }, cause) };
    let stop_decision = Decision { id: None, target: run_id.into(), generation: Some(generation + 1), plan: Some(committed.plan.clone()), operation: None, observations: vec![], policy: "local-safe-stop/v1".into(), verdict: "adopt".into(), reason: format!("stop requested: {}", cause), recorded_at: Some(now_ts()) };
    let (stop_committed, srep) = journal::commit_stop_goal(committed, &stop_desired, &stop_decision, db_path);
    let durable = stop_committed.is_some();
    let committed_cur = stop_committed.clone().unwrap_or_else(|| committed.clone());
    let mut diags: Vec<Diagnostic> = vec![];
    if !durable { diags.push(diag("persistence_failed", &format!("stop goal not committed: {}", srep.result))); }
    let mut worst = 0i64;
    // reverse dependency order
    for st in started.iter().rev() {
        if let Some(status) = agent.child_exited(&st.exec.id) {
            let recorded = record_child_exit(&st.exec, &st.spawn_attempt, status, "unexpected_child_exit", db_path);
            if recorded.exit_code != 0 {
                worst = 6;
                diags.extend(recorded.diagnostics);
            }
            continue;
        }
        let chk = agent.check_ready(&st.exec, &st.spec, &st.evidence);
        let binding = chk.claims.iter().find(|c| c.kind == "ownership").cloned()
            .unwrap_or(Claim { kind: "ownership".into(), execution: st.exec.id.clone(), subject: String::new(), verdict: "unknown".into(), evidence: vec![], assumptions: vec![], assessed_at: now_ts() });
        let target = LiveStopTarget { execution: st.exec.id.clone(), run: run_id.into(), handle_key: st.exec.id.clone(), operation_binding: binding };
        let (eff, _obs, exit) = if durable {
            let op = Operation { id: new_id("op"), run: run_id.into(), generation: generation + 1, kind: "stop".into(), instance: st.exec.instance.clone(), execution: Some(st.exec.id.clone()), revision: st.exec.revision.clone(), resources: vec![] };
            let att = Attempt { id: new_id("att"), operation: op.id.clone(), execution: Some(st.exec.id.clone()), ordinal: 1, result: "unissued".into() };
            let actx = ActuationContext { committed: committed_cur.clone(), lock: lock.clone(), target: Some(st.exec.id.clone()), generation: committed_cur.generation, artifact: PlannedArtifact { service: st.spec.id.clone(), revision: st.exec.revision.clone(), path: st.spec.artifact.path.clone(), digest: String::new(), version: String::new(), verification_conditions: vec![] }, resources: vec![], assumptions: vec![] };
            let actx2 = actx.clone();
            let (permit, _irep) = journal::record_intent(&committed_cur, &Operation { generation: committed_cur.generation, ..op.clone() }, &att, &actx2, db_path);
            match permit {
                Some(p) => { let (e, o) = agent.stop_native(&target, &chk, &p); let ec = if e.result == "effect" { 0 } else { 6 }; (e, o, ec) }
                None => {
                    let emerg = EmergencyStop { target: target.clone(), stop_goal: stop_desired.clone(), persistence_error: "intent record failed".into() };
                    let (e, o, r) = agent.stop_native_emergency(&emerg, &chk); diags.extend(r.diagnostics.clone()); worst = 6; (e, o, r.exit_code)
                }
            }
        } else {
            let emerg = EmergencyStop { target: target.clone(), stop_goal: stop_desired.clone(), persistence_error: "commit_stop_goal failed".into() };
            let (e, o, r) = agent.stop_native_emergency(&emerg, &chk); diags.extend(r.diagnostics.clone()); worst = 6; diags.push(diag("persistence_failed", "stop performed via emergency path; outcome not recorded, not a full success")); (e, o, r.exit_code)
        };
        if exit != 0 { worst = 6; diags.push(diag("stop_unconfirmed", &format!("{}: {}", st.exec.id, eff.reason))); }
        let mut ex = st.exec.clone(); ex.phase = if exit == 0 { "stopped".into() } else { "stopping".into() };
        if exit == 0 { ex.termination = Some(Termination { reason_code: "stopped".into(), recorded_at: now_ts(), exit_code: None, signal: None, observations: vec![] }); }
        if exit == 0 && !eff.attempt.is_empty() {
            if let Some(status) = agent.child_exited(&st.exec.id) {
                let recorded = record_child_exit(&st.exec, &eff.attempt, status, "stopped", db_path);
                if recorded.exit_code != 0 {
                    worst = 6;
                    diags.extend(recorded.diagnostics);
                }
                continue;
            }
            worst = 6;
            diags.push(diag("stop_unconfirmed", "child exit status could not be recorded"));
            ex.phase = "stopping".into();
            ex.termination = None;
        }
        if !eff.attempt.is_empty() {
            let ev = lifecycle_event(run_id, &ex, &st.exec.phase.clone(), &ex.phase.clone(), if exit == 0 { "stopped" } else { "stop_unconfirmed" });
            let (_sv, srep2) = journal::record_result(&eff, &[], None, None, Some(&ev), Some(&ex), None, db_path);
            if srep2.exit_code != 0 { worst = 6; diags.push(diag("persistence_failed", &format!("stop result recording failed for {}: {}", ex.id, srep2.result))); }
        }
    }
    let _ = lock;
    report(None, if worst == 0 { "stopped" } else { "stop_unconfirmed" }, worst, diags)
}

/// `down`: ask the live supervisor (RunId checked); idempotent when already stopped.
pub fn request_down(cmd: &Command, locations: &StorageLocations) -> Report {
    let view = journal::read_history(cmd, &locations.state_db);
    if view.store_state != "available" && view.store_state != "unrecorded" {
        let mut r = report(None, "stop_unconfirmed", 6, vec![diag("store_unreadable", &format!("store_state={} prevents confirming stop", view.store_state))]);
        r.history = Some(view); return r;
    }
    let project = view.run.as_ref().map(|r| r.project.clone());
    let halted = match &view.desired { None => true, Some(d) => d.target == "stopped" };
    if halted {
        // No recorded running run: down on stopped is success (idempotent).
        if view.run.is_none() || halted {
            let still = view.executions.iter().any(|e| matches!(e.phase.as_str(), "starting" | "ready" | "stopping" | "unknown"));
            if !still { let mut r = report(project, "stopped", 0, vec![]); r.history = Some(view); return r; }
        }
    }
    let Some(run) = view.run.clone() else { let mut r = report(project, "stopped", 0, vec![]); r.history = Some(view); return r };
    let ep = run.control_endpoint.clone();
    let timeout = Duration::from_secs(20 + 16 * view.executions.len() as u64);
    match UnixStream::connect(&ep) {
        Ok(mut stream) => {
            let _ = stream.write_all(format!("STOP {}\n", run.id).as_bytes());
            let _ = stream.set_read_timeout(Some(timeout));
            let mut buf = [0u8; 256]; let _ = stream.read(&mut buf);
            let resp = String::from_utf8_lossy(&buf).to_string();
            if !resp.contains("STOPPING") {
                let mut r = report(project, "stop_unconfirmed", 6, vec![diag("stop_refused", &format!("supervisor did not accept stop for this run (resp={:?})", resp.trim()))]);
                r.history = Some(journal::read_history(cmd, &locations.state_db)); return r;
            }
            // Supervisor performs the stop sequence then exits; confirm via store.
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let v2 = journal::read_history(cmd, &locations.state_db);
                if v2.run.as_ref().map(|r| r.id.as_str()) != Some(run.id.as_str()) { break; }
                if v2.desired.as_ref().map(|d| d.target.as_str()) == Some("stopped")
                    && !v2.executions.iter().any(|e| matches!(e.phase.as_str(), "starting" | "ready" | "stopping" | "unknown")) {
                    let mut r = report(project, "stopped", 0, vec![]); r.history = Some(v2); return r;
                }
                if Instant::now() >= deadline { break; }
                std::thread::sleep(Duration::from_millis(200));
            }
            let mut diags = vec![diag("stop_unconfirmed", "supervisor did not confirm stop completion")];
            diags.push(diag("check_inspect", "run qurm inspect to see recorded state"));
            let mut r = report(project, "stop_unconfirmed", 6, diags); r.history = Some(journal::read_history(cmd, &locations.state_db)); r
        }
        Err(e) => {
            // Supervisor gone: observe only. Never adopt/stop unknown-owned entities (REQ-12).
            let mut diags = vec![diag("supervisor_unreachable", &format!("control endpoint unreachable ({}); ownership unknown, no action taken", e))];
            diags.push(diag("recovery_deferred", "previous execution termination unconfirmed; see inspect"));
            let mut r = report(project, "stop_unconfirmed", 6, diags); r.history = Some(view); r
        }
    }
}
