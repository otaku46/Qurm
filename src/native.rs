//! Slice C: Native Agent — local OS actuation and inspection.
//!
//! Owns direct child-process creation, PostgreSQL cluster storage preparation,
//! readiness checks, and normal/emergency stop. No shell is used for spawning
//! or signals. Secrets never appear in argv, diagnostics, Evidence, or Observation.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::types::*;

const DEFAULT_STOP_DEADLINE: Duration = Duration::from_secs(15);
const STOP_POLL_INTERVAL: Duration = Duration::from_millis(50);
const READY_DEFAULT_TIMEOUT_MS: i64 = 5_000;
const STDERR_TAIL_MAX: usize = 4096;

/// In-process registry of children spawned by this NativeAgent.
///
/// The map key is always the `ExecutionId`. A `handle_key` string alone carries
/// no authority: stop paths look up the concrete `Child` in this registry and
/// act only on `Child::id()` of that entry.
pub struct NativeAgent {
    children: HashMap<ExecutionId, Child>,
    ports: HashMap<ExecutionId, i64>,
    started: HashMap<ExecutionId, Instant>,
    socket_dirs: HashMap<ExecutionId, PathBuf>,
    stderr_tails: Arc<Mutex<HashMap<ExecutionId, Vec<u8>>>>,
    stop_deadline: Duration,
}

impl Default for NativeAgent {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeAgent {
    pub fn new() -> Self {
        Self {
            children: HashMap::new(),
            ports: HashMap::new(),
            started: HashMap::new(),
            socket_dirs: HashMap::new(),
            stderr_tails: Arc::new(Mutex::new(HashMap::new())),
            stop_deadline: DEFAULT_STOP_DEADLINE,
        }
    }

    #[cfg(test)]
    fn set_stop_deadline(&mut self, d: Duration) {
        self.stop_deadline = d;
    }

    /// REQ-QURM-04/05, A12. Read-only preflight. The only executed trusted tool
    /// is `postgres --version`; process artifacts are hashed, never executed.
    pub fn preflight_native(&self, contract: &Contract, ctx: &PlanContext) -> (PlanContext, Report) {
        let mut out = ctx.clone();
        out.os = std::env::consts::OS.to_string();
        out.arch = std::env::consts::ARCH.to_string();

        let mut diagnostics: Vec<Diagnostic> = Vec::new();

        for spec in &contract.services {
            match spec.kind.as_str() {
                "postgres" => {
                    preflight_postgres(spec, &mut out.observations, &mut diagnostics);
                }
                "process" => {
                    preflight_process_artifact(spec, &mut out.observations, &mut diagnostics);
                }
                _ => {
                    // Unknown kind is not silently ignored; planner/integrator
                    // decides admissibility, but leave a diagnostic here.
                    diagnostics.push(Diagnostic {
                        code: "unsupported_service_kind".into(),
                        severity: "error".into(),
                        message: format!("unsupported service kind '{}'", spec.kind),
                        subject: Some(spec.id.clone()),
                    });
                }
            }
        }

        let has_error = diagnostics.iter().any(|d| d.severity == "error");
        let report = Report {
            schema_version: 1,
            project: Some(contract.project.clone()),
            result: if has_error { "error" } else { "ok" }.into(),
            diagnostic_codes: diagnostics.iter().map(|d| d.code.clone()).collect(),
            exit_code: 0,
            history: None,
            current: None,
            recovery_blockers: None,
            diagnostics,
        };
        (out, report)
    }

    /// REQ-QURM-08, A05/A10/A11. Initializes only an absent/empty data dir.
    pub fn prepare_storage(&mut self, permit: &ActionPermit, spec: &ServiceSpec) -> (EffectResult, Evidence) {
        let target = permit
            .execution
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| spec.id.clone());
        let attempt = permit.attempt.clone();

        if spec.kind != "postgres" {
            let (effect, _) = prepare_outcome(
                attempt,
                &target,
                spec,
                permit.execution.as_ref(),
                "no_effect",
                "not_storage_service",
                "not_applicable",
                false,
            );
            return (effect, neutral_evidence(target, "prepare_storage"));
        }

        let data = PathBuf::from(&spec.artifact.path);
        if spec.artifact.path.trim().is_empty() {
            let (effect, _) = prepare_outcome(
                attempt,
                &target,
                spec,
                permit.execution.as_ref(),
                "no_effect",
                "missing_storage_path",
                "failed",
                true,
            );
            return (effect, neutral_evidence(target, "prepare_storage"));
        }

        let parent = parent_dir(&data);
        let pg_version_path = data.join("PG_VERSION");
        let expected_major = expected_pg_major(spec);

        // Existing storage: inspect only, never re-initialize or delete.
        if pg_version_path.exists() {
            let actual_major = read_pg_major(&data);
            let system_id_recorded = read_recorded_system_id(&data).is_ok();
            let (result, reason) = match (&expected_major, &actual_major) {
                (Some(exp), Some(act)) if exp == act => {
                    if system_id_recorded {
                        ("no_effect", "already_initialized")
                    } else {
                        ("unknown", "system_id_unrecorded")
                    }
                }
                (Some(_), Some(_)) => ("unknown", "major_mismatch"),
                (Some(_), None) => ("unknown", "pg_version_unreadable"),
                (None, _) => ("unknown", "expected_major_unknown"),
            };
            let success = result == "no_effect";
            let (effect, _) = prepare_outcome(
                attempt,
                &target,
                spec,
                permit.execution.as_ref(),
                result,
                reason,
                if success { "already_initialized" } else { "failed" },
                !success,
            );
            let evidence = if success {
                storage_identity_evidence(target, spec)
            } else {
                neutral_evidence(target, "prepare_storage")
            };
            return (effect, evidence);
        }

        // Directory exists and is non-empty without PG_VERSION: interrupted init.
        let exists = data.exists();
        if exists && !data.is_dir() {
            let (effect, _) = prepare_outcome(
                attempt,
                &target,
                spec,
                permit.execution.as_ref(),
                "no_effect",
                "storage_path_not_directory",
                "failed",
                true,
            );
            return (effect, neutral_evidence(target, "prepare_storage"));
        }
        let empty = if !exists {
            true
        } else {
            match fs::read_dir(&data) {
                Ok(mut it) => it.next().is_none(),
                Err(_) => {
                    let (effect, _) = prepare_outcome(
                        attempt,
                        &target,
                        spec,
                        permit.execution.as_ref(),
                        "unknown",
                        "storage_unreadable",
                        "failed",
                        true,
                    );
                    return (effect, neutral_evidence(target, "prepare_storage"));
                }
            }
        };
        if !empty {
            let (effect, _) = prepare_outcome(
                attempt,
                &target,
                spec,
                permit.execution.as_ref(),
                "unknown",
                "init_incomplete",
                "failed",
                true,
            );
            return (effect, neutral_evidence(target, "prepare_storage"));
        }

        // Fresh initialization path.
        let password = match generate_password_hex() {
            Ok(p) => p,
            Err(_) => {
                let (effect, _) = prepare_outcome(
                    attempt,
                    &target,
                    spec,
                    permit.execution.as_ref(),
                    "no_effect",
                    "random_unavailable",
                    "failed",
                    true,
                );
                return (effect, neutral_evidence(target, "prepare_storage"));
            }
        };

        if let Err(_) = ensure_private_dir(&data) {
            let (effect, _) = prepare_outcome(
                attempt,
                &target,
                spec,
                permit.execution.as_ref(),
                "no_effect",
                "storage_dir_failed",
                "failed",
                true,
            );
            return (effect, neutral_evidence(target, "prepare_storage"));
        }

        let pwfile = parent.join(".qurm-pwfile");
        if write_private_file(&pwfile, password.as_bytes()).is_err() {
            let (effect, _) = prepare_outcome(
                attempt,
                &target,
                spec,
                permit.execution.as_ref(),
                "no_effect",
                "pwfile_write_failed",
                "failed",
                true,
            );
            return (effect, neutral_evidence(target, "prepare_storage"));
        }

        let initdb = match find_in_path("initdb") {
            Some(p) => p,
            None => {
                let _ = fs::remove_file(&pwfile);
                let (effect, _) = prepare_outcome(
                    attempt,
                    &target,
                    spec,
                    permit.execution.as_ref(),
                    "no_effect",
                    "initdb_not_found",
                    "failed",
                    true,
                );
                return (effect, neutral_evidence(target, "prepare_storage"));
            }
        };

        let init_output = Command::new(&initdb)
            .arg("-D")
            .arg(&data)
            .arg("-U")
            .arg("qurm")
            .arg("-A")
            .arg("scram-sha-256")
            .arg("--pwfile")
            .arg(&pwfile)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output();
        // The pwfile is a transient carrier; remove it in every outcome.
        let _ = fs::remove_file(&pwfile);

        match init_output {
            Err(e) => {
                let reason = format!("initdb_spawn_failed: {}", e);
                let (effect, _) = prepare_outcome(
                    attempt,
                    &target,
                    spec,
                    permit.execution.as_ref(),
                    "no_effect",
                    &reason,
                    "failed",
                    true,
                );
                return (effect, neutral_evidence(target, "prepare_storage"));
            }
            Ok(output) if !output.status.success() => {
                let reason = format!(
                    "initdb_failed: {}",
                    output
                        .status
                        .code()
                        .map(|c| format!("exit {}", c))
                        .unwrap_or_else(|| "signal".to_string())
                );
                let (effect, _) = prepare_outcome(
                    attempt,
                    &target,
                    spec,
                    permit.execution.as_ref(),
                    "unknown",
                    &reason,
                    "failed",
                    true,
                );
                return (effect, neutral_evidence(target, "prepare_storage"));
            }
            Ok(_) => {}
        }

        // Verify the initialized cluster version before writing the secret.
        let actual_major = read_pg_major(&data);
        if actual_major.is_none() {
            let (effect, _) = prepare_outcome(
                attempt,
                &target,
                spec,
                permit.execution.as_ref(),
                "unknown",
                "init_incomplete",
                "failed",
                true,
            );
            return (effect, neutral_evidence(target, "prepare_storage"));
        }
        match &expected_major {
            Some(exp) if actual_major.as_deref() != Some(exp.as_str()) => {
                let (effect, _) = prepare_outcome(
                    attempt,
                    &target,
                    spec,
                    permit.execution.as_ref(),
                    "unknown",
                    "major_mismatch",
                    "failed",
                    true,
                );
                return (effect, neutral_evidence(target, "prepare_storage"));
            }
            None => {
                let (effect, _) = prepare_outcome(
                    attempt,
                    &target,
                    spec,
                    permit.execution.as_ref(),
                    "unknown",
                    "expected_major_unknown",
                    "failed",
                    true,
                );
                return (effect, neutral_evidence(target, "prepare_storage"));
            }
            _ => {}
        }

        let secret = SecretFile {
            database: "postgres".into(),
            user: "qurm".into(),
            password,
        };
        let secret_bytes = match serde_json::to_vec(&secret) {
            Ok(b) => b,
            Err(_) => {
                let (effect, _) = prepare_outcome(
                    attempt,
                    &target,
                    spec,
                    permit.execution.as_ref(),
                    "unknown",
                    "secret_encode_failed",
                    "failed",
                    true,
                );
                return (effect, neutral_evidence(target, "prepare_storage"));
            }
        };
        let secret_path = parent.join(".qurm-secret");
        if write_private_file(&secret_path, &secret_bytes).is_err() {
            let (effect, _) = prepare_outcome(
                attempt,
                &target,
                spec,
                permit.execution.as_ref(),
                "unknown",
                "secret_write_failed",
                "failed",
                true,
            );
            return (effect, neutral_evidence(target, "prepare_storage"));
        }

        // Best-effort capture of the cluster system identifier from pg_control.
        // If the tool is absent the file stays absent and check_ready refuses
        // Ready honestly (never invents an expected identifier).
        save_expected_system_id(&data, &initdb);

        let (effect, _) = prepare_outcome(
            attempt,
            &target,
            spec,
            permit.execution.as_ref(),
            "effect",
            "initialized",
            "initialized",
            false,
        );
        (effect, storage_identity_evidence(target, spec))
    }

    /// REQ-QURM-07/09/10, A04/A07/A13. Spawns a direct foreground child.
    pub fn spawn_native(
        &mut self,
        permit: &ActionPermit,
        spec: &ServiceSpec,
        ctx: &ActuationContext,
    ) -> (EffectResult, Observation, Evidence) {
        let exec_hint = permit
            .execution
            .clone()
            .or_else(|| ctx.target.clone())
            .filter(|s| !s.is_empty());

        // Pre-action consistency checks: any mismatch is no effect.
        if permit.expected.lock.live_guard.trim().is_empty()
            || ctx.lock.live_guard.trim().is_empty()
        {
            return spawn_refusal(spec, permit, exec_hint.as_deref(), "lock_not_held");
        }
        if permit.generation != ctx.generation
            || permit.expected.generation != ctx.generation
            || permit.expected.artifact.path != ctx.artifact.path
            || permit.expected.artifact.digest != ctx.artifact.digest
        {
            return spawn_refusal(spec, permit, exec_hint.as_deref(), "permit_mismatch");
        }

        let exec_id = match exec_hint {
            Some(id) => id,
            None => return spawn_refusal(spec, permit, None, "missing_execution"),
        };
        if self.children.contains_key(&exec_id) {
            return spawn_refusal(spec, permit, Some(&exec_id), "execution_already_spawned");
        }

        match spec.kind.as_str() {
            "postgres" => self.spawn_postgres(permit, spec, &exec_id),
            "process" => self.spawn_process(permit, spec, &exec_id),
            other => {
                let reason = format!("unsupported_service_kind: {}", other);
                spawn_refusal(spec, permit, Some(&exec_id), &reason)
            }
        }
    }

    /// REQ-QURM-09/17, B01-B06, A23/A24/A35.
    pub fn check_ready(
        &mut self,
        exec: &Execution,
        spec: &ServiceSpec,
        evidence: &[Evidence],
    ) -> CheckResult {
        let started = *self
            .started
            .entry(exec.id.clone())
            .or_insert_with(Instant::now);
        let timeout_ms = spec.readiness.timeout_ms;
        let deadline_expired = timeout_ms > 0
            && started.elapsed() >= Duration::from_millis(timeout_ms as u64);

        // Concrete registry handle polling is the only source of liveness.
        let (child_present, child_alive, child_exited, child_pid) =
            match self.children.get_mut(&exec.id) {
                None => (false, false, false, None),
                Some(child) => {
                    let pid = child.id() as i64;
                    match child.try_wait() {
                        Ok(None) => (true, true, false, Some(pid)),
                        Ok(Some(_)) => (true, false, true, Some(pid)),
                        Err(_) => (true, false, false, Some(pid)),
                    }
                }
            };

        if child_exited {
            self.release_socket_dir(&exec.id);
        }

        let spawn_receipts: Vec<&Evidence> = evidence
            .iter()
            .filter(|e| e.kind == "SpawnReceipt" && e.target == exec.id)
            .collect();
        let child_handles: Vec<&Evidence> = evidence
            .iter()
            .filter(|e| e.kind == "ChildHandle" && e.target == exec.id)
            .collect();
        let storage: Vec<&Evidence> = evidence
            .iter()
            .filter(|e| {
                e.kind == "StorageIdentity" && (e.target == exec.id || e.target == spec.id)
            })
            .collect();
        let endpoints: Vec<&Evidence> = evidence
            .iter()
            .filter(|e| e.kind == "EndpointBinding" && e.target == exec.id)
            .collect();

        let assessed_at = now_ts();
        let assumptions = if spec.lifecycle.trust.is_empty() {
            Vec::new()
        } else {
            vec![spec.lifecycle.trust.clone()]
        };
        let liveness_str = if child_alive {
            "alive"
        } else if child_exited {
            "exited"
        } else {
            "unknown"
        };
        let liveness_verdict = if child_alive {
            "confirmed"
        } else if child_exited {
            "refuted"
        } else {
            "unknown"
        };

        let mut claims: Vec<Claim> = Vec::new();

        if spec.kind == "postgres" {
            let identity_ok = !spawn_receipts.is_empty();
            let ownership_ok = identity_ok && child_present;
            let storage_present = !storage.is_empty();
            let spawn_port = self.ports.get(&exec.id).copied();
            let fixed_ok = match spec.lifecycle.port {
                Some(p) => spawn_port == Some(p),
                None => true,
            };
            let port_mismatch = match (spawn_port, exec.port) {
                (Some(sp), Some(ep)) => sp != ep,
                (Some(_), None) => false,
                (None, _) => true,
            } || !fixed_ok;
            let port_ok = child_present && spawn_port.is_some() && !port_mismatch;

            let mut protocol_match = false;
            let mut authenticated = false;
            let mut binding_verdict = "unknown";
            let mut postmaster_pid_ok = false;
            let mut tcp_connected = false;
            let mut listener_ok = false;
            let mut reason = String::new();

            if !identity_ok {
                reason = "spawn_receipt_missing".into();
            } else if !child_present {
                reason = "child_not_registered".into();
            } else if !child_alive {
                reason = if child_exited {
                    "child_exited".into()
                } else {
                    "liveness_unknown".into()
                };
            } else if !storage_present {
                reason = "storage_identity_missing".into();
            } else if !port_ok {
                reason = "endpoint_binding_mismatch".into();
            }

            let data = PathBuf::from(&spec.artifact.path);

            // (a) postmaster.pid must name exactly the registry child PID.
            if reason.is_empty() && !deadline_expired {
                match read_postmaster_pid(&data) {
                    PostmasterPid::Missing => reason = "postmaster_pid_missing".into(),
                    PostmasterPid::Unreadable => reason = "postmaster_pid_unreadable".into(),
                    PostmasterPid::Present(pid) => {
                        if Some(pid) != child_pid {
                            reason = "postmaster_pid_mismatch".into();
                        } else {
                            postmaster_pid_ok = true;
                        }
                    }
                }
            }

            // (b) actual TCP reachability on the loopback endpoint.
            if reason.is_empty() && !deadline_expired {
                let port = spawn_port.unwrap_or(0);
                let remaining_ms = if timeout_ms > 0 {
                    let elapsed = started.elapsed().as_millis() as i64;
                    (timeout_ms - elapsed).max(1) as u64
                } else {
                    READY_DEFAULT_TIMEOUT_MS as u64
                };
                match tcp_probe(port, Duration::from_millis(remaining_ms)) {
                    Ok(()) => tcp_connected = true,
                    Err(code) => reason = code.into(),
                }
            }

            // (c) the listening PID on the target TCP port must be the child.
            if reason.is_empty() && !deadline_expired {
                let port = spawn_port.unwrap_or(0);
                let expected_pid = child_pid.unwrap_or(-1);
                match check_port_listening_pid(port, expected_pid) {
                    Ok(()) => listener_ok = true,
                    Err(code) => reason = code.into(),
                }
            }

            // (d) B05 system_identifier match and (e) B06 authenticated SELECT 1
            // over the child's dedicated Unix socket AND the TCP endpoint.
            // psql authenticates via a 0600 PGPASSFILE, never PGPASSWORD.
            if reason.is_empty() && !deadline_expired {
                if let Some(psql) = find_in_path("psql") {
                    match read_secret(&data) {
                        Err(_) => reason = "secret_missing".into(),
                        Ok(secret) => {
                            let port = spawn_port.unwrap_or(0);
                            let sockets = self.socket_dirs.get(&exec.id);
                            match sockets.filter(|path| path.is_dir()) {
                                None => reason = "unix_socket_missing".into(),
                                Some(sockets) => {
                                    match write_pgpass(&data, sockets, port, &secret) {
                                        Err(_) => reason = "pgpass_write_failed".into(),
                                        Ok(pgpass_path) => match read_recorded_system_id(&data) {
                                            Err(code) => reason = code.into(),
                                            Ok(expected) => {
                                                let deadline =
                                                    remaining_timeout(started, timeout_ms);
                                                let unix_host =
                                                    sockets.to_string_lossy().to_string();
                                                let (u_proto, u_auth, u_reason) = psql_b05_b06(
                                                    &psql,
                                                    &unix_host,
                                                    port,
                                                    &secret,
                                                    &expected,
                                                    deadline,
                                                    &pgpass_path,
                                                    "unix_",
                                                );
                                                if !u_reason.is_empty() {
                                                    reason = u_reason;
                                                    protocol_match = u_proto;
                                                    authenticated = false;
                                                } else {
                                                    let (t_proto, t_auth, t_reason) = psql_b05_b06(
                                                        &psql,
                                                        "127.0.0.1",
                                                        port,
                                                        &secret,
                                                        &expected,
                                                        deadline,
                                                        &pgpass_path,
                                                        "",
                                                    );
                                                    protocol_match = u_proto && t_proto;
                                                    if !t_reason.is_empty() {
                                                        reason = t_reason;
                                                        authenticated = false;
                                                    } else {
                                                        authenticated = u_auth && t_auth;
                                                    }
                                                }
                                            }
                                        },
                                    }
                                }
                            }
                        }
                    }
                } else {
                    reason = "psql_missing".into();
                }
            }

            if port_mismatch
                || reason == "system_id_mismatch"
                || reason == "unix_system_id_mismatch"
            {
                binding_verdict = "refuted";
            } else if storage_present
                && port_ok
                && postmaster_pid_ok
                && listener_ok
                && tcp_connected
                && protocol_match
                && authenticated
                && reason.is_empty()
            {
                binding_verdict = "confirmed";
            }

            let mut healthy = reason.is_empty()
                && identity_ok
                && ownership_ok
                && child_alive
                && binding_verdict == "confirmed"
                && protocol_match
                && authenticated;

            let timed_out_now = timeout_ms > 0
                && started.elapsed() >= Duration::from_millis(timeout_ms as u64);
            if timed_out_now {
                healthy = false;
                reason = "ready_timeout".into();
            } else if healthy {
                reason = "ready".into();
            } else if reason.is_empty() {
                reason = "not_ready".into();
            }

            claims.push(Claim {
                kind: "identity".into(),
                execution: exec.id.clone(),
                subject: spec.id.clone(),
                verdict: if identity_ok { "confirmed" } else { "unknown" }.into(),
                evidence: evidence_ids(&spawn_receipts),
                assumptions: assumptions.clone(),
                assessed_at: assessed_at.clone(),
            });
            claims.push(Claim {
                kind: "ownership".into(),
                execution: exec.id.clone(),
                subject: spec.id.clone(),
                verdict: if ownership_ok { "confirmed" } else { "unknown" }.into(),
                evidence: merge_evidence_ids(&spawn_receipts, &child_handles),
                assumptions: assumptions.clone(),
                assessed_at: assessed_at.clone(),
            });
            claims.push(Claim {
                kind: "liveness".into(),
                execution: exec.id.clone(),
                subject: spec.id.clone(),
                verdict: liveness_verdict.into(),
                evidence: Vec::new(),
                assumptions: assumptions.clone(),
                assessed_at: assessed_at.clone(),
            });
            claims.push(Claim {
                kind: "binding".into(),
                execution: exec.id.clone(),
                subject: spec.id.clone(),
                verdict: binding_verdict.into(),
                evidence: merge_evidence_ids(&storage, &endpoints),
                assumptions,
                assessed_at,
            });

            let liveness = liveness_str.to_string();
            return CheckResult {
                execution: exec.id.clone(),
                claims,
                liveness,
                authenticated,
                protocol_match,
                healthy,
                reason,
            };
        }

        // Process/http/child readiness path.
        let identity_ok = !spawn_receipts.is_empty() || !child_handles.is_empty();
        let ownership_ok = identity_ok && child_present;
        let is_http = spec.readiness.kind == "http"
            || spec
                .readiness
                .target
                .as_deref()
                .map(|t| t.starts_with("http://"))
                .unwrap_or(false);

        let mut protocol_match = false;
        let mut http_reason = String::new();

        if is_http && !deadline_expired {
            match spec.readiness.target.as_deref() {
                None => http_reason = "http_target_missing".into(),
                Some(target) => {
                    let remaining_ms = if timeout_ms > 0 {
                        let elapsed = started.elapsed().as_millis() as i64;
                        (timeout_ms - elapsed).max(1) as u64
                    } else {
                        READY_DEFAULT_TIMEOUT_MS as u64
                    };
                    let expected_status = spec.readiness.expected_status.unwrap_or(200);
                    match http_check(target, expected_status, Duration::from_millis(remaining_ms))
                    {
                        Ok(_) => protocol_match = true,
                        Err(code) => http_reason = code.into(),
                    }
                }
            }
        }

        let mut reason = if !identity_ok {
            "spawn_receipt_missing".to_string()
        } else if !child_present {
            "child_not_registered".to_string()
        } else if !child_alive {
            if child_exited {
                "child_exited".to_string()
            } else {
                "liveness_unknown".to_string()
            }
        } else if !http_reason.is_empty() {
            http_reason
        } else {
            String::new()
        };

        let binding_verdict = if is_http {
            if !endpoints.is_empty() {
                if protocol_match {
                    "confirmed"
                } else if reason == "http_status_mismatch" {
                    "refuted"
                } else {
                    "unknown"
                }
            } else {
                "unknown"
            }
        } else if child_present && identity_ok && !endpoints.is_empty() {
            "confirmed"
        } else if child_present && identity_ok {
            "confirmed"
        } else {
            "unknown"
        };

        let mut healthy = identity_ok
            && ownership_ok
            && child_alive
            && reason.is_empty()
            && (!is_http || protocol_match);

        let timed_out_now =
            timeout_ms > 0 && started.elapsed() >= Duration::from_millis(timeout_ms as u64);
        if timed_out_now {
            healthy = false;
            reason = "ready_timeout".into();
        } else if healthy {
            reason = "ready".into();
        } else if reason.is_empty() {
            reason = "not_ready".into();
        }

        claims.push(Claim {
            kind: "identity".into(),
            execution: exec.id.clone(),
            subject: spec.id.clone(),
            verdict: if identity_ok { "confirmed" } else { "unknown" }.into(),
            evidence: merge_evidence_ids(&spawn_receipts, &child_handles),
            assumptions: assumptions.clone(),
            assessed_at: assessed_at.clone(),
        });
        claims.push(Claim {
            kind: "ownership".into(),
            execution: exec.id.clone(),
            subject: spec.id.clone(),
            verdict: if ownership_ok { "confirmed" } else { "unknown" }.into(),
            evidence: merge_evidence_ids(&spawn_receipts, &child_handles),
            assumptions: assumptions.clone(),
            assessed_at: assessed_at.clone(),
        });
        claims.push(Claim {
            kind: "liveness".into(),
            execution: exec.id.clone(),
            subject: spec.id.clone(),
            verdict: liveness_verdict.into(),
            evidence: Vec::new(),
            assumptions: assumptions.clone(),
            assessed_at: assessed_at.clone(),
        });
        claims.push(Claim {
            kind: "binding".into(),
            execution: exec.id.clone(),
            subject: spec.id.clone(),
            verdict: binding_verdict.into(),
            evidence: evidence_ids(&endpoints),
            assumptions,
            assessed_at,
        });

        CheckResult {
            execution: exec.id.clone(),
            claims,
            liveness: liveness_str.to_string(),
            authenticated: false,
            protocol_match,
            healthy,
            reason,
        }
    }

    /// REQ-QURM-11/16, A05/A16/A26. Normal stop (SIGTERM only, 15s deadline).
    pub fn stop_native(
        &mut self,
        target: &LiveStopTarget,
        check: &CheckResult,
        permit: &ActionPermit,
    ) -> (EffectResult, Observation) {
        if let Err(reason) = self.validate_stop_target(target, check) {
            return stop_refusal(target, permit.attempt.clone(), reason);
        }
        if let Err(reason) = validate_stop_permit(permit, target) {
            return stop_refusal(target, permit.attempt.clone(), reason);
        }
        self.perform_stop(target, permit.attempt.clone())
    }

    /// Record-failure emergency stop. No permit; report cites persistence_error
    /// and never claims persistence.
    pub fn stop_native_emergency(
        &mut self,
        emerg: &EmergencyStop,
        check: &CheckResult,
    ) -> (EffectResult, Observation, Report) {
        let target = &emerg.target;
        let mut diagnostics = vec![Diagnostic {
            code: "persistence_failed".into(),
            severity: "error".into(),
            message: format!("persistence_error: {}", emerg.persistence_error),
            subject: Some(target.execution.clone()),
        }];

        let goal_ok = emerg.stop_goal.target == "stopped"
            && (emerg.stop_goal.run.is_empty() || emerg.stop_goal.run == target.run);

        let (effect, obs) = if !goal_ok {
            diagnostics.push(Diagnostic {
                code: "stop_refused".into(),
                severity: "error".into(),
                message: "emergency stop goal is not stopped".into(),
                subject: Some(target.execution.clone()),
            });
            stop_refusal(target, String::new(), "stop_goal_mismatch")
        } else if let Err(reason) = self.validate_stop_target(target, check) {
            diagnostics.push(Diagnostic {
                code: "stop_refused".into(),
                severity: "error".into(),
                message: format!("emergency stop refused: {}", reason),
                subject: Some(target.execution.clone()),
            });
            stop_refusal(target, String::new(), reason)
        } else {
            let (effect, obs) = self.perform_stop(target, String::new());
            if effect.result == "unknown" || effect.result == "no_effect" {
                diagnostics.push(Diagnostic {
                    code: if effect.reason == "stop_unconfirmed" {
                        "stop_unconfirmed".into()
                    } else {
                        "stop_refused".into()
                    },
                    severity: "error".into(),
                    message: format!("emergency stop incomplete: {}", effect.reason),
                    subject: Some(target.execution.clone()),
                });
            }
            (effect, obs)
        };

        let stopped = effect.result == "effect" && obs.value.as_deref() == Some("exited");
        let (exit_code, result) = if stopped {
            (0, "stopped")
        } else if effect.result == "unknown" {
            (6, "stop_unconfirmed")
        } else {
            (6, "stop_refused")
        };

        let report = Report {
            schema_version: 1,
            project: None,
            result: result.into(),
            diagnostic_codes: diagnostics.iter().map(|d| d.code.clone()).collect(),
            exit_code,
            history: None,
            current: None,
            recovery_blockers: None,
            diagnostics,
        };
        (effect, obs, report)
    }

    pub fn child_pid(&self, execution: &ExecutionId) -> Option<i64> {
        self.children.get(execution).map(|c| c.id() as i64)
    }

    /// Identity snapshot of a registered child taken right after spawn.
    pub fn child_identity(&self, execution: &ExecutionId) -> Option<ProcIdentity> {
        self.child_pid(execution).and_then(|pid| proc_identity(pid).ok())
    }

    /// Last few KiB of captured postgres stderr (forwarded live to the
    /// supervisor's stderr as it arrives). Empty when none was captured.
    pub fn stderr_tail(&self, execution: &ExecutionId) -> String {
        match self.stderr_tails.lock() {
            Ok(map) => map
                .get(execution)
                .map(|bytes| String::from_utf8_lossy(bytes).to_string())
                .unwrap_or_default(),
            Err(_) => String::new(),
        }
    }

    /// Returns Some((exit_code, signal)) once the registry child has exited.
    /// None means still running, not registered, or wait failed.
    pub fn child_exited(&mut self, execution: &ExecutionId) -> Option<(Option<i64>, Option<i64>)> {
        let child = self.children.get_mut(execution)?;
        match child.try_wait() {
            Ok(Some(status)) => {
                self.release_socket_dir(execution);
                Some((status.code().map(i64::from), status.signal().map(i64::from)))
            }

            _ => None,
        }
    }

    fn release_socket_dir(&mut self, execution: &str) {
        if let Some(path) = self.socket_dirs.remove(execution) {
            let _ = fs::remove_dir(path);
        }
    }

    fn spawn_postgres(
        &mut self,
        permit: &ActionPermit,
        spec: &ServiceSpec,
        exec_id: &str,
    ) -> (EffectResult, Observation, Evidence) {
        let data = PathBuf::from(&spec.artifact.path);
        if spec.artifact.path.trim().is_empty() {
            return spawn_refusal(spec, permit, Some(exec_id), "missing_storage_path");
        }
        let actual_major = match read_pg_major(&data) {
            Some(m) => m,
            None => {
                if data.join("PG_VERSION").exists() {
                    return spawn_refusal(spec, permit, Some(exec_id), "pg_version_unreadable");
                }
                return spawn_refusal(spec, permit, Some(exec_id), "storage_not_initialized");
            }
        };
        if let Some(exp) = expected_pg_major(spec) {
            if exp != actual_major {
                return spawn_refusal(spec, permit, Some(exec_id), "major_mismatch");
            }
        }

        let port = match spec.lifecycle.port {
            Some(p) => {
                if !(1..=65535).contains(&p) {
                    return spawn_refusal(spec, permit, Some(exec_id), "invalid_port");
                }
                match TcpListener::bind(("127.0.0.1", p as u16)) {
                    Ok(listener) => {
                        drop(listener);
                        p
                    }
                    Err(_) => {
                        return spawn_refusal(spec, permit, Some(exec_id), "port_conflict");
                    }
                }
            }
            None => match TcpListener::bind(("127.0.0.1", 0)) {
                Ok(listener) => {
                    let p = listener
                        .local_addr()
                        .map(|a| a.port() as i64)
                        .unwrap_or(0);
                    drop(listener);
                    if p == 0 {
                        return spawn_refusal(spec, permit, Some(exec_id), "port_bind_failed");
                    }
                    p
                }
                Err(_) => return spawn_refusal(spec, permit, Some(exec_id), "port_bind_failed"),
            },
        };

        let sockets = match create_postgres_socket_dir() {
            Ok(path) => path,
            Err(_) => return spawn_refusal(spec, permit, Some(exec_id), "socket_dir_failed"),
        };
        let program = find_in_path("postgres").unwrap_or_else(|| PathBuf::from("postgres"));
        let child_result = Command::new(&program)
            .arg("-D")
            .arg(&data)
            .arg("-h")
            .arg("127.0.0.1")
            .arg("-p")
            .arg(port.to_string())
            .arg("-k")
            .arg(&sockets)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::piped())
            .spawn();

        match child_result {
            Err(e) => {
                let _ = fs::remove_dir(&sockets);
                let reason = e.to_string();
                spawn_refusal(spec, permit, Some(exec_id), &reason)
            }
            Ok(mut child) => {
                self.socket_dirs.insert(exec_id.to_string(), sockets.clone());
                if let Some(stderr) = child.stderr.take() {
                    attach_stderr_forwarder(
                        stderr,
                        exec_id.to_string(),
                        Arc::clone(&self.stderr_tails),
                    );
                }
                self.children.insert(exec_id.to_string(), child);
                self.ports.insert(exec_id.to_string(), port);
                self.started.insert(exec_id.to_string(), Instant::now());
                let obs = make_observation(
                    Some(exec_id.to_string()),
                    "port",
                    Some(port.to_string()),
                    None,
                    "native",
                    "direct_exec",
                    &spec.id,
                );
                let effect = EffectResult {
                    attempt: permit.attempt.clone(),
                    result: "effect".into(),
                    observations: vec![obs.clone(), make_observation(
                        Some(exec_id.to_string()), "postgres_socket_dir",
                        Some(sockets.to_string_lossy().into_owned()), None,
                        "native", "direct_exec", exec_id,
                    )],
                    reason: "spawned".into(),
                };
                let evidence = spawn_receipt(exec_id, &spec.id);
                (effect, obs, evidence)
            }
        }
    }

    fn spawn_process(
        &mut self,
        permit: &ActionPermit,
        spec: &ServiceSpec,
        exec_id: &str,
    ) -> (EffectResult, Observation, Evidence) {
        if spec.artifact.argv.is_empty() {
            return spawn_refusal(spec, permit, Some(exec_id), "missing_argv");
        }
        // A secret or unresolved dependent binding must not reach argv/env
        // accidentally. Integrator resolves dependent literals before spawn.
        if spec.environment.iter().any(|e| e.secret.is_some()) {
            return spawn_refusal(spec, permit, Some(exec_id), "unresolved_secret");
        }
        let program = if !spec.artifact.path.trim().is_empty() {
            spec.artifact.path.clone()
        } else {
            spec.artifact.argv[0].clone()
        };
        if program.trim().is_empty() {
            return spawn_refusal(spec, permit, Some(exec_id), "missing_artifact_path");
        }

        let mut cmd = Command::new(&program);
        for arg in spec.artifact.argv.iter().skip(1) {
            cmd.arg(arg);
        }
        if let Some(cwd) = Path::new(&program)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
        {
            cmd.current_dir(cwd);
        }
        for binding in &spec.environment {
            if let Some(literal) = &binding.literal {
                cmd.env(&binding.name, literal);
            }
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        match cmd.spawn() {
            Err(e) => {
                let reason = e.to_string();
                spawn_refusal(spec, permit, Some(exec_id), &reason)
            }
            Ok(child) => {
                self.children.insert(exec_id.to_string(), child);
                if let Some(p) = spec.lifecycle.port {
                    self.ports.insert(exec_id.to_string(), p);
                }
                self.started.insert(exec_id.to_string(), Instant::now());
                let obs = make_observation(
                    Some(exec_id.to_string()),
                    "spawn",
                    Some("spawned".into()),
                    None,
                    "native",
                    "direct_exec",
                    &spec.id,
                );
                let effect = EffectResult {
                    attempt: permit.attempt.clone(),
                    result: "effect".into(),
                    observations: vec![obs.clone()],
                    reason: "spawned".into(),
                };
                let evidence = spawn_receipt(exec_id, &spec.id);
                (effect, obs, evidence)
            }
        }
    }

    fn validate_stop_target(
        &mut self,
        target: &LiveStopTarget,
        check: &CheckResult,
    ) -> Result<(), &'static str> {
        if check.execution != target.execution {
            return Err("ownership_unconfirmed");
        }
        if check.liveness != "alive" {
            return Err("ownership_unconfirmed");
        }
        if !claim_confirmed(check, &target.execution, "identity") {
            return Err("ownership_unconfirmed");
        }
        if !claim_confirmed(check, &target.execution, "ownership") {
            return Err("ownership_unconfirmed");
        }
        let liveness_claim_ok = check.claims.iter().any(|c| {
            c.kind == "liveness"
                && c.execution == target.execution
                && (c.verdict == "confirmed" || c.verdict == "alive")
        });
        if !liveness_claim_ok {
            return Err("ownership_unconfirmed");
        }
        if target.operation_binding.verdict == "refuted" {
            return Err("ownership_unconfirmed");
        }
        if !target.operation_binding.execution.is_empty()
            && target.operation_binding.execution != target.execution
        {
            return Err("ownership_unconfirmed");
        }
        // handle_key must equal the execution id, but even that is not authority:
        // the concrete Child lookup below is mandatory.
        if target.handle_key != target.execution {
            return Err("ownership_unconfirmed");
        }
        let Some(child) = self.children.get_mut(&target.execution) else {
            return Err("ownership_unconfirmed");
        };
        match child.try_wait() {
            Ok(None) => Ok(()),
            Ok(Some(_)) => Err("already_exited"),
            Err(_) => Err("ownership_unconfirmed"),
        }
    }

    fn perform_stop(
        &mut self,
        target: &LiveStopTarget,
        attempt: String,
    ) -> (EffectResult, Observation) {
        let pid = match self.children.get_mut(&target.execution) {
            None => return stop_refusal(target, attempt, "ownership_unconfirmed"),
            Some(child) => match child.try_wait() {
                Ok(None) => child.id(),
                Ok(Some(_)) => return stop_refusal(target, attempt, "already_exited"),
                Err(_) => return stop_refusal(target, attempt, "ownership_unconfirmed"),
            },
        };

        let kill_status = Command::new("/bin/kill")
            .arg("-TERM")
            .arg(pid.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        let signal_sent = match kill_status {
            Ok(status) => status.success(),
            Err(_) => false,
        };

        if !signal_sent {
            if self.child_exited(&target.execution).is_some() {
                return stop_effect(target, attempt);
            }
            return stop_outcome(
                target,
                attempt,
                "no_effect",
                "signal_failed",
                None,
                Some("signal_failed"),
            );
        }

        let deadline_at = Instant::now() + self.stop_deadline;
        loop {
            match self.children.get_mut(&target.execution) {
                None => {
                    return stop_outcome(
                        target,
                        attempt,
                        "unknown",
                        "child_lost",
                        None,
                        Some("child_lost"),
                    );
                }
                Some(child) => match child.try_wait() {
                    Ok(Some(_)) => {
                        self.release_socket_dir(&target.execution);
                        return stop_effect(target, attempt);
                    },
                    Ok(None) => {}
                    Err(_) => {
                        return stop_outcome(
                            target,
                            attempt,
                            "unknown",
                            "wait_failed",
                            None,
                            Some("wait_failed"),
                        );
                    }
                },
            }
            if Instant::now() >= deadline_at {
                // One final observation before declaring the deadline exceeded.
                if let Some(child) = self.children.get_mut(&target.execution) {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        self.release_socket_dir(&target.execution);
                        return stop_effect(target, attempt);
                    }
                }
                return stop_outcome(
                    target,
                    attempt,
                    "unknown",
                    "stop_unconfirmed",
                    Some("alive"),
                    Some("stop_unconfirmed"),
                );
            }
            let remaining = deadline_at.saturating_duration_since(Instant::now());
            std::thread::sleep(STOP_POLL_INTERVAL.min(remaining));
        }
    }
}

#[derive(Serialize, Deserialize)]
struct SecretFile {
    database: String,
    user: String,
    password: String,
}

fn claim_confirmed(check: &CheckResult, execution: &str, kind: &str) -> bool {
    let mut found = false;
    for c in &check.claims {
        if c.kind == kind && c.execution == execution {
            if c.verdict == "refuted" || c.verdict == "unknown" {
                return false;
            }
            if c.verdict == "confirmed" {
                found = true;
            }
        }
    }
    found
}

fn validate_stop_permit(permit: &ActionPermit, target: &LiveStopTarget) -> Result<(), &'static str> {
    if permit.attempt.trim().is_empty() {
        return Err("permit_mismatch");
    }
    if permit.expected.lock.live_guard.trim().is_empty() {
        return Err("permit_mismatch");
    }
    if permit.expected.committed.run.id != target.run {
        return Err("permit_mismatch");
    }
    let permitted_exec = permit
        .execution
        .as_deref()
        .or(permit.expected.target.as_deref());
    if permitted_exec != Some(target.execution.as_str()) {
        return Err("permit_mismatch");
    }
    if permit.expected.generation != permit.generation {
        return Err("permit_mismatch");
    }
    Ok(())
}

fn preflight_postgres(
    spec: &ServiceSpec,
    observations: &mut Vec<Observation>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let required = ["postgres", "initdb", "pg_ctl", "psql"];
    let mut missing: Vec<&str> = Vec::new();
    let mut postgres_path: Option<PathBuf> = None;
    for tool in required {
        match find_in_path(tool) {
            Some(p) => {
                if tool == "postgres" {
                    postgres_path = Some(p);
                }
            }
            None => missing.push(tool),
        }
    }

    let postgres_path = match postgres_path {
        Some(p) => p,
        None => {
            diagnostics.push(Diagnostic {
                code: "postgres_not_found".into(),
                severity: "warning".into(),
                message: format!(
                    "PostgreSQL toolchain not found in PATH (missing: {})",
                    missing.join(", ")
                ),
                subject: Some(spec.id.clone()),
            });
            return;
        }
    };

    if missing.iter().any(|t| *t != "postgres") {
        diagnostics.push(Diagnostic {
            code: "postgres_tool_missing".into(),
            severity: "warning".into(),
            message: format!(
                "PostgreSQL companion tools not found in PATH (missing: {})",
                missing.join(", ")
            ),
            subject: Some(spec.id.clone()),
        });
    }

    let output = Command::new(&postgres_path)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let raw = match output {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if stdout.is_empty() {
                String::from_utf8_lossy(&o.stderr).trim().to_string()
            } else {
                stdout
            }
        }
        _ => String::new(),
    };
    let parsed = extract_version(&raw);
    let (version_value, major) = match parsed {
        Some(v) => v,
        None => {
            diagnostics.push(Diagnostic {
                code: "postgres_not_found".into(),
                severity: "warning".into(),
                message: "postgres --version did not yield a version".into(),
                subject: Some(spec.id.clone()),
            });
            return;
        }
    };

    observations.push(make_observation(
        None,
        "artifact_version",
        Some(version_value),
        None,
        "native",
        "direct_exec",
        &spec.id,
    ));

    if let Some(exp) = expected_pg_major(spec) {
        if exp != major {
            diagnostics.push(Diagnostic {
                code: "artifact_version_mismatch".into(),
                severity: "error".into(),
                message: format!(
                    "postgres major mismatch: expected {}, observed {}",
                    exp, major
                ),
                subject: Some(spec.id.clone()),
            });
        }
    }
}

fn preflight_process_artifact(
    spec: &ServiceSpec,
    observations: &mut Vec<Observation>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let path = Path::new(&spec.artifact.path);
    if spec.artifact.path.trim().is_empty() || !path.is_file() {
        diagnostics.push(Diagnostic {
            code: "artifact_missing".into(),
            severity: "warning".into(),
            message: format!("process artifact missing: {}", spec.artifact.path),
            subject: Some(spec.id.clone()),
        });
        return;
    }
    match sha256_file(path) {
        Ok(digest) => {
            observations.push(make_observation(
                None,
                "artifact_digest",
                Some(digest),
                None,
                "native",
                "sha256",
                &spec.id,
            ));
        }
        Err(_) => {
            diagnostics.push(Diagnostic {
                code: "artifact_missing".into(),
                severity: "warning".into(),
                message: format!("process artifact unreadable: {}", spec.artifact.path),
                subject: Some(spec.id.clone()),
            });
        }
    }
}

fn extract_version(text: &str) -> Option<(String, String)> {
    for raw in text.split_whitespace() {
        let tok = raw.trim_matches(|c: char| {
            matches!(c, '(' | ')' | ',' | ';' | ':' | '"' | '\'')
        });
        if tok.is_empty() {
            continue;
        }
        if !tok.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false) {
            continue;
        }
        let major: String = tok.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !major.is_empty() {
            return Some((tok.to_string(), major));
        }
    }
    None
}

fn expected_pg_major(spec: &ServiceSpec) -> Option<String> {
    for req in &spec.requirements {
        if req.capability == "postgres_major" || req.id == "postgres_major" {
            let major: String = req
                .value
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if !major.is_empty() {
                return Some(major);
            }
        }
    }
    spec.artifact.version.as_deref().and_then(|v| {
        let major: String = v.trim().chars().take_while(|c| c.is_ascii_digit()).collect();
        if major.is_empty() {
            None
        } else {
            Some(major)
        }
    })
}

fn read_pg_major(data: &Path) -> Option<String> {
    let content = fs::read_to_string(data.join("PG_VERSION")).ok()?;
    let line = content.lines().next()?.trim();
    let major: String = line.chars().take_while(|c| c.is_ascii_digit()).collect();
    if major.is_empty() {
        None
    } else {
        Some(major)
    }
}

fn storage_identity_evidence(target: String, spec: &ServiceSpec) -> Evidence {
    Evidence {
        id: None,
        kind: "StorageIdentity".into(),
        observation_id: None,
        target,
        source: "prepare_storage".into(),
        acquired: now_ts(),
        scope: spec.id.clone(),
        invalidation_conditions: vec!["storage_replaced".into()],
    }
}

fn neutral_evidence(target: String, source: &str) -> Evidence {
    Evidence {
        id: None,
        kind: String::new(),
        observation_id: None,
        target,
        source: source.into(),
        acquired: now_ts(),
        scope: String::new(),
        invalidation_conditions: Vec::new(),
    }
}

fn spawn_receipt(exec_id: &str, spec_id: &str) -> Evidence {
    Evidence {
        id: None,
        kind: "SpawnReceipt".into(),
        observation_id: None,
        target: exec_id.to_string(),
        source: "spawn_native".into(),
        acquired: now_ts(),
        scope: spec_id.to_string(),
        invalidation_conditions: vec!["process_exited".into(), "supervisor_lost".into()],
    }
}

fn prepare_outcome(
    attempt: AttemptId,
    _target: &str,
    spec: &ServiceSpec,
    exec: Option<&ExecutionId>,
    result: &str,
    reason: &str,
    value: &str,
    is_error: bool,
) -> (EffectResult, Observation) {
    let obs = make_observation(
        exec.cloned(),
        "storage",
        Some(value.to_string()),
        if is_error {
            Some(reason.to_string())
        } else {
            None
        },
        "native",
        "prepare_storage",
        &spec.id,
    );
    (
        EffectResult {
            attempt,
            result: result.to_string(),
            observations: vec![obs.clone()],
            reason: reason.to_string(),
        },
        obs,
    )
}

fn spawn_refusal(
    spec: &ServiceSpec,
    permit: &ActionPermit,
    exec_id: Option<&str>,
    reason: &str,
) -> (EffectResult, Observation, Evidence) {
    let obs = make_observation(
        exec_id.map(str::to_string),
        "spawn",
        Some("no_effect".into()),
        Some(reason.to_string()),
        "native",
        "spawn_native",
        &spec.id,
    );
    let effect = EffectResult {
        attempt: permit.attempt.clone(),
        result: "no_effect".into(),
        observations: vec![obs.clone()],
        reason: reason.to_string(),
    };
    let target = exec_id
        .map(str::to_string)
        .or_else(|| permit.execution.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| spec.id.clone());
    (
        effect,
        obs,
        neutral_evidence(target, "spawn_native"),
    )
}

fn stop_refusal(
    target: &LiveStopTarget,
    attempt: AttemptId,
    reason: &str,
) -> (EffectResult, Observation) {
    stop_outcome(target, attempt, "no_effect", reason, None, Some(reason))
}

fn stop_effect(target: &LiveStopTarget, attempt: AttemptId) -> (EffectResult, Observation) {
    stop_outcome(
        target,
        attempt,
        "effect",
        "stopped",
        Some("exited"),
        None,
    )
}

fn stop_outcome(
    target: &LiveStopTarget,
    attempt: AttemptId,
    result: &str,
    reason: &str,
    value: Option<&str>,
    error: Option<&str>,
) -> (EffectResult, Observation) {
    let obs = make_observation(
        Some(target.execution.clone()),
        "liveness",
        value.map(str::to_string),
        error.map(str::to_string),
        "native",
        "sigterm_poll",
        &target.execution,
    );
    (
        EffectResult {
            attempt,
            result: result.to_string(),
            observations: vec![obs.clone()],
            reason: reason.to_string(),
        },
        obs,
    )
}

fn merge_evidence_ids(a: &[&Evidence], b: &[&Evidence]) -> Vec<String> {
    let mut out = evidence_ids(a);
    out.extend(evidence_ids(b));
    out
}

fn evidence_ids(list: &[&Evidence]) -> Vec<String> {
    list.iter()
        .filter_map(|e| e.id.clone())
        .collect::<Vec<String>>()
}

fn make_observation(
    execution: Option<ExecutionId>,
    attribute: &str,
    value: Option<String>,
    error: Option<String>,
    source: &str,
    method: &str,
    scope: &str,
) -> Observation {
    Observation {
        id: None,
        execution,
        attribute: attribute.to_string(),
        value,
        error,
        source: source.to_string(),
        method: method.to_string(),
        acquired: now_ts(),
        sequence: None,
        scope: scope.to_string(),
        clock_epoch: "unix".into(),
    }
}

fn parent_dir(path: &Path) -> PathBuf {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn ensure_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    match builder.create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

fn write_private_file(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn generate_password_hex() -> Result<String, ()> {
    let mut buf = [0u8; 32];
    let mut f = File::open("/dev/urandom").map_err(|_| ())?;
    f.read_exact(&mut buf).map_err(|_| ())?;
    Ok(hex::encode(buf))
}

fn read_secret(data: &Path) -> Result<SecretFile, ()> {
    let path = parent_dir(data).join(".qurm-secret");
    let bytes = fs::read(path).map_err(|_| ())?;
    serde_json::from_slice(&bytes).map_err(|_| ())
}

fn is_valid_system_id(value: &str) -> bool {
    let trimmed = value.trim();
    !trimmed.is_empty() && trimmed.chars().all(|c| c.is_ascii_digit())
}

/// Reads `<data>/../.qurm-system-id`; only a non-empty all-digit string is valid.
fn read_recorded_system_id(data: &Path) -> Result<String, &'static str> {
    let path = parent_dir(data).join(".qurm-system-id");
    let raw = fs::read_to_string(&path).map_err(|_| "system_id_expected_missing")?;
    if is_valid_system_id(&raw) {
        Ok(raw.trim().to_string())
    } else {
        Err("system_id_invalid")
    }
}

fn pgpass_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        if c == ':' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn create_postgres_socket_dir() -> std::io::Result<PathBuf> {
    let mut template = *b"/tmp/qpg.XXXXXX\0";
    // mkdtemp replaces the suffix atomically and creates the directory with mode 0700.
    let path = unsafe { libc::mkdtemp(template.as_mut_ptr().cast()) };
    if path.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    Ok(PathBuf::from(
        std::str::from_utf8(&template[..template.len() - 1])
            .expect("ASCII mkdtemp template"),
    ))
}

/// Writes the TCP and private Unix socket entries to the owner-only passfile.
fn write_pgpass(data: &Path, sockets: &Path, port: i64, secret: &SecretFile) -> Result<PathBuf, ()> {
    let path = parent_dir(data).join(".qurm-pgpass");
    let socket_host = pgpass_escape(sockets.to_str().ok_or(())?);
    let db = pgpass_escape(&secret.database);
    let user = pgpass_escape(&secret.user);
    let pass = pgpass_escape(&secret.password);
    let line = format!(
        "127.0.0.1:{port}:{db}:{user}:{pass}\n{socket_host}:{port}:{db}:{user}:{pass}\n"
    );
    write_private_file(&path, line.as_bytes()).map_err(|_| ())?;
    Ok(path)
}

enum PostmasterPid {
    Missing,
    Unreadable,
    Present(i64),
}

/// Reads the PID from the first line of `<data>/postmaster.pid`.
fn read_postmaster_pid(data: &Path) -> PostmasterPid {
    let path = data.join("postmaster.pid");
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return PostmasterPid::Missing,
        Err(_) => return PostmasterPid::Unreadable,
    };
    let first = content.lines().next().unwrap_or("").trim();
    match first.parse::<i64>() {
        Ok(pid) if pid > 0 => PostmasterPid::Present(pid),
        _ => PostmasterPid::Unreadable,
    }
}

fn tcp_probe(port: i64, timeout: Duration) -> Result<(), &'static str> {
    if !(1..=65535).contains(&port) {
        return Err("tcp_connect_failed");
    }
    let addr = SocketAddr::from(([127, 0, 0, 1], port as u16));
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_) => Ok(()),
        Err(_) => Err("tcp_connect_failed"),
    }
}

fn parse_lsof_listen_pids(output: &str) -> Vec<i64> {
    let mut pids = Vec::new();
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 2 {
            continue;
        }
        if !line.contains("TCP") || !line.contains("LISTEN") {
            continue;
        }
        if let Ok(pid) = tokens[1].parse::<i64>() {
            if pid > 0 && !pids.contains(&pid) {
                pids.push(pid);
            }
        }
    }
    pids
}

fn listener_pid_verdict(output: &str, child_pid: i64) -> Result<(), &'static str> {
    let pids = parse_lsof_listen_pids(output);
    if pids.is_empty() {
        return Err("port_listener_missing");
    }
    if pids.iter().any(|p| *p != child_pid) {
        return Err("port_listener_mismatch");
    }
    Ok(())
}

fn check_port_listening_pid(port: i64, child_pid: i64) -> Result<(), &'static str> {
    let lsof = Path::new("/usr/sbin/lsof");
    if !is_executable(lsof) {
        return Err("lsof_unavailable");
    }
    let output = Command::new(lsof)
        .arg("-nP")
        .arg(format!("-iTCP:{}", port))
        .arg("-sTCP:LISTEN")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| "lsof_query_failed")?;
    let text = String::from_utf8_lossy(&output.stdout);
    if text.trim().is_empty() {
        return Err("port_listener_missing");
    }
    listener_pid_verdict(&text, child_pid)
}

/// Drains a child stderr pipe until EOF, forwarding every chunk to our stderr
/// and retaining only the last `STDERR_TAIL_MAX` bytes per execution.
fn attach_stderr_forwarder<R: Read + Send + 'static>(
    reader: R,
    exec_id: String,
    tails: Arc<Mutex<HashMap<ExecutionId, Vec<u8>>>>,
) {
    std::thread::spawn(move || {
        let mut reader = BufReader::new(reader);
        let mut line: Vec<u8> = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let stderr = std::io::stderr();
                    let mut handle = stderr.lock();
                    let _ = handle.write_all(&line);
                    let _ = handle.flush();
                    drop(handle);
                    if let Ok(mut map) = tails.lock() {
                        let tail = map.entry(exec_id.clone()).or_default();
                        tail.extend_from_slice(&line);
                        if tail.len() > STDERR_TAIL_MAX {
                            let excess = tail.len() - STDERR_TAIL_MAX;
                            tail.drain(..excess);
                        }
                    }
                }
                Err(_) => break,
            }
        }
    });
}

fn save_expected_system_id(data: &Path, initdb_path: &Path) {
    let parent = parent_dir(data);
    let target = parent.join(".qurm-system-id");
    if target.exists() {
        return;
    }
    let tool = find_in_path("pg_controldata").or_else(|| {
        initdb_path
            .parent()
            .map(|dir| dir.join("pg_controldata"))
            .filter(|p| is_executable(p))
    });
    let Some(tool) = tool else {
        return;
    };
    if let Some(id) = cluster_system_id(data, &tool) {
        let _ = write_private_file(&target, id.as_bytes());
    }
}

fn cluster_system_id(data: &Path, tool: &Path) -> Option<String> {
    let output = Command::new(tool).arg("-D").arg(data).env("LC_ALL", "C")
        .stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    if !output.status.success() { return None; }
    let text = std::str::from_utf8(&output.stdout).ok()?;
    text.lines().filter_map(|line| line.split_once(':')).find_map(|(key, value)| {
        (key.trim() == "Database system identifier" && is_valid_system_id(value))
            .then(|| value.trim().to_string())
    })
}

/// Probe the recorded socket without blocking on a listener's accept queue.
pub(crate) fn recovery_socket_released(directory: &str, port: u16) -> bool {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let directory = Path::new(directory);
    if directory.parent() != Some(Path::new("/tmp"))
        || !directory.file_name().and_then(|s| s.to_str()).is_some_and(|s| s.starts_with("qpg."))
    {
        return false;
    }
    let path = directory.join(format!(".s.PGSQL.{port}"));
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut addr: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= addr.sun_path.len() || bytes.contains(&0) { return false; }
    addr.sun_family = libc::AF_UNIX as libc::sa_family_t;
    addr.sun_len = std::mem::size_of_val(&addr) as u8;
    for (dest, &src) in addr.sun_path.iter_mut().zip(bytes) { *dest = src as libc::c_char; }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 { return false; }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 { return false; }
    let result = unsafe {
        libc::connect(fd.as_raw_fd(), (&addr as *const libc::sockaddr_un).cast(), addr.sun_len.into())
    };
    result < 0 && matches!(std::io::Error::last_os_error().raw_os_error(), Some(libc::ENOENT | libc::ECONNREFUSED))
}

pub(crate) fn recovery_pg_storage_safe(data: &Path, spec: &ServiceSpec) -> bool {
    let private = |path: &Path| {
        fs::symlink_metadata(path).is_ok_and(|m| {
            m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0
        })
    };
    // The service directory is inside the private project directory. It can
    // have been created with the default umask, but must not be writable by others.
    let Some(parent) = data.parent() else { return false; };
    let safe_parent = fs::symlink_metadata(parent).is_ok_and(|m| {
        m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o022 == 0
    });
    if !private(data) || !safe_parent || !parent.parent().is_some_and(private) { return false; }
    let Some(expected_major) = expected_pg_major(spec) else { return false; };
    if read_pg_major(data).as_deref() != Some(expected_major.as_str()) { return false; }
    if !match read_postmaster_pid(data) {
        PostmasterPid::Missing => true,
        PostmasterPid::Present(pid) => matches!(proc_identity(pid), Err(ProcProbeError::Absent)),
        PostmasterPid::Unreadable => false,
    } { return false; }
    let Ok(expected) = read_recorded_system_id(data) else { return false; };
    let Some(tool) = find_in_path("pg_controldata") else { return false; };
    cluster_system_id(data, &tool).as_deref() == Some(expected.as_str())
}

/// Runs psql with an external deadline. On expiry the child is killed and
/// `Err("psql_timeout")` is returned; stderr is discarded.
fn run_psql(
    psql: &Path,
    host: &str,
    port: i64,
    secret: &SecretFile,
    sql: &str,
    deadline: Duration,
    pgpass_path: &Path,
) -> Result<String, &'static str> {
    let timeout_secs = {
        let ms = deadline.as_millis() as u64;
        (((ms.max(1)) + 999) / 1000).max(1)
    };
    let mut child = Command::new(psql)
        .arg("-X")
        .arg("-A")
        .arg("-t")
        .arg("-v")
        .arg("ON_ERROR_STOP=1")
        .arg("-h")
        .arg(host)
        .arg("-p")
        .arg(port.to_string())
        .arg("-U")
        .arg(&secret.user)
        .arg("-d")
        .arg(&secret.database)
        .arg("-c")
        .arg(sql)
        .env_remove("PGPASSWORD")
        .env("PGPASSFILE", pgpass_path)
        .env("PGSSLMODE", "disable")
        .env("PGCONNECT_TIMEOUT", timeout_secs.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "psql_spawn_failed")?;
    let stdout = child.stdout.take().ok_or("psql_spawn_failed")?;
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let mut stdout = stdout;
        let _ = stdout.read_to_end(&mut out);
        out
    });

    let deadline_at = Instant::now() + deadline;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline_at {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return Err("psql_timeout");
                }
                let remaining = deadline_at.saturating_duration_since(Instant::now());
                std::thread::sleep(Duration::from_millis(20).min(remaining));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return Err("psql_wait_failed");
            }
        }
    };
    let bytes = reader.join().unwrap_or_default();
    if !status.success() {
        return Err("psql_failed");
    }
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Runs B05 (system_identifier) and B06 (SELECT 1) over one psql host route.
/// `prefix` is "" for TCP and "unix_" for the dedicated Unix socket.
fn psql_b05_b06(
    psql: &Path,
    host: &str,
    port: i64,
    secret: &SecretFile,
    expected: &str,
    deadline: Duration,
    pgpass_path: &Path,
    prefix: &str,
) -> (bool, bool, String) {
    let sys_sql = "SELECT system_identifier FROM pg_control_system()";
    match run_psql(psql, host, port, secret, sys_sql, deadline, pgpass_path) {
        Err(e) => {
            let reason = if e == "psql_timeout" {
                format!("{}system_id_timeout", prefix)
            } else {
                format!("{}system_id_query_failed", prefix)
            };
            (false, false, reason)
        }
        Ok(out) => {
            if out.trim() != expected {
                return (false, false, format!("{}system_id_mismatch", prefix));
            }
            match run_psql(
                psql,
                host,
                port,
                secret,
                "SELECT 1",
                deadline,
                pgpass_path,
            ) {
                Ok(sel) if sel.trim() == "1" => (true, true, String::new()),
                Err(e) => {
                    let reason = if e == "psql_timeout" {
                        format!("{}select1_timeout", prefix)
                    } else {
                        format!("{}select1_failed", prefix)
                    };
                    (true, false, reason)
                }
                Ok(_) => (true, false, format!("{}select1_failed", prefix)),
            }
        }
    }
}

fn remaining_timeout(started: Instant, timeout_ms: i64) -> Duration {
    if timeout_ms <= 0 {
        return Duration::from_millis(READY_DEFAULT_TIMEOUT_MS as u64);
    }
    let elapsed = started.elapsed().as_millis() as i64;
    Duration::from_millis((timeout_ms - elapsed).max(1) as u64)
}

fn http_check(target: &str, expected_status: i64, timeout: Duration) -> Result<i64, &'static str> {
    let (host, port, path) = parse_http_url(target)?;
    let addrs: Vec<SocketAddr> = match (host.as_str(), port).to_socket_addrs() {
        Ok(iter) => iter.collect(),
        Err(_) => return Err("http_connect_failed"),
    };
    if addrs.is_empty() {
        return Err("http_connect_failed");
    }
    let mut stream: Option<TcpStream> = None;
    for addr in addrs {
        if let Ok(s) = TcpStream::connect_timeout(&addr, timeout) {
            stream = Some(s);
            break;
        }
    }
    let mut stream = stream.ok_or("http_connect_failed")?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let request = format!(
        "GET {} HTTP/1.0\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        path, host, port
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return Err("http_request_failed");
    }
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 512];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.contains(&b'\n') || buf.len() >= 4096 {
                    break;
                }
            }
            Err(_) => return Err("http_request_failed"),
        }
    }
    if buf.is_empty() {
        return Err("http_bad_response");
    }
    let text = String::from_utf8_lossy(&buf);
    let first_line = text.lines().next().unwrap_or("").trim_end_matches('\r');
    let mut parts = first_line.split_whitespace();
    let version = parts.next().unwrap_or("");
    let code_raw = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/") {
        return Err("http_bad_response");
    }
    let code: i64 = match code_raw.parse() {
        Ok(c) => c,
        Err(_) => return Err("http_bad_response"),
    };
    if code != expected_status {
        return Err("http_status_mismatch");
    }
    Ok(code)
}

fn parse_http_url(url: &str) -> Result<(String, u16, String), &'static str> {
    let rest = url.strip_prefix("http://").ok_or("http_target_invalid")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err("http_target_invalid");
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let close = stripped.find(']').ok_or("http_target_invalid")?;
        let h = &stripped[..close];
        let after = &stripped[close + 1..];
        let p = if let Some(ps) = after.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| "http_target_invalid")?
        } else if after.is_empty() {
            80
        } else {
            return Err("http_target_invalid");
        };
        (h.to_string(), p)
    } else if let Some(idx) = authority.rfind(':') {
        let h = &authority[..idx];
        let p = authority[idx + 1..]
            .parse::<u16>()
            .map_err(|_| "http_target_invalid")?;
        if h.is_empty() {
            return Err("http_target_invalid");
        }
        (h.to_string(), p)
    } else {
        (authority.to_string(), 80)
    };
    Ok((host, port, path.to_string()))
}

/// Spawn-time identity of an OS process, recorded so a later supervisor can
/// independently determine whether the recorded pid is still the same entity
/// (supervisor-loss recovery, spec §4.4.2). None means the pid does not exist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcIdentity {
    pub pid: i64,
    pub start_us: i64,
    pub comm: String,
    pub boot_us: i64,
}

impl ProcIdentity {
    pub fn to_json_value(&self) -> String {
        serde_json::json!({
            "pid": self.pid, "start_us": self.start_us,
            "comm": self.comm, "boot_us": self.boot_us,
        })
        .to_string()
    }

    pub fn from_json_value(text: &str) -> Option<ProcIdentity> {
        let v: serde_json::Value = serde_json::from_str(text).ok()?;
        Some(ProcIdentity {
            pid: v.get("pid")?.as_i64()?,
            start_us: v.get("start_us")?.as_i64()?,
            comm: v.get("comm")?.as_str()?.to_string(),
            boot_us: v.get("boot_us")?.as_i64()?,
        })
    }
}

/// Kernel boot time in epoch microseconds (kern.boottime); 0 if unavailable.
pub fn boot_time_us() -> i64 {
    unsafe {
        let mut tv: libc::timeval = std::mem::zeroed();
        let mut size = std::mem::size_of::<libc::timeval>();
        let rc = libc::sysctlbyname(
            b"kern.boottime\0".as_ptr() as *const libc::c_char,
            &mut tv as *mut _ as *mut libc::c_void,
            &mut size,
            std::ptr::null_mut(),
            0,
        );
        if rc != 0 {
            return 0;
        }
        (tv.tv_sec as i64).saturating_mul(1_000_000) + tv.tv_usec as i64
    }
}

#[derive(Debug)]
pub enum ProcProbeError {
    Absent,
    Unknown,
}

/// Short reads and other libproc failures carry no evidence of absence.
pub fn proc_identity(pid: i64) -> Result<ProcIdentity, ProcProbeError> {
    let os_pid = libc::pid_t::try_from(pid).map_err(|_| ProcProbeError::Unknown)?;
    if os_pid <= 0 {
        return Err(ProcProbeError::Unknown);
    }
    unsafe {
        let mut info: libc::proc_bsdinfo = std::mem::zeroed();
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let rc = libc::proc_pidinfo(
            os_pid, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size,
        );
        if rc != size {
            if rc <= 0 && libc::kill(os_pid, 0) != 0
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
            {
                return Err(ProcProbeError::Absent);
            }
            return Err(ProcProbeError::Unknown);
        }
        let start_us = (info.pbi_start_tvsec as i64).saturating_mul(1_000_000)
            + info.pbi_start_tvusec as i64;
        if info.pbi_pid as i64 != pid || start_us <= 0 {
            return Err(ProcProbeError::Unknown);
        }
        let raw = &info.pbi_comm;
        let bytes: Vec<u8> = raw.iter().take_while(|&&b| b != 0).map(|&b| b as u8).collect();
        Ok(ProcIdentity { pid, start_us, comm: String::from_utf8_lossy(&bytes).into_owned(), boot_us: boot_time_us() })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotProbe {
    Exited,
    AliveSame,
    Unknown,
}

pub fn classify_snapshot(
    snap: &ProcIdentity,
    boot_now: i64,
    current: Result<&ProcIdentity, &ProcProbeError>,
) -> SnapshotProbe {
    if snap.pid <= 0 || snap.start_us <= 0 || snap.boot_us <= 0 || boot_now <= 0 {
        return SnapshotProbe::Unknown;
    }
    if snap.boot_us != boot_now {
        return SnapshotProbe::Exited;
    }
    match current {
        Err(ProcProbeError::Absent) => SnapshotProbe::Exited,
        Ok(cur) if cur.pid == snap.pid && cur.boot_us == boot_now && cur.start_us > 0 => {
            if cur.start_us == snap.start_us { SnapshotProbe::AliveSame } else { SnapshotProbe::Exited }
        }
        _ => SnapshotProbe::Unknown,
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    match fs::metadata(path) {
        Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111 != 0),
        Err(_) => false,
    }
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn now_ts() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    format_utc(secs)
}

pub(crate) fn format_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hour, minute, second
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn base_run(_exec_id: &str) -> Run {
        Run {
            id: "run-1".into(),
            project: "proj-1".into(),
            node: "node-1".into(),
            plan: "plan-1".into(),
            control_endpoint: String::new(),
            failure: None,
            termination: None,
        }
    }

    fn planned_artifact(spec: &ServiceSpec) -> PlannedArtifact {
        PlannedArtifact {
            service: spec.id.clone(),
            revision: "rev-1".into(),
            path: spec.artifact.path.clone(),
            digest: "digest-1".into(),
            version: spec.artifact.version.clone().unwrap_or_default(),
            verification_conditions: Vec::new(),
        }
    }

    fn actuation_ctx(spec: &ServiceSpec, exec: &str, generation: i64) -> ActuationContext {
        ActuationContext {
            committed: CommittedRun {
                run: base_run(exec),
                generation,
                plan: "plan-1".into(),
                adoption: "dec-1".into(),
            },
            lock: ProjectLock {
                project: "proj-1".into(),
                live_guard: "guard-1".into(),
            },
            target: Some(exec.to_string()),
            generation,
            artifact: planned_artifact(spec),
            resources: Vec::new(),
            assumptions: Vec::new(),
        }
    }

    fn permit_for(spec: &ServiceSpec, exec: &str, generation: i64) -> ActionPermit {
        let ctx = actuation_ctx(spec, exec, generation);
        ActionPermit {
            attempt: "att-1".into(),
            execution: Some(exec.to_string()),
            generation,
            expected: ctx.clone(),
        }
    }

    fn execution_for(exec: &str, spec: &ServiceSpec) -> Execution {
        Execution {
            id: exec.to_string(),
            run: "run-1".into(),
            instance: format!("{}#0", spec.id),
            revision: "rev-1".into(),
            node: "node-1".into(),
            phase: "starting".into(),
            port: None,
            measured_artifact: None,
            termination: None,
        }
    }

    fn process_spec(binary: &str, arg: Option<&str>) -> ServiceSpec {
        let mut argv = vec![binary.to_string()];
        if let Some(a) = arg {
            argv.push(a.to_string());
        }
        ServiceSpec {
            id: "proj-1#api".into(),
            kind: "process".into(),
            dependencies: Vec::new(),
            artifact: ArtifactRef {
                argv,
                path: binary.to_string(),
                identity: None,
                version: None,
            },
            requirements: Vec::new(),
            lifecycle: Lifecycle {
                trust: "local-trusted".into(),
                storage: None,
                port: None,
                auto_port: false,
                no_detach: true,
            },
            readiness: ReadinessCheck {
                kind: "child".into(),
                target: None,
                expected_status: None,
                timeout_ms: 5_000,
            },
            environment: Vec::new(),
        }
    }

    fn postgres_spec(data_dir: &str, major: &str) -> ServiceSpec {
        ServiceSpec {
            id: "proj-1#db".into(),
            kind: "postgres".into(),
            dependencies: Vec::new(),
            artifact: ArtifactRef {
                argv: vec!["postgres".into()],
                path: data_dir.to_string(),
                identity: None,
                version: None,
            },
            requirements: vec![Requirement {
                id: "postgres_major".into(),
                required: true,
                capability: "postgres_major".into(),
                value: major.to_string(),
                timing: "preflight".into(),
            }],
            lifecycle: Lifecycle {
                trust: "local-trusted".into(),
                storage: Some("project-persistent".into()),
                port: None,
                auto_port: true,
                no_detach: true,
            },
            readiness: ReadinessCheck {
                kind: "postgres".into(),
                target: None,
                expected_status: None,
                timeout_ms: 30_000,
            },
            environment: Vec::new(),
        }
    }

    fn confirmed_check(exec: &str) -> CheckResult {
        let now = now_ts();
        let claim = |kind: &str| Claim {
            kind: kind.into(),
            execution: exec.to_string(),
            subject: "svc".into(),
            verdict: "confirmed".into(),
            evidence: Vec::new(),
            assumptions: Vec::new(),
            assessed_at: now.clone(),
        };
        CheckResult {
            execution: exec.to_string(),
            claims: vec![
                claim("identity"),
                claim("ownership"),
                claim("liveness"),
                claim("binding"),
            ],
            liveness: "alive".into(),
            authenticated: true,
            protocol_match: true,
            healthy: true,
            reason: "ready".into(),
        }
    }

    fn target_for(exec: &str, handle_key: &str) -> LiveStopTarget {
        LiveStopTarget {
            execution: exec.to_string(),
            run: "run-1".into(),
            handle_key: handle_key.to_string(),
            operation_binding: Claim {
                kind: "ownership".into(),
                execution: exec.to_string(),
                subject: "svc".into(),
                verdict: "confirmed".into(),
                evidence: Vec::new(),
                assumptions: Vec::new(),
                assessed_at: now_ts(),
            },
        }
    }

    fn unique_tmp(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "qurm-native-{}-{}-{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn preflight_reports_postgres_version_or_unavailable_and_hashes_process_artifact() {
        // This environment has no PostgreSQL binaries; PATH is not mutated.
        let tmp = unique_tmp("preflight");
        let artifact = tmp.join("dummy-bin");
        fs::write(&artifact, b"hello-qurm").unwrap();
        let expected_digest = sha256_file(&artifact).unwrap();

        let contract = Contract {
            project: "proj-1".into(),
            display_name: "demo".into(),
            schema_version: 1,
            digest: "contract-digest".into(),
            services: vec![
                postgres_spec("/nonexistent/data", "17"),
                process_spec(artifact.to_str().unwrap(), None),
            ],
        };
        let ctx = PlanContext {
            desired: None,
            observations: Vec::new(),
            resources: Vec::new(),
            assumptions: Vec::new(),
            policy: "local-safe-stop/v1".into(),
            os: String::new(),
            arch: String::new(),
        };
        let agent = NativeAgent::new();
        let (out, report) = agent.preflight_native(&contract, &ctx);

        assert_eq!(report.exit_code, 0);
        assert!(out.os == std::env::consts::OS);
        assert!(out.arch == std::env::consts::ARCH);
        let postgres_version = out.observations.iter().any(|o| {
            o.attribute == "artifact_version" && o.scope == "proj-1#db"
        });
        let postgres_unavailable = report
            .diagnostics
            .iter()
            .any(|d| d.code == "postgres_not_found" && d.severity == "warning");
        assert_ne!(postgres_version, postgres_unavailable);
        let digest_obs = out
            .observations
            .iter()
            .find(|o| o.attribute == "artifact_digest" && o.scope == "proj-1#api")
            .expect("artifact_digest observation");
        assert_eq!(digest_obs.value.as_deref(), Some(expected_digest.as_str()));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn prepare_storage_refuses_reinit_on_mismatch_and_incomplete() {
        let mut agent = NativeAgent::new();
        let spec = postgres_spec("/unused", "17");

        // major mismatch: existing PG_VERSION 15 vs spec 17
        let tmp = unique_tmp("storage-mismatch");
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("PG_VERSION"), "15\n").unwrap();
        let mut spec_mm = spec.clone();
        spec_mm.artifact.path = data.to_str().unwrap().to_string();
        let permit = permit_for(&spec_mm, "exec-mm", 1);
        let (effect, evidence) = agent.prepare_storage(&permit, &spec_mm);
        assert_eq!(effect.result, "unknown");
        assert_eq!(effect.reason, "major_mismatch");
        assert_eq!(evidence.kind, "");
        assert_eq!(fs::read_to_string(data.join("PG_VERSION")).unwrap(), "15\n");

        // matching PG_VERSION but no recorded system id: refuse to adopt
        fs::write(data.join("PG_VERSION"), "17\n").unwrap();
        let permit_unrecorded = permit_for(&spec_mm, "exec-unrecorded", 1);
        let (effect_unrecorded, evidence_unrecorded) =
            agent.prepare_storage(&permit_unrecorded, &spec_mm);
        assert_eq!(effect_unrecorded.result, "unknown");
        assert_eq!(effect_unrecorded.reason, "system_id_unrecorded");
        assert_eq!(evidence_unrecorded.kind, "");
        assert_eq!(fs::read_to_string(data.join("PG_VERSION")).unwrap(), "17\n");

        // non-numeric or blank system id is not adopted either
        for bad in ["12a45\n", "   \n", "\n"] {
            fs::write(tmp.join(".qurm-system-id"), bad).unwrap();
            let permit_bad = permit_for(&spec_mm, "exec-bad-sid", 1);
            let (effect_bad, evidence_bad) =
                agent.prepare_storage(&permit_bad, &spec_mm);
            assert_eq!(effect_bad.result, "unknown");
            assert_eq!(effect_bad.reason, "system_id_unrecorded");
            assert_eq!(evidence_bad.kind, "");
        }

        // matching PG_VERSION + recorded numeric system id: already_initialized no-op
        fs::write(tmp.join(".qurm-system-id"), " 73581234567890 \n").unwrap();
        let permit2 = permit_for(&spec_mm, "exec-ok", 1);
        let (effect2, evidence2) = agent.prepare_storage(&permit2, &spec_mm);
        assert_eq!(effect2.result, "no_effect");
        assert_eq!(effect2.reason, "already_initialized");
        assert_eq!(evidence2.kind, "StorageIdentity");
        assert_eq!(evidence2.invalidation_conditions, vec!["storage_replaced".to_string()]);
        let _ = fs::remove_dir_all(&tmp);

        // non-empty without PG_VERSION: interrupted init, no reinit
        let tmp2 = unique_tmp("storage-incomplete");
        let data2 = tmp2.join("data");
        fs::create_dir_all(&data2).unwrap();
        fs::write(data2.join("base"), b"partial").unwrap();
        let mut spec_inc = spec.clone();
        spec_inc.artifact.path = data2.to_str().unwrap().to_string();
        let permit3 = permit_for(&spec_inc, "exec-inc", 1);
        let (effect3, evidence3) = agent.prepare_storage(&permit3, &spec_inc);
        assert_eq!(effect3.result, "unknown");
        assert_eq!(effect3.reason, "init_incomplete");
        assert_eq!(evidence3.kind, "");
        assert!(data2.join("base").exists());
        let _ = fs::remove_dir_all(&tmp2);
    }

    #[test]
    fn spawn_refuses_permit_mismatch_and_missing_lock_with_no_effect() {
        let mut agent = NativeAgent::new();
        let spec = process_spec("/bin/sleep", Some("30"));
        let permit = permit_for(&spec, "exec-refuse", 3);
        let mut ctx = actuation_ctx(&spec, "exec-refuse", 3);

        // generation mismatch
        ctx.generation = 4;
        let (effect, obs, evidence) = agent.spawn_native(&permit, &spec, &ctx);
        assert_eq!(effect.result, "no_effect");
        assert_eq!(effect.reason, "permit_mismatch");
        assert_eq!(obs.error.as_deref(), Some("permit_mismatch"));
        assert_eq!(evidence.kind, "");
        assert!(agent.child_pid(&"exec-refuse".to_string()).is_none());

        // artifact digest mismatch
        ctx.generation = 3;
        ctx.artifact.digest = "different-digest".into();
        let (effect2, _, _) = agent.spawn_native(&permit, &spec, &ctx);
        assert_eq!(effect2.result, "no_effect");
        assert_eq!(effect2.reason, "permit_mismatch");
        assert!(agent.child_pid(&"exec-refuse".to_string()).is_none());

        // empty live_guard
        ctx.artifact.digest = permit.expected.artifact.digest.clone();
        ctx.lock.live_guard.clear();
        let (effect3, _, _) = agent.spawn_native(&permit, &spec, &ctx);
        assert_eq!(effect3.result, "no_effect");
        assert_eq!(effect3.reason, "lock_not_held");
        assert!(agent.child_pid(&"exec-refuse".to_string()).is_none());

        // binary missing: OS error reason, no child registered
        let mut spec_missing = spec.clone();
        spec_missing.id = "proj-1#missing".into();
        spec_missing.artifact.path = "/nonexistent/qurm-no-such-binary".into();
        spec_missing.artifact.argv = vec!["/nonexistent/qurm-no-such-binary".into()];
        let permit_missing = permit_for(&spec_missing, "exec-missing", 3);
        let ctx_missing = actuation_ctx(&spec_missing, "exec-missing", 3);
        let (effect4, obs4, evidence4) =
            agent.spawn_native(&permit_missing, &spec_missing, &ctx_missing);
        assert_eq!(effect4.result, "no_effect");
        assert!(!effect4.reason.is_empty());
        assert!(obs4.error.is_some());
        assert_eq!(evidence4.kind, "");
        assert!(agent.child_pid(&"exec-missing".to_string()).is_none());
    }

    #[test]
    fn process_spawn_ready_and_stop_round_trip_and_stop_refusals() {
        let mut agent = NativeAgent::new();
        let spec = process_spec("/bin/sleep", Some("30"));
        let exec = "exec-proc-1";
        let permit = permit_for(&spec, exec, 1);
        let ctx = actuation_ctx(&spec, exec, 1);

        let (effect, _obs, spawn_evidence) = agent.spawn_native(&permit, &spec, &ctx);
        assert_eq!(effect.result, "effect");
        assert_eq!(spawn_evidence.kind, "SpawnReceipt");
        assert_eq!(spawn_evidence.target, exec);
        let pid = agent.child_pid(&exec.to_string()).expect("spawned pid");
        assert!(pid > 0);

        // Ready with child readiness: registry alive + SpawnReceipt evidence.
        let execution = execution_for(exec, &spec);
        let check = agent.check_ready(&execution, &spec, &[spawn_evidence]);
        assert_eq!(check.liveness, "alive");
        assert!(check.healthy, "reason={}", check.reason);
        assert_eq!(check.reason, "ready");
        assert!(check
            .claims
            .iter()
            .any(|c| c.kind == "identity" && c.verdict == "confirmed"));
        assert!(check
            .claims
            .iter()
            .any(|c| c.kind == "ownership" && c.verdict == "confirmed"));

        // Refusal 1: unconfirmed ownership claim -> no signal, child stays alive.
        let mut bad_check = check.clone();
        for c in &mut bad_check.claims {
            if c.kind == "ownership" {
                c.verdict = "unknown".into();
            }
        }
        let (refused, _) = agent.stop_native(&target_for(exec, exec), &bad_check, &permit);
        assert_eq!(refused.result, "no_effect");
        assert_eq!(refused.reason, "ownership_unconfirmed");
        assert!(agent.child_exited(&exec.to_string()).is_none());

        // Refusal 2: execution not in registry (even if check is forged confirmed).
        let other_client = confirmed_check("exec-other");
        let target_other = target_for("exec-other", "exec-other");
        let permit_other = permit_for(&spec, "exec-other", 1);
        let (refused2, _) = agent.stop_native(&target_other, &other_client, &permit_other);
        assert_eq!(refused2.result, "no_effect");
        assert_eq!(refused2.reason, "ownership_unconfirmed");

        // Refusal 3: handle_key does not equal execution id.
        let (refused3, _) = agent.stop_native(&target_for(exec, "spoofed-key"), &check, &permit);
        assert_eq!(refused3.result, "no_effect");
        assert_eq!(refused3.reason, "ownership_unconfirmed");
        assert!(agent.child_exited(&exec.to_string()).is_none());

        // Refusal 4: emergency stop with persistence error and unconfirmed check.
        let emerg = EmergencyStop {
            target: target_for(exec, exec),
            stop_goal: Desired {
                run: "run-1".into(),
                generation: 2,
                target: "stopped".into(),
                targets: Vec::new(),
                cause: "test".into(),
            },
            persistence_error: "store unavailable".into(),
        };
        let (em_effect, _em_obs, em_report) =
            agent.stop_native_emergency(&emerg, &bad_check);
        assert_eq!(em_effect.result, "no_effect");
        assert_eq!(em_report.exit_code, 6);
        assert!(em_report
            .diagnostics
            .iter()
            .any(|d| d.code == "persistence_failed"
                && d.message.contains("store unavailable")));
        assert!(agent.child_exited(&exec.to_string()).is_none());

        // Valid stop: SIGTERM -> effect, liveness exited.
        let (stopped, stop_obs) = agent.stop_native(&target_for(exec, exec), &check, &permit);
        assert_eq!(stopped.result, "effect");
        assert_eq!(stopped.reason, "stopped");
        assert_eq!(stop_obs.attribute, "liveness");
        assert_eq!(stop_obs.value.as_deref(), Some("exited"));
        let exit = agent.child_exited(&exec.to_string());
        assert!(exit.is_some());
        let (_code, signal) = exit.unwrap();
        assert_eq!(signal, Some(15));

        // Stopping again: registry child already exited -> no_effect.
        let (again, _) = agent.stop_native(&target_for(exec, exec), &check, &permit);
        assert_eq!(again.result, "no_effect");
        assert_eq!(again.reason, "already_exited");
    }

    #[test]
    fn postgres_binding_requires_postmaster_pid_and_tcp() {
        let mut agent = NativeAgent::new();
        let tmp = unique_tmp("binding");
        let data = tmp.join("data");
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join("PG_VERSION"), "17\n").unwrap();
        fs::write(tmp.join(".qurm-system-id"), "1234567890\n").unwrap();

        let probe = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = probe.local_addr().unwrap().port() as i64;
        drop(probe);

        // Use a real registry child (sleep) with a spawn-time port association.
        let mut proc_spec = process_spec("/bin/sleep", Some("30"));
        proc_spec.lifecycle.port = Some(port);
        let exec = "exec-pg-proof";
        let permit_proc = permit_for(&proc_spec, exec, 1);
        let ctx_proc = actuation_ctx(&proc_spec, exec, 1);
        let (spawn_effect, _, spawn_evidence) =
            agent.spawn_native(&permit_proc, &proc_spec, &ctx_proc);
        assert_eq!(spawn_effect.result, "effect");
        let child_pid = agent.child_pid(&exec.to_string()).unwrap();

        let mut pg_spec = postgres_spec(data.to_str().unwrap(), "17");
        pg_spec.lifecycle.port = Some(port);
        let mut execution = execution_for(exec, &pg_spec);
        execution.port = Some(port);
        let storage_ev = storage_identity_evidence(exec.to_string(), &pg_spec);
        let evidence = vec![spawn_evidence, storage_ev];

        // (a) missing postmaster.pid -> binding unknown
        let check_missing = agent.check_ready(&execution, &pg_spec, &evidence);
        assert!(!check_missing.healthy);
        assert_eq!(check_missing.reason, "postmaster_pid_missing");
        assert_eq!(
            check_missing
                .claims
                .iter()
                .find(|c| c.kind == "binding")
                .unwrap()
                .verdict,
            "unknown"
        );

        // (a) PID mismatch -> binding unknown
        fs::write(
            data.join("postmaster.pid"),
            format!("{}\n", child_pid + 1),
        )
        .unwrap();
        let check_mismatch = agent.check_ready(&execution, &pg_spec, &evidence);
        assert!(!check_mismatch.healthy);
        assert_eq!(check_mismatch.reason, "postmaster_pid_mismatch");
        assert_eq!(
            check_mismatch
                .claims
                .iter()
                .find(|c| c.kind == "binding")
                .unwrap()
                .verdict,
            "unknown"
        );

        // (a) PID matches, (b) no TCP listener -> tcp_connect_failed
        fs::write(
            data.join("postmaster.pid"),
            format!("{}\n", child_pid),
        )
        .unwrap();
        let check_tcp = agent.check_ready(&execution, &pg_spec, &evidence);
        assert!(!check_tcp.healthy);
        assert_eq!(check_tcp.reason, "tcp_connect_failed");
        assert_eq!(
            check_tcp
                .claims
                .iter()
                .find(|c| c.kind == "binding")
                .unwrap()
                .verdict,
            "unknown"
        );

        // Matching pid + listener owned by the test process (not the registry
        // child) reaches the lsof listener-PID check. Without lsof it is
        // unavailable; with lsof the PID mismatch keeps binding unknown.
        let listener = TcpListener::bind(("127.0.0.1", port as u16)).unwrap();
        let check_next = agent.check_ready(&execution, &pg_spec, &evidence);
        assert!(!check_next.healthy);
        if is_executable(Path::new("/usr/sbin/lsof")) {
            assert_eq!(check_next.reason, "port_listener_mismatch");
        } else {
            assert_eq!(check_next.reason, "lsof_unavailable");
        }
        assert_ne!(
            check_next
                .claims
                .iter()
                .find(|c| c.kind == "binding")
                .unwrap()
                .verdict,
            "confirmed"
        );
        drop(listener);

        // Direct TCP probe check: live listener succeeds, closed port fails.
        let probe2 = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let p2 = probe2.local_addr().unwrap().port() as i64;
        assert!(tcp_probe(p2, Duration::from_millis(200)).is_ok());
        drop(probe2);
        assert!(tcp_probe(p2, Duration::from_millis(200)).is_err());

        // Cleanup child via normal stop.
        let (stopped, _) = agent.stop_native(
            &target_for(exec, exec),
            &confirmed_check(exec),
            &permit_proc,
        );
        assert_eq!(stopped.result, "effect");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn lsof_listener_pid_parsing_and_matching() {
        let sample = "COMMAND   PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n\
postgres 1234 alice 5u IPv4 0x1 0t0 TCP 127.0.0.1:5432 (LISTEN)\n\
postgres 1234 alice 6u IPv6 0x2 0t0 TCP [::1]:5432 (LISTEN)\n";
        assert_eq!(parse_lsof_listen_pids(sample), vec![1234]);
        assert!(listener_pid_verdict(sample, 1234).is_ok());
        assert_eq!(
            listener_pid_verdict(sample, 999),
            Err("port_listener_mismatch")
        );
        assert_eq!(listener_pid_verdict("", 1234), Err("port_listener_missing"));
        let mixed = "COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\n\
postgres 1234 alice 5u IPv4 0x1 0t0 TCP 127.0.0.1:5432 (LISTEN)\n\
other 5678 bob 5u IPv4 0x2 0t0 TCP 127.0.0.1:5432 (LISTEN)\n";
        assert_eq!(
            listener_pid_verdict(mixed, 1234),
            Err("port_listener_mismatch")
        );
    }

    #[test]
    fn stderr_tail_forwards_and_keeps_last_bytes() {
        let agent = NativeAgent::new();

        // Small bind-failure output is retained by stderr_tail.
        let mut cmd = Command::new("/bin/sh");
        cmd.arg("-c")
            .arg("printf 'could not bind\\nAddress already in use\\n' >&2")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        let stderr = child.stderr.take().unwrap();
        attach_stderr_forwarder(
            stderr,
            "exec-bind".to_string(),
            Arc::clone(&agent.stderr_tails),
        );
        let _ = child.wait();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let tail = agent.stderr_tail(&"exec-bind".to_string());
            if tail.contains("could not bind") && tail.contains("Address already in use") {
                break;
            }
            if Instant::now() >= deadline {
                panic!("stderr tail not populated: {:?}", tail);
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        // Large output keeps only the last STDERR_TAIL_MAX bytes.
        let mut cmd2 = Command::new("/bin/sh");
        cmd2.arg("-c")
            .arg("printf 'BEGIN-SENTINEL\\n' >&2; i=0; while [ $i -lt 400 ]; do printf '0123456789abcdef\\n' >&2; i=$((i+1)); done")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        let mut child2 = cmd2.spawn().unwrap();
        let stderr2 = child2.stderr.take().unwrap();
        attach_stderr_forwarder(
            stderr2,
            "exec-big".to_string(),
            Arc::clone(&agent.stderr_tails),
        );
        let _ = child2.wait();
        let deadline2 = Instant::now() + Duration::from_secs(3);
        loop {
            let tail = agent.stderr_tail(&"exec-big".to_string());
            if tail.len() == STDERR_TAIL_MAX && !tail.contains("BEGIN-SENTINEL") {
                break;
            }
            if Instant::now() >= deadline2 {
                panic!("stderr tail not truncated: len={}", tail.len());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let tail = agent.stderr_tail(&"exec-big".to_string());
        assert!(tail.contains("0123456789abcdef"));
        assert!(!tail.contains("BEGIN-SENTINEL"));
        assert!(agent.stderr_tail(&"never-spawned".to_string()).is_empty());
    }

    #[test]
    fn recovery_socket_distinguishes_live_listener_from_stale_socket_file() {
        let dir = create_postgres_socket_dir().unwrap();
        let host = dir.to_str().unwrap();
        let path = dir.join(".s.PGSQL.5432");
        assert!(recovery_socket_released(host, 5432));
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
        assert!(!recovery_socket_released(host, 5432));
        drop(listener);
        assert!(path.exists());
        assert!(recovery_socket_released(host, 5432));
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn postgres_socket_directories_are_short_private_and_distinct() {
        let first = create_postgres_socket_dir().unwrap();
        let second = create_postgres_socket_dir().unwrap();
        assert_ne!(first, second);
        for path in [&first, &second] {
            assert_eq!(path.parent(), Some(Path::new("/tmp")));
            assert!(path.join(".s.PGSQL.65535").as_os_str().len() <= 103);
            assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o700);
            fs::remove_dir(path).unwrap();
        }
    }

    #[test]
    fn psql_uses_private_pgpass_not_password_env() {
        let tmp = unique_tmp("pgpass");
        let data = tmp.join("data");
        let secret = SecretFile {
            database: "postgres".into(),
            user: "qurm".into(),
            password: "deadbeefcafebabe".into(),
        };
        let pgpass_path = write_pgpass(&data, Path::new("/tmp/qpg.example"), 55432, &secret).unwrap();
        assert_eq!(pgpass_path, tmp.join(".qurm-pgpass"));
        let mode = fs::metadata(&pgpass_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(
            fs::read_to_string(&pgpass_path).unwrap(),
            "127.0.0.1:55432:postgres:qurm:deadbeefcafebabe\n/tmp/qpg.example:55432:postgres:qurm:deadbeefcafebabe\n"
        );

        // Fake psql verifies PGPASSWORD is absent, PGPASSFILE points at the
        // 0600 file, and -h carries the requested Unix socket host.
        let fake = tmp.join("fake-psql");
        fs::write(
            &fake,
            "#!/bin/sh\nif [ -n \"$PGPASSWORD\" ]; then echo PGPASSWORD_SET; exit 2; fi\nif [ -z \"$PGPASSFILE\" ]; then echo NO_PGPASSFILE; exit 3; fi\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = \"-h\" ]; then echo \"HOST:$2\"; shift 2; else shift; fi\ndone\ncat \"$PGPASSFILE\"\n",
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        let socketdir = PathBuf::from("/tmp/qpg.example");
        let host = socketdir.to_string_lossy().to_string();
        let output = run_psql(
            &fake,
            &host,
            55432,
            &secret,
            "SELECT 1",
            Duration::from_secs(2),
            &pgpass_path,
        )
        .unwrap();
        assert!(output.contains(&format!("HOST:{}", host)));
        assert!(output.contains("127.0.0.1:55432:postgres:qurm:deadbeefcafebabe"));
        assert!(output.contains("/tmp/qpg.example:55432:postgres:qurm:deadbeefcafebabe"));
        assert!(!output.contains("PGPASSWORD_SET"));
        assert!(!output.contains("NO_PGPASSFILE"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn psql_b05_b06_checks_system_id_and_select1() {
        let tmp = unique_tmp("b05b06");
        let data = tmp.join("data");
        let secret = SecretFile {
            database: "postgres".into(),
            user: "qurm".into(),
            password: "deadbeefcafebabe".into(),
        };
        let pgpass_path = write_pgpass(&data, Path::new("/tmp/qpg.example"), 55432, &secret).unwrap();
        let fake = tmp.join("fake-psql-b05");
        fs::write(
            &fake,
            "#!/bin/sh\nprev=\"\"\nsql=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"-c\" ]; then sql=\"$a\"; fi\n  prev=\"$a\"\ndone\ncase \"$sql\" in\n  *pg_control_system*) echo 4242 ;;\n  *\"SELECT 1\"*) echo 1 ;;\n  *) echo bad; exit 1 ;;\nesac\n",
        )
        .unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        let ok = psql_b05_b06(
            &fake,
            "127.0.0.1",
            55432,
            &secret,
            "4242",
            Duration::from_secs(2),
            &pgpass_path,
            "",
        );
        assert_eq!(ok, (true, true, String::new()));
        let mismatch = psql_b05_b06(
            &fake,
            "127.0.0.1",
            55432,
            &secret,
            "9999",
            Duration::from_secs(2),
            &pgpass_path,
            "unix_",
        );
        assert_eq!(
            mismatch,
            (false, false, "unix_system_id_mismatch".to_string())
        );
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn psql_timeout_kills_child_and_returns_reason() {
        let tmp = unique_tmp("psql-timeout");
        let data = tmp.join("data");
        let secret = SecretFile {
            database: "postgres".into(),
            user: "qurm".into(),
            password: "deadbeefcafebabe".into(),
        };
        let pgpass_path = write_pgpass(&data, Path::new("/tmp/qpg.example"), 55432, &secret).unwrap();
        let fake = tmp.join("fake-psql-sleep");
        fs::write(&fake, "#!/bin/sh\nexec sleep 5\n").unwrap();
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o700)).unwrap();
        let start = Instant::now();
        let res = run_psql(
            &fake,
            "127.0.0.1",
            55432,
            &secret,
            "SELECT 1",
            Duration::from_millis(150),
            &pgpass_path,
        );
        assert_eq!(res, Err("psql_timeout"));
        assert!(start.elapsed() < Duration::from_secs(3));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn snapshot_classification_dead_reused_and_alive() {
        let snap = ProcIdentity { pid: 4242, start_us: 1_700_000_000_000_000, comm: "postgres".into(), boot_us: 100 };
        let same = snap.clone();
        // Still the same live entity: never treated as exited.
        assert_eq!(classify_snapshot(&snap, 100, Ok(&same)), SnapshotProbe::AliveSame);
        // A query error is not absence.
        assert_eq!(classify_snapshot(&snap, 100, Err(&ProcProbeError::Unknown)), SnapshotProbe::Unknown);
        // pid absent.
        assert_eq!(classify_snapshot(&snap, 100, Err(&ProcProbeError::Absent)), SnapshotProbe::Exited);
        // pid reused by a later process.
        let reused = ProcIdentity { start_us: snap.start_us + 5, ..snap.clone() };
        assert_eq!(classify_snapshot(&snap, 100, Ok(&reused)), SnapshotProbe::Exited);
        // comm changes across execve (wrapper -> payload) but start time does
        // not: still the same live process.
        let other_comm = ProcIdentity { comm: "bun".into(), ..snap.clone() };
        assert_eq!(classify_snapshot(&snap, 100, Ok(&other_comm)), SnapshotProbe::AliveSame);
        // Machine rebooted since the snapshot: every recorded pid is gone.
        assert_eq!(classify_snapshot(&snap, 200, Ok(&same)), SnapshotProbe::Exited);
        // Unknown boot times do not decide by themselves.
        assert_eq!(classify_snapshot(&snap, 0, Ok(&same)), SnapshotProbe::Unknown);
    }

    #[test]
    fn proc_identity_roundtrip_and_self_probe() {
        let me = proc_identity(std::process::id() as i64).expect("self pid must resolve");
        assert_eq!(me.pid, std::process::id() as i64);
        assert!(me.start_us > 0);
        assert!(me.boot_us > 0);
        let back = ProcIdentity::from_json_value(&me.to_json_value()).expect("snapshot json parses");
        assert_eq!(back, me);
        assert!(ProcIdentity::from_json_value("{}").is_none());
        assert!(matches!(proc_identity(-1), Err(ProcProbeError::Unknown)));
    }

    #[test]
    fn stop_deadline_is_internal_and_shortenable() {
        let mut agent = NativeAgent::new();
        agent.set_stop_deadline(Duration::from_millis(10));
        // No child registered: refusal path must not sleep or signal.
        let check = confirmed_check("exec-none");
        let target = target_for("exec-none", "exec-none");
        let spec = process_spec("/bin/sleep", Some("30"));
        let permit = permit_for(&spec, "exec-none", 1);
        let start = Instant::now();
        let (effect, _) = agent.stop_native(&target, &check, &permit);
        assert_eq!(effect.result, "no_effect");
        assert_eq!(effect.reason, "ownership_unconfirmed");
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
