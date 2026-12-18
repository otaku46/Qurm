//! Slice B: observation projection and evidence-based attribution (mod.observer).
use crate::types::*;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};

fn timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:03}", now.as_secs(), now.subsec_millis())
}

fn now_clock_epoch() -> String {
    "system-clock".to_string()
}

/// Project an Execution record into an Observation plus an OwnershipRecord
/// evidence item. OS probing belongs to the Native Agent; this is a pure
/// record projection. Missing phase is preserved as an error, not inferred.
pub fn observe_execution(exec: &Execution) -> (Observation, Evidence) {
    let acquired = timestamp();
    let scope = format!("execution:{}", exec.id);
    let (value, error) = if exec.phase.trim().is_empty() {
        (
            None,
            Some("phase is missing from execution record".to_string()),
        )
    } else {
        (Some(exec.phase.clone()), None)
    };
    let observation = Observation {
        id: None,
        execution: Some(exec.id.clone()),
        attribute: "phase".to_string(),
        value,
        error,
        source: "observer".to_string(),
        method: "record_projection".to_string(),
        acquired: acquired.clone(),
        sequence: None,
        scope: scope.clone(),
        clock_epoch: now_clock_epoch(),
    };
    let evidence = Evidence {
        id: None,
        kind: "OwnershipRecord".to_string(),
        observation_id: None,
        target: exec.id.clone(),
        source: "observer".to_string(),
        acquired,
        scope,
        invalidation_conditions: Vec::new(),
    };
    (observation, evidence)
}

fn evidence_valid(ev: &Evidence, exec: &Execution, ctx: &PlanContext, observations: &[Observation]) -> bool {
    if ev.target != exec.id {
        return false;
    }
    if ev.source.trim().is_empty() || ev.acquired.trim().is_empty() {
        return false;
    }
    let scope_matches = ev.scope == exec.id
        || ev.scope == format!("execution:{}", exec.id)
        || ev.scope == format!("exec:{}", exec.id)
        || (!exec.run.is_empty()
            && (ev.scope == exec.run || ev.scope == format!("run:{}", exec.run)));
    if !scope_matches {
        return false;
    }
    if ev.invalidation_conditions
        .iter()
        .any(|cond| ctx.observations.iter().any(|o| o.attribute == *cond))
    {
        return false;
    }
    if let Some(obs_id) = ev.observation_id.as_deref() {
        let linked = observations
            .iter()
            .chain(ctx.observations.iter())
            .find(|o| o.id.as_deref() == Some(obs_id));
        match linked {
            Some(o) => {
                if o.error.is_some() || !observation_relevant_to_exec(o, &exec.id) {
                    return false;
                }
            }
            None => return false,
        }
    }
    true
}

fn observation_relevant_to_exec(obs: &Observation, exec_id: &str) -> bool {
    if let Some(execution) = obs.execution.as_deref() {
        return execution == exec_id;
    }
    obs.scope == exec_id
        || obs.scope == format!("execution:{exec_id}")
        || obs.scope == format!("exec:{exec_id}")
}

fn evidence_ids(evidence: &[&Evidence]) -> Vec<EvidenceId> {
    evidence
        .iter()
        .filter_map(|ev| ev.id.clone())
        .collect()
}

fn attr_relevant_to_claim(attr: &str, kind: &str) -> bool {
    let exact: &[&str] = match kind {
        "identity" => &["identity", "spawn", "spawn_receipt", "phase"],
        "ownership" => &[
            "ownership",
            "handle",
            "childhandle",
            "child_handle",
            "pid",
            "process",
            "process_identity",
            "phase",
        ],
        "liveness" => &["liveness", "exit", "exit_receipt"],
        "binding" => &[
            "binding",
            "endpoint",
            "endpoint_binding",
            "protocol",
            "protocol_identity",
            "storage",
            "storage_identity",
        ],
        _ => &[],
    };
    exact.contains(&attr)
        || attr.starts_with(&format!("{kind}."))
        || (kind == "binding" && (attr.starts_with("endpoint.") || attr.starts_with("storage.")))
}

fn claim_conflict(obs: &[&Observation], kind: &str) -> bool {
    let relevant: Vec<&Observation> = obs
        .iter()
        .copied()
        .filter(|o| attr_relevant_to_claim(&o.attribute, kind))
        .collect();
    if relevant.iter().any(|o| o.error.is_some()) {
        return true;
    }
    let mut by_attr: std::collections::BTreeMap<&str, BTreeSet<&str>> =
        std::collections::BTreeMap::new();
    for o in relevant {
        if let Some(value) = o.value.as_deref() {
            by_attr
                .entry(o.attribute.as_str())
                .or_default()
                .insert(value);
        }
    }
    by_attr.values().any(|values| values.len() > 1)
}

fn explicit_verdict(obs: &[&Observation], attr: &str) -> Option<&'static str> {
    let mut saw_confirmed = false;
    let mut saw_refuted = false;
    for o in obs {
        if o.attribute != attr || o.error.is_some() {
            continue;
        }
        match o.value.as_deref() {
            Some("confirmed") => saw_confirmed = true,
            Some("refuted") => saw_refuted = true,
            _ => {}
        }
    }
    if saw_confirmed && saw_refuted {
        None
    } else if saw_refuted {
        Some("refuted")
    } else if saw_confirmed {
        Some("confirmed")
    } else {
        None
    }
}

/// Independently evaluate Identity, Ownership, Liveness, and Binding from
/// valid evidence and observations. Missing or conflicting evidence remains
/// unknown; contradictions never collapse into refuted success/failure claims.
pub fn evaluate_claims(
    exec: &Execution,
    ctx: &PlanContext,
    observations: &[Observation],
    evidence: &[Evidence],
) -> CheckResult {
    let assessed_at = timestamp();
    let assumptions: Vec<String> = ctx.assumptions.iter().map(|a| a.id.clone()).collect();

    let relevant_obs: Vec<&Observation> = observations
        .iter()
        .chain(ctx.observations.iter())
        .filter(|o| observation_relevant_to_exec(o, &exec.id))
        .collect();
    let identity_conflict = claim_conflict(&relevant_obs, "identity");
    let ownership_conflict = claim_conflict(&relevant_obs, "ownership");
    let liveness_conflict = claim_conflict(&relevant_obs, "liveness");
    let binding_conflict = claim_conflict(&relevant_obs, "binding");
    let any_conflict =
        identity_conflict || ownership_conflict || liveness_conflict || binding_conflict;

    let valid: Vec<&Evidence> = evidence
        .iter()
        .filter(|ev| evidence_valid(ev, exec, ctx, observations))
        .collect();

    let by_kind = |kinds: &[&str]| -> Vec<&Evidence> {
        valid
            .iter()
            .copied()
            .filter(|ev| kinds.iter().any(|k| *k == ev.kind))
            .collect()
    };

    let identity_ev = by_kind(&["ChildHandle", "SpawnReceipt"]);
    let ownership_ev = by_kind(&["ChildHandle"]);
    let binding_ev = by_kind(&["EndpointBinding"]);
    let protocol_ev = by_kind(&["ProtocolIdentity"]);

    let identity_verdict = if identity_conflict {
        "unknown"
    } else if explicit_verdict(&relevant_obs, "identity") == Some("refuted") {
        "refuted"
    } else if !identity_ev.is_empty() {
        "confirmed"
    } else {
        "unknown"
    };

    let ownership_verdict = if ownership_conflict {
        "unknown"
    } else if explicit_verdict(&relevant_obs, "ownership") == Some("refuted") {
        "refuted"
    } else if !ownership_ev.is_empty() {
        "confirmed"
    } else {
        "unknown"
    };

    let binding_verdict = if binding_conflict {
        "unknown"
    } else if explicit_verdict(&relevant_obs, "binding") == Some("refuted") {
        "refuted"
    } else if !binding_ev.is_empty() {
        "confirmed"
    } else {
        "unknown"
    };

    // Liveness is driven only by liveness observations, never by handles or
    // other evidence kinds.
    let liveness = if liveness_conflict {
        "unknown".to_string()
    } else {
        let mut vals: BTreeSet<&str> = BTreeSet::new();
        let mut had_error = false;
        for o in &relevant_obs {
            if o.attribute == "liveness" {
                if o.error.is_some() {
                    had_error = true;
                }
                if let Some(v) = o.value.as_deref() {
                    if v == "alive" || v == "exited" {
                        vals.insert(v);
                    } else {
                        vals.insert("unknown");
                    }
                }
            }
        }
        if had_error || vals.len() != 1 {
            "unknown".to_string()
        } else {
            vals.into_iter().next().unwrap().to_string()
        }
    };

    let liveness_verdict = if liveness_conflict || liveness == "unknown" {
        "unknown"
    } else if liveness == "alive" {
        "confirmed"
    } else {
        // Liveness proposition is "the entity is alive"; observed exit refutes it.
        "refuted"
    };

    let mk_claim = |kind: &str, verdict: &str, evs: Vec<&Evidence>| Claim {
        kind: kind.to_string(),
        execution: exec.id.clone(),
        subject: exec.id.clone(),
        verdict: verdict.to_string(),
        evidence: evidence_ids(&evs),
        assumptions: assumptions.clone(),
        assessed_at: assessed_at.clone(),
    };

    let claims = vec![
        mk_claim("identity", identity_verdict, identity_ev.clone()),
        mk_claim("ownership", ownership_verdict, ownership_ev.clone()),
        mk_claim("liveness", liveness_verdict, Vec::new()),
        mk_claim("binding", binding_verdict, binding_ev.clone()),
    ];

    let authenticated = !any_conflict
        && relevant_obs.iter().any(|o| {
            o.attribute == "authenticated" && o.error.is_none() && o.value.as_deref() == Some("true")
        });
    let protocol_match = !binding_conflict
        && (!protocol_ev.is_empty()
            || relevant_obs.iter().any(|o| {
                o.attribute == "protocol_match"
                    && o.error.is_none()
                    && o.value.as_deref() == Some("true")
            }));

    let all_claims_confirmed =
        identity_verdict == "confirmed"
            && ownership_verdict == "confirmed"
            && liveness_verdict == "confirmed"
            && binding_verdict == "confirmed";
    let healthy_default = all_claims_confirmed && liveness == "alive";
    let healthy = if any_conflict {
        false
    } else {
        let healthy_vals: BTreeSet<&str> = relevant_obs
            .iter()
            .filter(|o| o.attribute == "healthy" && o.error.is_none())
            .filter_map(|o| o.value.as_deref())
            .collect();
        if healthy_vals.contains("true") && healthy_vals.len() == 1 {
            true
        } else if healthy_vals.contains("false") {
            false
        } else {
            healthy_default
        }
    };

    let mut reasons: Vec<String> = Vec::new();
    if any_conflict {
        reasons.push("conflict: contradictory observations".to_string());
    }
    if identity_verdict == "unknown" {
        reasons.push("identity not confirmed (need valid ChildHandle or SpawnReceipt)".to_string());
    }
    if ownership_verdict == "unknown" {
        reasons.push("ownership not confirmed (need valid ChildHandle without conflict)".to_string());
    }
    if liveness == "unknown" {
        reasons.push("liveness unknown (need liveness=alive|exited observation)".to_string());
    }
    if binding_verdict == "unknown" {
        reasons.push(
            "binding not confirmed (need valid EndpointBinding; ProtocolIdentity/StorageIdentity alone are insufficient)"
                .to_string(),
        );
    }
    let reason = if reasons.is_empty() {
        "all checked claims confirmed".to_string()
    } else {
        reasons.join("; ")
    };

    CheckResult {
        execution: exec.id.clone(),
        claims,
        liveness,
        authenticated,
        protocol_match,
        healthy,
        reason,
    }
}

fn belongs_to_exec(obs: &Observation, exec_id: &str) -> bool {
    observation_relevant_to_exec(obs, exec_id)
}

fn ownership_for_exec(
    exec: &Execution,
    view: &ReadView,
    ctx: &PlanContext,
    evidence: &[Evidence],
) -> (String, Vec<EvidenceId>, bool) {
    let obs: Vec<&Observation> = view
        .observations
        .iter()
        .chain(ctx.observations.iter())
        .filter(|o| belongs_to_exec(o, &exec.id))
        .collect();
    if claim_conflict(&obs, "ownership") {
        return ("unknown".to_string(), Vec::new(), true);
    }
    if explicit_verdict(&obs, "ownership") == Some("refuted") {
        return ("refuted".to_string(), Vec::new(), false);
    }
    let child: Vec<&Evidence> = evidence
        .iter()
        .filter(|ev| {
            ev.kind == "ChildHandle"
                && evidence_valid(ev, exec, ctx, &view.observations)
        })
        .collect();
    if !child.is_empty() {
        return ("confirmed".to_string(), evidence_ids(&child), false);
    }
    ("unknown".to_string(), Vec::new(), false)
}

fn liveness_for_exec(exec_id: &str, view: &ReadView, ctx: &PlanContext) -> (String, Vec<String>, bool) {
    let obs: Vec<&Observation> = view
        .observations
        .iter()
        .chain(ctx.observations.iter())
        .filter(|o| belongs_to_exec(o, exec_id))
        .collect();
    if claim_conflict(&obs, "liveness") {
        return ("unknown".to_string(), Vec::new(), true);
    }
    let mut vals: BTreeSet<String> = BTreeSet::new();
    let mut ids = Vec::new();
    for o in obs {
        if o.attribute == "liveness" {
            if o.error.is_some() {
                return ("unknown".to_string(), Vec::new(), true);
            }
            if let Some(v) = o.value.as_deref() {
                if v == "alive" || v == "exited" || v == "unknown" {
                    vals.insert(v.to_string());
                    if let Some(id) = o.id.clone() {
                        ids.push(id);
                    }
                }
            }
        }
    }
    if vals.len() != 1 {
        return ("unknown".to_string(), Vec::new(), false);
    }
    let v = vals.into_iter().next().unwrap();
    (v, ids, false)
}

fn recovery_scope_matches(
    obs: &Observation,
    run_id: Option<&str>,
    project: Option<&str>,
) -> bool {
    match (run_id, project) {
        (Some(r), Some(p)) => obs.scope == r || obs.scope == p,
        (Some(r), None) => obs.scope == r,
        (None, Some(p)) => obs.scope == p,
        (None, None) => true,
    }
}

fn timestamp_ge(a: &str, b: &str) -> bool {
    match (a.trim().parse::<f64>(), b.trim().parse::<f64>()) {
        (Ok(x), Ok(y)) => x >= y,
        _ => {
            // Older journal entries mix epoch seconds with UTC timestamps.
            let utc = |value: &str| value.trim().parse::<i64>().ok().map(crate::native::format_utc);
            let a_utc = utc(a);
            let b_utc = utc(b);
            a_utc.as_deref().unwrap_or(a) >= b_utc.as_deref().unwrap_or(b)
        }
    }
}

fn latest_observation_acquired(view: &ReadView) -> Option<&str> {
    let mut latest: Option<&str> = None;
    for obs in &view.observations {
        if obs.acquired.is_empty() {
            continue;
        }
        latest = Some(match latest {
            Some(current) if timestamp_ge(current, &obs.acquired) => current,
            _ => obs.acquired.as_str(),
        });
    }
    latest
}

fn recovery_condition_from_obs(
    kind: &str,
    attr: &str,
    view: &ReadView,
    ctx: &PlanContext,
    run_id: Option<&str>,
    project: Option<&str>,
    steps: Vec<&str>,
) -> RecoveryCondition {
    // Only the current evaluation inputs satisfy recovery conditions; persisted
    // observations in the ReadView are history and must not authorise a resume.
    // lock_held additionally requires a live lock probe no older than the
    // newest observation already in the view.
    let lock_requires_fresh_probe = kind == "lock_held";
    let latest_acquired = latest_observation_acquired(view);
    let relevant: Vec<&Observation> = ctx
        .observations
        .iter()
        .filter(|o| {
            if o.attribute != attr || !recovery_scope_matches(o, run_id, project) {
                return false;
            }
            if lock_requires_fresh_probe {
                if o.source != "live_lock_probe" {
                    return false;
                }
                if let Some(latest) = latest_acquired {
                    if !timestamp_ge(&o.acquired, latest) {
                        return false;
                    }
                }
            }
            true
        })
        .collect();

    let mut obs_ids = Vec::new();
    let mut values: BTreeSet<&str> = BTreeSet::new();
    let mut error_or_missing = false;
    for o in &relevant {
        if o.error.is_some() {
            error_or_missing = true;
        }
        match o.value.as_deref() {
            Some(v) => {
                values.insert(v);
            }
            None => error_or_missing = true,
        }
        if let Some(id) = o.id.clone() {
            obs_ids.push(id);
        }
    }
    let confirmed = !relevant.is_empty()
        && !error_or_missing
        && values.len() == 1
        && values.iter().all(|v| *v == "confirmed");

    let (verdict, reason_code) = if confirmed {
        ("confirmed", format!("{kind}_confirmed"))
    } else {
        ("unknown", format!("{kind}_unconfirmed"))
    };

    RecoveryCondition {
        kind: kind.to_string(),
        verdict: verdict.to_string(),
        observations: obs_ids,
        evidence: Vec::new(),
        reason_code,
        verification_steps: steps.into_iter().map(|s| s.to_string()).collect(),
        previous_exits: Vec::new(),
    }
}

fn exit_receipt_valid(
    ev: &Evidence,
    exec: &Execution,
    view: &ReadView,
    ctx: &PlanContext,
) -> bool {
    if ev.kind != "ExitReceipt" || !evidence_valid(ev, exec, ctx, &view.observations) {
        return false;
    }
    let Some(obs_id) = ev.observation_id.as_deref() else {
        return false;
    };
    let obs = view
        .observations
        .iter()
        .chain(ctx.observations.iter())
        .find(|o| o.id.as_deref() == Some(obs_id));
    let Some(obs) = obs else {
        return false;
    };
    if obs.error.is_some() || !belongs_to_exec(obs, &exec.id) {
        return false;
    }
    obs.attribute == "liveness" && obs.value.as_deref() == Some("exited")
}

fn confirmed_not_spawned(
    exec_id: &str,
    view: &ReadView,
    ctx: &PlanContext,
) -> (bool, Vec<ObservationId>) {
    let obs: Vec<&Observation> = view
        .observations
        .iter()
        .chain(ctx.observations.iter())
        .filter(|o| belongs_to_exec(o, exec_id) && o.attribute == "attempt_result")
        .collect();
    if obs.is_empty() {
        return (false, Vec::new());
    }
    let mut ids = Vec::new();
    let mut values = BTreeSet::new();
    for o in &obs {
        if o.error.is_some() {
            return (false, Vec::new());
        }
        match o.value.as_deref() {
            Some(v) => {
                values.insert(v);
            }
            None => return (false, Vec::new()),
        }
        if let Some(id) = o.id.clone() {
            ids.push(id);
        }
    }
    let ok = values.len() == 1 && values.iter().all(|v| *v == "no_effect");
    if ok {
        (true, ids)
    } else {
        (false, Vec::new())
    }
}

fn explicit_liveness_observed(exec_id: &str, view: &ReadView, ctx: &PlanContext) -> bool {
    view.observations
        .iter()
        .chain(ctx.observations.iter())
        .any(|o| belongs_to_exec(o, exec_id) && o.attribute == "liveness")
}

fn build_previous_exited(
    view: &ReadView,
    ctx: &PlanContext,
    evidence: &[Evidence],
) -> RecoveryCondition {
    let mut checks = Vec::new();
    let mut all_confirmed = true;
    let mut aggregated_evidence = Vec::new();
    let mut aggregated_observations = Vec::new();

    for exec in &view.executions {
        let (ownership, _own_ev, _own_conflict) = ownership_for_exec(exec, view, ctx, evidence);
        let mut obs_for_exec: Vec<&Observation> = view
            .observations
            .iter()
            .chain(ctx.observations.iter())
            .filter(|o| belongs_to_exec(o, &exec.id))
            .collect();
        obs_for_exec.sort_by_key(|o| o.sequence.unwrap_or(0));

        let exit_obs_ids: Vec<ObservationId> = obs_for_exec
            .iter()
            .filter(|o| o.attribute == "liveness" && o.value.as_deref() == Some("exited"))
            .filter_map(|o| o.id.clone())
            .collect();

        let exit_receipts: Vec<&Evidence> = evidence
            .iter()
            .filter(|ev| exit_receipt_valid(ev, exec, view, ctx))
            .collect();
        let (not_spawned_confirmed, not_spawned_obs) = confirmed_not_spawned(&exec.id, view, ctx);

        let (verdict, outcome, ev_ids, obs_ids) = if ownership == "refuted" {
            // A refuted target's exit evidence cannot confirm the old execution.
            ("unknown", "unknown", Vec::new(), Vec::new())
        } else if !exit_receipts.is_empty() {
            let ev_ids = evidence_ids(&exit_receipts);
            let mut obs_ids = exit_obs_ids.clone();
            for ev in &exit_receipts {
                if let Some(oid) = ev.observation_id.clone() {
                    if !obs_ids.contains(&oid) {
                        obs_ids.push(oid);
                    }
                }
            }
            ("confirmed", "exited", ev_ids, obs_ids)
        } else if not_spawned_confirmed {
            ("confirmed", "not_spawned", Vec::new(), not_spawned_obs)
        } else {
            ("unknown", "unknown", Vec::new(), Vec::new())
        };

        if verdict != "confirmed" {
            all_confirmed = false;
        }
        for id in &ev_ids {
            if !aggregated_evidence.contains(id) {
                aggregated_evidence.push(id.clone());
            }
        }
        for id in &obs_ids {
            if !aggregated_observations.contains(id) {
                aggregated_observations.push(id.clone());
            }
        }
        checks.push(PreviousExitCheck {
            execution: exec.id.clone(),
            verdict: verdict.to_string(),
            outcome: outcome.to_string(),
            evidence: ev_ids,
            observations: obs_ids,
        });
    }

    let (verdict, reason_code) = if all_confirmed {
        ("confirmed", "previous_exited_confirmed")
    } else {
        ("unknown", "previous_exited_unconfirmed")
    };

    RecoveryCondition {
        kind: "previous_exited".to_string(),
        verdict: verdict.to_string(),
        observations: aggregated_observations,
        evidence: aggregated_evidence,
        reason_code: reason_code.to_string(),
        verification_steps: vec![
            "inspect each previous ExecutionId and match exit receipts or not-spawned evidence to that ID".to_string(),
            "do not use evidence for a different execution or a refuted target to confirm exit".to_string(),
        ],
        previous_exits: checks,
    }
}

/// Evaluate the five recovery conditions, attribution disposition, and the
/// corresponding Decision. All conditions must be confirmed before resuming;
/// missing or conflicting evidence keeps the result deferred.
pub fn evaluate_recovery(
    view: &ReadView,
    evidence: &[Evidence],
    ctx: &PlanContext,
) -> (Recovery, Decision) {
    let run_id = view
        .run
        .as_ref()
        .map(|r| r.id.clone())
        .or_else(|| view.desired.as_ref().map(|d| d.run.clone()))
        .or_else(|| ctx.desired.as_ref().map(|d| d.run.clone()));
    let project = view.run.as_ref().map(|r| r.project.clone());
    let run_scope = run_id.as_deref();
    let project_scope = project.as_deref();

    let previous = build_previous_exited(view, ctx, evidence);
    let resources = recovery_condition_from_obs(
        "resources_released",
        "recovery.resources_released",
        view,
        ctx,
        run_scope,
        project_scope,
        vec![
            "confirm old executions no longer hold ports, sockets, or exclusive resources",
            "verify required resources are free for the new execution",
        ],
    );
    let storage = recovery_condition_from_obs(
        "storage_safe",
        "recovery.storage_safe",
        view,
        ctx,
        run_scope,
        project_scope,
        vec![
            "verify data area ownership, cluster major version, and completed initialization per R08",
        ],
    );
    let effects = recovery_condition_from_obs(
        "effects_resolved",
        "recovery.effects_resolved",
        view,
        ctx,
        run_scope,
        project_scope,
        vec![
            "inspect unresolved spawn/stop attempts and attempts without recorded results",
            "resolve unknown effects before starting a replacement",
        ],
    );
    let lock = recovery_condition_from_obs(
        "lock_held",
        "recovery.lock_held",
        view,
        ctx,
        run_scope,
        project_scope,
        vec!["acquire the project lock and verify the live guard before resuming"],
    );

    let conditions = vec![previous, resources, storage, effects, lock];
    let all_confirmed = conditions.iter().all(|c| c.verdict == "confirmed")
        && view
            .executions
            .iter()
            .all(|_| conditions[0].verdict == "confirmed");

    // Old entities: refuted (alive/exited/unknown observed) -> protect external;
    // confirmed/unknown alive or unknown observations -> observe only.
    let mut live_refuted = false;
    let mut observe_only = false;
    for exec in &view.executions {
        let (live, _obs_ids, _conflict) = liveness_for_exec(&exec.id, view, ctx);
        let (ownership, _ev, _c) = ownership_for_exec(exec, view, ctx, evidence);
        let observed = explicit_liveness_observed(&exec.id, view, ctx);
        if ownership == "refuted" && (observed || live != "unknown") {
            live_refuted = true;
        } else if (observed && live == "unknown") || live == "alive" {
            observe_only = true;
        }
    }

    let disposition = if live_refuted {
        "protect_external".to_string()
    } else if observe_only {
        "observe_only".to_string()
    } else if all_confirmed {
        "resume".to_string()
    } else {
        "defer".to_string()
    };

    let mut claims = Vec::new();
    for exec in &view.executions {
        let check = evaluate_claims(exec, ctx, &view.observations, evidence);
        claims.extend(check.claims);
    }

    let unconfirmed: Vec<String> = conditions
        .iter()
        .filter(|c| c.verdict != "confirmed")
        .map(|c| c.kind.clone())
        .collect();
    let reason = match disposition.as_str() {
        "resume" => "all recovery conditions confirmed".to_string(),
        "observe_only" => {
            if unconfirmed.is_empty() {
                "old execution is alive; observe only and do not auto-adopt".to_string()
            } else {
                format!(
                    "old execution is alive; observe only; unconfirmed: {}",
                    unconfirmed.join(", ")
                )
            }
        }
        "protect_external" => {
            if unconfirmed.is_empty() {
                "old execution ownership refuted; protect external target".to_string()
            } else {
                format!(
                    "old execution ownership refuted; protect external target; unconfirmed: {}",
                    unconfirmed.join(", ")
                )
            }
        }
        _ => {
            if unconfirmed.is_empty() {
                "recovery deferred".to_string()
            } else {
                format!("unconfirmed: {}", unconfirmed.join(", "))
            }
        }
    };

    let decision_verdict = if disposition == "resume" { "adopt" } else { "defer" };
    let mut decision_obs = Vec::new();
    for c in &conditions {
        for id in &c.observations {
            if !decision_obs.contains(id) {
                decision_obs.push(id.clone());
            }
        }
    }
    let target = run_id
        .clone()
        .or_else(|| project.clone())
        .unwrap_or_default();
    let generation = view
        .desired
        .as_ref()
        .map(|d| d.generation)
        .or_else(|| ctx.desired.as_ref().map(|d| d.generation));
    let plan = view.plan.as_ref().and_then(|p| p.id.clone());

    let recovery = Recovery {
        conditions,
        claims,
        disposition,
    };
    let decision = Decision {
        id: None,
        target,
        generation,
        plan,
        operation: None,
        observations: decision_obs,
        policy: ctx.policy.clone(),
        verdict: decision_verdict.to_string(),
        reason,
        recorded_at: None,
    };
    (recovery, decision)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec(id: &str) -> Execution {
        Execution {
            id: id.to_string(),
            run: "run-1".to_string(),
            instance: "inst-0".to_string(),
            revision: "rev-1".to_string(),
            node: "node-1".to_string(),
            phase: "starting".to_string(),
            port: None,
            measured_artifact: None,
            termination: None,
        }
    }

    fn ctx_with_obs(obs: Vec<Observation>) -> PlanContext {
        PlanContext {
            desired: None,
            observations: obs,
            resources: Vec::new(),
            assumptions: vec![Assumption {
                id: "local-trusted".to_string(),
                scope: "host".to_string(),
                condition: "local trusted user".to_string(),
            }],
            policy: "local-safe-stop/v1".to_string(),
            os: "macos".to_string(),
            arch: "arm64".to_string(),
        }
    }

    fn obs(exec_id: Option<&str>, scope: &str, attr: &str, value: Option<&str>) -> Observation {
        Observation {
            id: Some(format!("obs-{attr}-{}", value.unwrap_or("missing"))),
            execution: exec_id.map(|s| s.to_string()),
            attribute: attr.to_string(),
            value: value.map(|s| s.to_string()),
            error: None,
            source: "test".to_string(),
            method: "test".to_string(),
            acquired: "t".to_string(),
            sequence: None,
            scope: scope.to_string(),
            clock_epoch: "epoch".to_string(),
        }
    }

    fn evidence(id: &str, kind: &str, target: &str) -> Evidence {
        Evidence {
            id: Some(id.to_string()),
            kind: kind.to_string(),
            observation_id: None,
            target: target.to_string(),
            source: "test".to_string(),
            acquired: "t".to_string(),
            scope: format!("execution:{target}"),
            invalidation_conditions: Vec::new(),
        }
    }

    fn exit_observation(exec_id: &str) -> Observation {
        let mut o = obs(
            Some(exec_id),
            &format!("execution:{exec_id}"),
            "liveness",
            Some("exited"),
        );
        o.id = Some(format!("obs-exit-{exec_id}"));
        o
    }

    fn exit_evidence(exec_id: &str) -> Evidence {
        let mut e = evidence(&format!("ev-exit-{exec_id}"), "ExitReceipt", exec_id);
        e.observation_id = Some(format!("obs-exit-{exec_id}"));
        e
    }

    fn base_view(run_id: &str, project: &str, executions: Vec<Execution>) -> ReadView {
        ReadView {
            locations: StorageLocations::empty(),
            run: Some(Run {
                id: run_id.to_string(),
                project: project.to_string(),
                node: "node-1".to_string(),
                plan: "plan-1".to_string(),
                control_endpoint: "/tmp/ctl".to_string(),
                failure: None,
                termination: None,
            }),
            desired: Some(Desired {
                run: run_id.to_string(),
                generation: 2,
                target: "running".to_string(),
                targets: Vec::new(),
                cause: "restart".to_string(),
            }),
            plan: Some(Plan {
                id: Some("plan-1".to_string()),
                digest: "d".to_string(),
                project: project.to_string(),
                decision: None,
                contract_digest: "c".to_string(),
                desired: None,
                ordered: Vec::new(),
                backend: "native".to_string(),
                artifacts: Vec::new(),
                context: PlanSnapshot {
                    observation_ids: Vec::new(),
                    resources: Vec::new(),
                    assumptions: Vec::new(),
                    policy: "local-safe-stop/v1".to_string(),
                    os: "macos".to_string(),
                    arch: "arm64".to_string(),
                },
                checks: Vec::new(),
                schema_version: 1,
            }),
            executions,
            observations: Vec::new(),
            decisions: Vec::new(),
            divergence: Vec::new(),
            store_state: "available".to_string(),
            diagnostics: Vec::new(),
            events: Vec::new(),
        }
    }

    #[test]
    fn observe_execution_projects_phase_and_ownership_record() {
        let e = exec("exec-1");
        let (o, ev) = observe_execution(&e);
        assert_eq!(o.attribute, "phase");
        assert_eq!(o.value.as_deref(), Some("starting"));
        assert!(o.error.is_none());
        assert_eq!(o.execution.as_deref(), Some("exec-1"));
        assert_eq!(ev.kind, "OwnershipRecord");
        assert_eq!(ev.target, "exec-1");

        let mut missing = e.clone();
        missing.phase = "  ".to_string();
        let (o2, _) = observe_execution(&missing);
        assert!(o2.value.is_none());
        assert!(o2.error.is_some());
    }

    #[test]
    fn ownership_requires_child_handle_and_no_conflict() {
        let e = exec("exec-1");
        let ctx = ctx_with_obs(Vec::new());
        let res = evaluate_claims(&e, &ctx, &[], &[]);
        let ownership = res.claims.iter().find(|c| c.kind == "ownership").unwrap();
        assert_eq!(ownership.verdict, "unknown");
        let identity = res.claims.iter().find(|c| c.kind == "identity").unwrap();
        assert_eq!(identity.verdict, "unknown");

        // OwnershipRecord/spawn receipt alone does not confirm ownership.
        let evs = vec![
            evidence("ev-own", "OwnershipRecord", "exec-1"),
            evidence("ev-spawn", "SpawnReceipt", "exec-1"),
        ];
        let res2 = evaluate_claims(&e, &ctx, &[], &evs);
        let ownership2 = res2.claims.iter().find(|c| c.kind == "ownership").unwrap();
        assert_eq!(ownership2.verdict, "unknown");
        let identity2 = res2.claims.iter().find(|c| c.kind == "identity").unwrap();
        assert_eq!(identity2.verdict, "confirmed");

        // ChildHandle confirms identity and ownership.
        let evs = vec![evidence("ev-child", "ChildHandle", "exec-1")];
        let res3 = evaluate_claims(&e, &ctx, &[], &evs);
        assert_eq!(
            res3.claims.iter().find(|c| c.kind == "ownership").unwrap().verdict,
            "confirmed"
        );
        assert_eq!(
            res3.claims.iter().find(|c| c.kind == "identity").unwrap().verdict,
            "confirmed"
        );
    }

    #[test]
    fn conflict_observations_keep_claims_unknown_and_reason_mentions_conflict() {
        let e = exec("exec-1");
        let observations = vec![
            obs(Some("exec-1"), "execution:exec-1", "phase", Some("ready")),
            obs(Some("exec-1"), "execution:exec-1", "phase", Some("failed")),
        ];
        let ctx = ctx_with_obs(Vec::new());
        let evs = vec![
            evidence("ev-child", "ChildHandle", "exec-1"),
            evidence("ev-endpoint", "EndpointBinding", "exec-1"),
        ];
        let res = evaluate_claims(&e, &ctx, &observations, &evs);
        assert!(res.reason.contains("conflict"), "reason: {}", res.reason);
        assert_eq!(
            res.claims.iter().find(|c| c.kind == "ownership").unwrap().verdict,
            "unknown"
        );
        assert_eq!(res.liveness, "unknown");
        assert!(!res.healthy);
    }

    #[test]
    fn binding_requires_endpoint_binding_and_liveness_is_independent() {
        let e = exec("exec-1");
        let obs_alive = vec![obs(
            Some("exec-1"),
            "execution:exec-1",
            "liveness",
            Some("alive"),
        )];
        let ctx = ctx_with_obs(Vec::new());
        let evs = vec![
            evidence("ev-child", "ChildHandle", "exec-1"),
            evidence("ev-proto", "ProtocolIdentity", "exec-1"),
            evidence("ev-storage", "StorageIdentity", "exec-1"),
        ];
        let res = evaluate_claims(&e, &ctx, &obs_alive, &evs);
        assert_eq!(res.liveness, "alive");
        assert_eq!(
            res.claims.iter().find(|c| c.kind == "binding").unwrap().verdict,
            "unknown"
        );
        assert!(!res.healthy);
        assert!(res.reason.contains("EndpointBinding"));

        let mut evs2 = evs;
        evs2.push(evidence("ev-endpoint", "EndpointBinding", "exec-1"));
        let res2 = evaluate_claims(&e, &ctx, &obs_alive, &evs2);
        assert_eq!(
            res2.claims.iter().find(|c| c.kind == "binding").unwrap().verdict,
            "confirmed"
        );
        assert!(res2.healthy, "reason: {}", res2.reason);
    }

    #[test]
    fn invalidated_evidence_is_ignored_and_exited_refutes_liveness() {
        let e = exec("exec-1");
        let ctx = ctx_with_obs(vec![obs(
            None,
            "project-1",
            "process_replaced",
            Some("true"),
        )]);
        let mut child = evidence("ev-child", "ChildHandle", "exec-1");
        child.invalidation_conditions = vec!["process_replaced".to_string()];
        let observations = vec![obs(
            Some("exec-1"),
            "execution:exec-1",
            "liveness",
            Some("exited"),
        )];
        let res = evaluate_claims(&e, &ctx, &observations, &[child]);
        assert_eq!(
            res.claims.iter().find(|c| c.kind == "ownership").unwrap().verdict,
            "unknown"
        );
        assert_eq!(res.liveness, "exited");
        assert_eq!(
            res.claims.iter().find(|c| c.kind == "liveness").unwrap().verdict,
            "refuted"
        );
        assert!(!res.healthy);
    }

    fn recovery_ctx(run_id: &str) -> PlanContext {
        let attrs = [
            "recovery.resources_released",
            "recovery.storage_safe",
            "recovery.effects_resolved",
        ];
        let mut observations: Vec<Observation> = attrs
            .iter()
            .map(|a| obs(None, run_id, a, Some("confirmed")))
            .collect();
        let mut lock = obs(
            None,
            run_id,
            "recovery.lock_held",
            Some("confirmed"),
        );
        lock.source = "live_lock_probe".to_string();
        observations.push(lock);
        PlanContext {
            desired: None,
            observations,
            resources: Vec::new(),
            assumptions: Vec::new(),
            policy: "local-safe-stop/v1".to_string(),
            os: "macos".to_string(),
            arch: "arm64".to_string(),
        }
    }

    #[test]
    fn recovery_resumes_when_all_conditions_confirmed_and_exit_matches() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        view.observations.push(exit_observation("exec-1"));
        let ctx = recovery_ctx("run-1");
        let allowed = vec![exit_evidence("exec-1")];
        let (recovery, decision) = evaluate_recovery(&view, &allowed, &ctx);
        assert_eq!(recovery.conditions.len(), 5);
        assert!(recovery.conditions.iter().all(|c| c.verdict == "confirmed"));
        assert_eq!(recovery.disposition, "resume");
        assert_eq!(decision.verdict, "adopt");
        assert_eq!(decision.target, "run-1");
        assert_eq!(decision.policy, "local-safe-stop/v1");
    }

    #[test]
    fn recovery_defers_when_one_condition_missing() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        view.observations.push(exit_observation("exec-1"));
        let mut ctx = recovery_ctx("run-1");
        ctx.observations
            .retain(|o| o.attribute != "recovery.lock_held");
        let allowed = vec![exit_evidence("exec-1")];
        let (recovery, decision) = evaluate_recovery(&view, &allowed, &ctx);
        let lock = recovery
            .conditions
            .iter()
            .find(|c| c.kind == "lock_held")
            .unwrap();
        assert_eq!(lock.verdict, "unknown");
        assert_eq!(recovery.disposition, "defer");
        assert_eq!(decision.verdict, "defer");
        assert!(decision.reason.contains("lock_held"), "{}", decision.reason);
        assert!(!lock.verification_steps.is_empty());
        assert!(!lock.reason_code.is_empty());
    }

    #[test]
    fn recovery_does_not_confirm_exit_for_mismatched_target() {
        let view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        let ctx = recovery_ctx("run-1");
        let other = vec![evidence("ev-exit", "ExitReceipt", "exec-other")];
        let (recovery, decision) = evaluate_recovery(&view, &other, &ctx);
        let prev = recovery
            .conditions
            .iter()
            .find(|c| c.kind == "previous_exited")
            .unwrap();
        assert_eq!(prev.verdict, "unknown");
        assert_eq!(prev.previous_exits.len(), 1);
        assert_eq!(prev.previous_exits[0].verdict, "unknown");
        assert_eq!(prev.previous_exits[0].outcome, "unknown");
        assert_eq!(recovery.disposition, "defer");
        assert_eq!(decision.verdict, "defer");
    }

    #[test]
    fn recovery_receipt_with_errored_observation_never_confirms() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        let mut bad = exit_observation("exec-1");
        bad.error = Some("probe failed".into());
        view.observations.push(bad);
        let ctx = recovery_ctx("run-1");
        let (recovery, decision) = evaluate_recovery(&view, &vec![exit_evidence("exec-1")], &ctx);
        let prev = recovery.conditions.iter().find(|c| c.kind == "previous_exited").unwrap();
        assert_eq!(prev.verdict, "unknown");
        assert_ne!(recovery.disposition, "resume");
        assert_ne!(decision.verdict, "adopt");
    }

    #[test]
    fn recovery_receipt_without_linked_observation_never_confirms() {
        let view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        let ctx = recovery_ctx("run-1");
        let (recovery, decision) = evaluate_recovery(&view, &vec![exit_evidence("exec-1")], &ctx);
        let prev = recovery.conditions.iter().find(|c| c.kind == "previous_exited").unwrap();
        assert_eq!(prev.verdict, "unknown");
        assert_eq!(recovery.disposition, "defer");
        assert_eq!(decision.verdict, "defer");
    }

    #[test]
    fn recovery_receipt_with_wrong_scope_never_confirms() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        view.observations.push(exit_observation("exec-1"));
        let ctx = recovery_ctx("run-1");
        let mut ev = exit_evidence("exec-1");
        ev.scope = "run-other".into();
        let (recovery, decision) = evaluate_recovery(&view, &vec![ev], &ctx);
        let prev = recovery.conditions.iter().find(|c| c.kind == "previous_exited").unwrap();
        assert_eq!(prev.verdict, "unknown");
        assert_ne!(recovery.disposition, "resume");
        assert_ne!(decision.verdict, "adopt");
    }

    #[test]
    fn recovery_probe_sourced_receipt_confirms_like_child_wait() {
        // Supervisor-loss path: the new supervisor generates the exit
        // observation + receipt from the spawn-time identity snapshot. The
        // evaluator must accept it exactly like a child_wait receipt.
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        let mut o = exit_observation("exec-1");
        o.source = "recovery_probe".into();
        o.method = "pid_identity_probe/pid_absent".into();
        view.observations.push(o);
        let ctx = recovery_ctx("run-1");
        let mut ev = exit_evidence("exec-1");
        ev.source = "recovery_probe".into();
        let (recovery, decision) = evaluate_recovery(&view, &vec![ev], &ctx);
        let prev = recovery.conditions.iter().find(|c| c.kind == "previous_exited").unwrap();
        assert_eq!(prev.verdict, "confirmed");
        assert_eq!(prev.previous_exits[0].outcome, "exited");
        assert_eq!(recovery.disposition, "resume");
        assert_eq!(decision.verdict, "adopt");
    }

    #[test]
    fn recovery_not_spawned_attempt_result_confirms_previous_exited() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        view.observations.push(obs(
            None,
            "exec-1",
            "attempt_result",
            Some("no_effect"),
        ));
        let ctx = recovery_ctx("run-1");
        let (recovery, decision) = evaluate_recovery(&view, &[], &ctx);
        let prev = recovery
            .conditions
            .iter()
            .find(|c| c.kind == "previous_exited")
            .unwrap();
        assert_eq!(prev.verdict, "confirmed");
        assert_eq!(prev.previous_exits[0].outcome, "not_spawned");
        assert_eq!(recovery.disposition, "resume");
        assert_eq!(decision.verdict, "adopt");
    }

    #[test]
    fn recovery_refuted_live_target_is_protected_external() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        view.observations.push(obs(
            Some("exec-1"),
            "execution:exec-1",
            "liveness",
            Some("alive"),
        ));
        view.observations.push(obs(
            Some("exec-1"),
            "execution:exec-1",
            "ownership",
            Some("refuted"),
        ));
        let ctx = recovery_ctx("run-1");
        let allowed = vec![evidence("ev-exit", "ExitReceipt", "exec-1")];
        let (recovery, decision) = evaluate_recovery(&view, &allowed, &ctx);
        assert_eq!(recovery.disposition, "protect_external");
        assert_eq!(decision.verdict, "defer");
    }

    #[test]
    fn recovery_confirmed_live_target_is_observe_only() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        view.observations.push(obs(
            Some("exec-1"),
            "execution:exec-1",
            "liveness",
            Some("alive"),
        ));
        let ctx = recovery_ctx("run-1");
        let allowed = vec![
            evidence("ev-child", "ChildHandle", "exec-1"),
            evidence("ev-exit", "ExitReceipt", "exec-1"),
        ];
        let (recovery, decision) = evaluate_recovery(&view, &allowed, &ctx);
        assert_eq!(recovery.disposition, "observe_only");
        assert_eq!(decision.verdict, "defer");
    }

    #[test]
    fn recovery_unknown_ownership_bound_exit_resumes() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        view.observations.push(exit_observation("exec-1"));
        let ctx = recovery_ctx("run-1");
        let allowed = vec![exit_evidence("exec-1")];
        let (recovery, decision) = evaluate_recovery(&view, &allowed, &ctx);
        assert_eq!(recovery.disposition, "resume");
        assert_eq!(decision.verdict, "adopt");
    }

    #[test]
    fn recovery_ignores_historical_recovery_observations() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        view.observations.push(exit_observation("exec-1"));
        view.observations.push(obs(
            None,
            "run-1",
            "recovery.lock_held",
            Some("confirmed"),
        ));
        let mut ctx = recovery_ctx("run-1");
        ctx.observations
            .retain(|o| o.attribute != "recovery.lock_held");
        let allowed = vec![exit_evidence("exec-1")];
        let (recovery, decision) = evaluate_recovery(&view, &allowed, &ctx);
        assert_eq!(recovery.disposition, "defer");
        assert_eq!(decision.verdict, "defer");
    }

    #[test]
    fn recovery_exit_receipt_requires_linked_observation() {
        let view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        let ctx = recovery_ctx("run-1");
        let allowed = vec![evidence("ev-bare-exit", "ExitReceipt", "exec-1")];
        let (recovery, decision) = evaluate_recovery(&view, &allowed, &ctx);
        assert_eq!(recovery.disposition, "defer");
        let prev = recovery
            .conditions
            .iter()
            .find(|c| c.kind == "previous_exited")
            .unwrap();
        assert_eq!(prev.verdict, "unknown");
        assert_eq!(decision.verdict, "defer");
    }

    #[test]
    fn recovery_attempt_result_with_error_or_mixed_values_is_not_confirmed() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        let mut missing = obs(None, "exec-1", "attempt_result", None);
        missing.error = Some("result unreadable".to_string());
        view.observations.push(missing);
        let ctx = recovery_ctx("run-1");
        let (recovery, decision) = evaluate_recovery(&view, &[], &ctx);
        let prev = recovery
            .conditions
            .iter()
            .find(|c| c.kind == "previous_exited")
            .unwrap();
        assert_eq!(prev.verdict, "unknown");
        assert_eq!(recovery.disposition, "defer");
        assert_eq!(decision.verdict, "defer");

        let mut view2 = base_view("run-1", "project-1", vec![exec("exec-1")]);
        view2.observations.push(obs(
            None,
            "exec-1",
            "attempt_result",
            Some("no_effect"),
        ));
        view2.observations.push(obs(
            None,
            "exec-1",
            "attempt_result",
            Some("effect"),
        ));
        let (recovery2, _) = evaluate_recovery(&view2, &[], &ctx);
        let prev2 = recovery2
            .conditions
            .iter()
            .find(|c| c.kind == "previous_exited")
            .unwrap();
        assert_eq!(prev2.verdict, "unknown");
        assert_eq!(recovery2.disposition, "defer");
    }

    #[test]
    fn recovery_refuted_exited_or_unknown_target_is_protected() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        view.observations.push(exit_observation("exec-1"));
        view.observations.push(obs(
            Some("exec-1"),
            "execution:exec-1",
            "ownership",
            Some("refuted"),
        ));
        let ctx = recovery_ctx("run-1");
        let allowed = vec![exit_evidence("exec-1")];
        let (recovery, decision) = evaluate_recovery(&view, &allowed, &ctx);
        assert_eq!(recovery.disposition, "protect_external");
        assert_eq!(decision.verdict, "defer");

        let mut view2 = base_view("run-1", "project-1", vec![exec("exec-1")]);
        view2.observations.push(obs(
            Some("exec-1"),
            "execution:exec-1",
            "liveness",
            Some("unknown"),
        ));
        view2.observations.push(obs(
            Some("exec-1"),
            "execution:exec-1",
            "ownership",
            Some("refuted"),
        ));
        let (recovery2, _) = evaluate_recovery(&view2, &[], &ctx);
        assert_eq!(recovery2.disposition, "protect_external");
    }

    #[test]
    fn recovery_lock_compares_epoch_seconds_with_utc_journal_time() {
        assert!(timestamp_ge("1800000001", &crate::native::format_utc(1800000000)));
        assert!(!timestamp_ge("1799999999", &crate::native::format_utc(1800000000)));
    }

    #[test]
    fn recovery_lock_requires_live_probe_not_older_than_view_observations() {
        let mut view = base_view("run-1", "project-1", vec![exec("exec-1")]);
        let mut exit_obs = exit_observation("exec-1");
        exit_obs.acquired = "t9".to_string();
        view.observations.push(exit_obs);
        let allowed = vec![exit_evidence("exec-1")];

        // Fresh live probe (== newest) confirms lock_held and allows resume.
        let mut ctx = recovery_ctx("run-1");
        {
            let lock = ctx
                .observations
                .iter_mut()
                .find(|o| o.attribute == "recovery.lock_held")
                .unwrap();
            lock.acquired = "t9".to_string();
        }
        let (recovery, decision) = evaluate_recovery(&view, &allowed, &ctx);
        assert_eq!(recovery.disposition, "resume");
        assert_eq!(decision.verdict, "adopt");

        // Stale live probe (older than view observation) is unknown -> defer.
        let mut stale_ctx = ctx.clone();
        stale_ctx
            .observations
            .iter_mut()
            .find(|o| o.attribute == "recovery.lock_held")
            .unwrap()
            .acquired = "t0".to_string();
        let (recovery2, decision2) = evaluate_recovery(&view, &allowed, &stale_ctx);
        assert_eq!(recovery2.disposition, "defer");
        assert_eq!(decision2.verdict, "defer");

        // Wrong source is not a live lock probe -> defer.
        let mut wrong_source_ctx = ctx.clone();
        let lock = wrong_source_ctx
            .observations
            .iter_mut()
            .find(|o| o.attribute == "recovery.lock_held")
            .unwrap();
        lock.source = "history".to_string();
        lock.acquired = "t9".to_string();
        let (recovery3, _) = evaluate_recovery(&view, &allowed, &wrong_source_ctx);
        assert_eq!(recovery3.disposition, "defer");
    }

    #[test]
    fn ownership_is_not_confirmed_by_other_scope_observation_or_unrelated_error() {
        let e = exec("exec-1");
        let ctx = ctx_with_obs(Vec::new());
        let other_scope = vec![obs(None, "exec-2", "ownership", Some("confirmed"))];
        let res = evaluate_claims(&e, &ctx, &other_scope, &[]);
        assert_eq!(
            res.claims.iter().find(|c| c.kind == "ownership").unwrap().verdict,
            "unknown"
        );
        // Even a matching-scope observation alone cannot replace ChildHandle.
        let claimed = vec![obs(
            Some("exec-1"),
            "execution:exec-1",
            "ownership",
            Some("confirmed"),
        )];
        let res2 = evaluate_claims(&e, &ctx, &claimed, &[]);
        assert_eq!(
            res2.claims.iter().find(|c| c.kind == "ownership").unwrap().verdict,
            "unknown"
        );

        // An unrelated metric error must not drop ownership confirmed by ChildHandle.
        let mut rss_error = obs(Some("exec-1"), "execution:exec-1", "rss", None);
        rss_error.error = Some("rss unavailable".to_string());
        let evs = vec![evidence("ev-child", "ChildHandle", "exec-1")];
        let res3 = evaluate_claims(&e, &ctx, &[rss_error], &evs);
        assert_eq!(
            res3.claims.iter().find(|c| c.kind == "ownership").unwrap().verdict,
            "confirmed"
        );
        assert!(!res3.reason.contains("conflict"));
    }
}
