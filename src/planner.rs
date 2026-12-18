//! Pure Native planner: target closure, deterministic order, capability assessment.
//! Slice A owned. Frozen public API: plan_native.
use crate::compiler::{artifact_file_digest, normalize_dir, revision_id, sha256_hex};
use crate::types::{
    ArtifactVerificationCondition, Assessment, Command, Contract, Decision, Observation, Plan,
    PlanContext, PlanSnapshot, PlannedArtifact, Requirement, ServiceSpec,
};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

fn now_unix() -> String {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().to_string())
        .unwrap_or_else(|_| "0".to_string())
}

fn service_name(contract: &Contract, service_id: &str) -> String {
    let prefix = format!("{}#", contract.project);
    service_id
        .strip_prefix(&prefix)
        .unwrap_or(service_id)
        .to_string()
}

fn root_from_cmd_root(cmd_root: &str) -> String {
    let p = Path::new(cmd_root);
    let dir = if p.is_dir() {
        p.to_path_buf()
    } else if p.is_file() {
        p.parent().unwrap_or(Path::new(".")).to_path_buf()
    } else if p.file_name().and_then(|n| n.to_str()) == Some("qurm.toml")
        || cmd_root.ends_with(".toml")
    {
        p.parent().unwrap_or(Path::new(".")).to_path_buf()
    } else {
        p.to_path_buf()
    };
    normalize_dir(&dir)
}

fn latest_observation<'a>(
    ctx: &'a PlanContext,
    attribute: &str,
    scope: &str,
) -> Option<&'a Observation> {
    ctx.observations
        .iter()
        .rev()
        .find(|o| o.attribute == attribute && o.scope == scope)
}

fn major_of(version: &str) -> Option<String> {
    let first = version.trim().split('.').next()?.trim();
    let digits: String = first.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        Some(digits)
    }
}

fn assess_requirement(
    req: &Requirement,
    spec: &ServiceSpec,
    svc_name: &str,
    ctx: &PlanContext,
    now: &str,
) -> Assessment {
    let mut check = None;
    let verdict: &str;
    let reason: String;

    let post_spawn_deferrable = req.timing == "post_spawn" && spec.readiness.timeout_ms > 0;

    match req.capability.as_str() {
        "separate_kernel" => {
            // Isolation prerequisites cannot be deferred (REQ-03).
            verdict = "unsupported";
            reason = format!(
                "separate_kernel: native backend cannot enforce a separate kernel (service {})",
                svc_name
            );
        }
        "memory_limit_mib" => {
            verdict = "unsupported";
            reason = format!(
                "memory_limit_mib: native backend cannot enforce a memory limit (service {}, requested {} MiB)",
                svc_name, req.value
            );
        }
        "postgres_major" if post_spawn_deferrable => {
            verdict = "pending";
            check = Some(spec.readiness.clone());
            reason = format!(
                "postgres_major: post-spawn check pending with timeout {}ms (service {})",
                spec.readiness.timeout_ms, svc_name
            );
        }
        "postgres_major" => match latest_observation(ctx, "artifact_version", svc_name) {
            Some(obs) => match obs.value.as_deref() {
                Some(v) if !v.trim().is_empty() => match major_of(v) {
                    Some(observed_major) if observed_major == req.value.trim() => {
                        verdict = "satisfied";
                        reason = format!(
                            "postgres_major: observed artifact version {} matches required major {} (service {})",
                            v, req.value, svc_name
                        );
                    }
                    Some(observed_major) => {
                        verdict = "unsupported";
                        reason = format!(
                            "postgres_major: observed artifact version {} (major {}) does not match required major {} (service {})",
                            v, observed_major, req.value, svc_name
                        );
                    }
                    None => {
                        verdict = "unknown";
                        reason = format!(
                            "postgres_major: observed artifact version `{}` cannot be compared to required major {}; confirmation pending (確認待ち) (service {})",
                            v, req.value, svc_name
                        );
                    }
                },
                _ => {
                    verdict = "unknown";
                    reason = format!(
                        "postgres_major: artifact version not observed; confirmation pending (確認待ち) (service {})",
                        svc_name
                    );
                }
            },
            None => {
                verdict = "unknown";
                reason = format!(
                    "postgres_major: artifact version not observed; confirmation pending (確認待ち) (service {})",
                    svc_name
                );
            }
        },
        other => {
            if post_spawn_deferrable {
                verdict = "pending";
                check = Some(spec.readiness.clone());
                reason = format!(
                    "{}: post-spawn check pending with timeout {}ms (service {})",
                    other, spec.readiness.timeout_ms, svc_name
                );
            } else if req.required {
                verdict = "unsupported";
                reason = format!(
                    "{}: unknown capability not supported by native backend (service {})",
                    other, svc_name
                );
            } else {
                verdict = "unknown";
                reason = format!(
                    "{}: unknown optional capability not verified (service {})",
                    other, svc_name
                );
            }
        }
    }

    Assessment {
        requirement: req.id.clone(),
        required: req.required,
        timing: req.timing.clone(),
        verdict: verdict.to_string(),
        reason,
        assessed_at: now.to_string(),
        check,
    }
}

fn validate_env_refs(
    contract: &Contract,
    spec: &ServiceSpec,
    map: &BTreeMap<String, &ServiceSpec>,
    reject_reasons: &mut Vec<String>,
) {
    for env in &spec.environment {
        let svc_name = service_name(contract, &spec.id);
        if let Some(dep) = &env.dependency {
            if !map.contains_key(dep) || !spec.dependencies.contains(dep) {
                reject_reasons.push(format!(
                    "invalid env reference `{}` at services.{}.env.{}: dependency `{}` is not a direct dependency",
                    env.name, svc_name, env.name, dep
                ));
            }
            match env.output.as_deref() {
                Some("host") | Some("port") | Some("database") | Some("user") => {}
                other => {
                    reject_reasons.push(format!(
                        "invalid env reference `{}` at services.{}.env.{}: invalid output `{}`",
                        env.name,
                        svc_name,
                        env.name,
                        other.unwrap_or("")
                    ));
                }
            }
        } else if env.output.is_some() {
            reject_reasons.push(format!(
                "invalid env reference `{}` at services.{}.env.{}: output without dependency",
                env.name, svc_name, env.name
            ));
        }
        if env.literal.is_some() && env.dependency.is_some() {
            reject_reasons.push(format!(
                "invalid env reference `{}` at services.{}.env.{}: both literal and dependency set",
                env.name, svc_name, env.name
            ));
        }
    }
}

/// Pure Native planning function. Reads artifact files only (for digests); no writes,
/// no port allocation, no service execution.
pub fn plan_native(
    cmd: &Command,
    contract: &Contract,
    ctx: &PlanContext,
) -> (Plan, Decision, Observation) {
    let now = now_unix();
    let root = root_from_cmd_root(&cmd.root);

    let mut map: BTreeMap<String, &ServiceSpec> = BTreeMap::new();
    for spec in &contract.services {
        map.insert(spec.id.clone(), spec);
    }

    let mut reject_reasons: Vec<String> = Vec::new();

    // Target closure
    let mut target_set: BTreeSet<String> = BTreeSet::new();
    if let Some(name) = &cmd.service {
        let sid = format!("{}#{}", contract.project, name);
        if map.contains_key(&sid) {
            let mut stack = vec![sid.clone()];
            while let Some(cur) = stack.pop() {
                if !target_set.insert(cur.clone()) {
                    continue;
                }
                if let Some(spec) = map.get(&cur) {
                    for dep in &spec.dependencies {
                        if map.contains_key(dep) {
                            stack.push(dep.clone());
                        }
                    }
                }
            }
        } else {
            reject_reasons.push(format!("unknown target service `{}`", name));
        }
    } else {
        for spec in &contract.services {
            target_set.insert(spec.id.clone());
        }
    }

    // Deterministic topological order (tie-break by service id/name, smallest first)
    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for sid in &target_set {
        indegree.entry(sid.clone()).or_insert(0);
    }
    for sid in &target_set {
        if let Some(spec) = map.get(sid) {
            for dep in &spec.dependencies {
                if target_set.contains(dep) {
                    *indegree.entry(sid.clone()).or_insert(0) += 1;
                    dependents
                        .entry(dep.clone())
                        .or_default()
                        .push(sid.clone());
                }
            }
        }
    }
    let mut ready: BTreeSet<String> = BTreeSet::new();
    for (sid, deg) in &indegree {
        if *deg == 0 {
            ready.insert(sid.clone());
        }
    }
    let mut ordered: Vec<String> = Vec::new();
    while let Some(sid) = ready.iter().next().cloned() {
        ready.remove(&sid);
        ordered.push(sid.clone());
        if let Some(deps_of) = dependents.get(&sid) {
            for next in deps_of {
                if let Some(deg) = indegree.get_mut(next) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.insert(next.clone());
                    }
                }
            }
        }
    }
    if ordered.len() != target_set.len() {
        reject_reasons.push("dependency cycle among target services".to_string());
        for sid in &target_set {
            if !ordered.contains(sid) {
                ordered.push(sid.clone());
            }
        }
        ordered.sort();
    }

    // Assessments + artifacts + canonical digest pieces
    let mut assessments: Vec<Assessment> = Vec::new();
    let mut artifacts: Vec<PlannedArtifact> = Vec::new();
    let mut check_canonical: Vec<serde_json::Value> = Vec::new();
    let mut artifact_canonical: Vec<serde_json::Value> = Vec::new();
    let mut pending_notes: Vec<String> = Vec::new();
    let mut unconfirmed_notes: Vec<String> = Vec::new();
    let apply_time = !matches!(
        cmd.verb.as_str(),
        "plan" | "status" | "inspect" | "explain"
    );

    for sid in &ordered {
        let Some(spec) = map.get(sid) else {
            continue;
        };
        let svc_name = service_name(contract, sid);

        validate_env_refs(contract, spec, &map, &mut reject_reasons);

        for req in &spec.requirements {
            let assessment =
                assess_requirement(req, spec, &svc_name, ctx, &now);
            if req.required {
                match assessment.verdict.as_str() {
                    "unsupported" => {
                        reject_reasons.push(format!(
                            "required requirement `{}` unsupported (service {}): {}",
                            req.capability, svc_name, assessment.reason
                        ));
                    }
                    "unknown" => {
                        if apply_time {
                            reject_reasons.push(format!(
                                "required requirement `{}` unknown (service {}): {}",
                                req.capability, svc_name, assessment.reason
                            ));
                        } else {
                            unconfirmed_notes.push(format!(
                                "{} (service {}) unknown; confirmation pending (確認待ち)",
                                req.capability, svc_name
                            ));
                        }
                    }
                    "pending" => {
                        pending_notes.push(format!(
                            "{} (service {}) pending",
                            req.capability, svc_name
                        ));
                    }
                    _ => {}
                }
            } else if assessment.verdict == "pending" {
                pending_notes.push(format!(
                    "{} (service {}) pending (optional)",
                    req.capability, svc_name
                ));
            }
            check_canonical.push(serde_json::json!({
                "service": spec.id,
                "requirement": assessment.requirement,
                "verdict": assessment.verdict,
                "timing": assessment.timing,
                "required": assessment.required,
            }));
            assessments.push(assessment);
        }

        let revision = revision_id(spec, &root);
        let path = spec.artifact.path.clone();
        let digest = if spec.kind == "postgres" {
            // Resolve the postgres binary on PATH so the planned artifact has a
            // real digest that the pre-spawn recheck can verify (REQ-05).
            std::env::var_os("PATH").and_then(|paths| {
                std::env::split_paths(&paths).filter_map(|dir| {
                    let cand = dir.join("postgres");
                    let mut sp = (*spec).clone(); sp.artifact.path = cand.to_string_lossy().to_string();
                    artifact_file_digest(&sp, &root)
                }).next()
            }).unwrap_or_default()
        } else {
            artifact_file_digest(spec, &root).unwrap_or_default()
        };
        let version = latest_observation(ctx, "artifact_version", &svc_name)
            .and_then(|o| o.value.clone())
            .unwrap_or_default();

        let mut conditions = Vec::new();
        conditions.push(ArtifactVerificationCondition {
            kind: "path_identity".to_string(),
            expected: path.clone(),
            required: true,
        });
        conditions.push(ArtifactVerificationCondition {
            kind: "content_digest".to_string(),
            expected: digest.clone(),
            required: !digest.is_empty(),
        });
        if let Some(major_req) = spec
            .requirements
            .iter()
            .find(|r| r.capability == "postgres_major")
        {
            conditions.push(ArtifactVerificationCondition {
                kind: "tool_version".to_string(),
                expected: major_req.value.clone(),
                required: major_req.required,
            });
        }

        artifact_canonical.push(serde_json::json!({
            "service": spec.id,
            "path": path,
            "digest": digest,
            "version": version,
            "conditions": conditions.iter().map(|c| serde_json::json!({
                "kind": c.kind, "expected": c.expected, "required": c.required,
            })).collect::<Vec<_>>(),
        }));

        artifacts.push(PlannedArtifact {
            service: spec.id.clone(),
            revision,
            path,
            digest,
            version,
            verification_conditions: conditions,
        });
    }

    let (verdict, reason) = if !reject_reasons.is_empty() {
        let mut r = reject_reasons.join("; ");
        if !pending_notes.is_empty() {
            r.push_str(&format!("; pending: {}", pending_notes.join("; ")));
        }
        ("reject".to_string(), r)
    } else {
        let mut notes: Vec<String> = Vec::new();
        if !pending_notes.is_empty() {
            notes.push(format!("pending checks: {}", pending_notes.join("; ")));
        }
        if !unconfirmed_notes.is_empty() {
            notes.push(format!(
                "required requirements confirmation pending (確認待ち): {}",
                unconfirmed_notes.join("; ")
            ));
        }
        let reason = if notes.is_empty() {
            "all required requirements satisfied".to_string()
        } else {
            notes.join("; ")
        };
        ("adopt".to_string(), reason)
    };

    let observation_ids: Vec<String> = ctx
        .observations
        .iter()
        .filter_map(|o| o.id.clone())
        .collect();

    let context = PlanSnapshot {
        observation_ids,
        resources: ctx.resources.clone(),
        assumptions: ctx.assumptions.clone(),
        policy: ctx.policy.clone(),
        os: ctx.os.clone(),
        arch: ctx.arch.clone(),
    };

    let digest_doc = serde_json::json!({
        "contract_digest": contract.digest,
        "ordered": ordered,
        "backend": "native",
        "artifacts": artifact_canonical,
        "checks": check_canonical,
    });
    let digest = sha256_hex(
        serde_json::to_string(&digest_doc)
            .unwrap_or_default()
            .as_bytes(),
    );

    let plan = Plan {
        id: None,
        digest,
        project: contract.project.clone(),
        decision: None,
        contract_digest: contract.digest.clone(),
        desired: ctx.desired.clone(),
        ordered,
        backend: "native".to_string(),
        artifacts,
        context,
        checks: assessments,
        schema_version: 1,
    };

    let target = cmd
        .service
        .clone()
        .unwrap_or_else(|| contract.project.clone());
    let decision = Decision {
        id: None,
        target,
        generation: ctx.desired.as_ref().map(|d| d.generation),
        plan: None,
        operation: None,
        observations: plan.context.observation_ids.clone(),
        policy: ctx.policy.clone(),
        verdict: verdict.clone(),
        reason: reason.clone(),
        recorded_at: None,
    };

    let observation = Observation {
        id: None,
        execution: None,
        attribute: "plan".to_string(),
        value: Some(verdict.clone()),
        error: if verdict == "reject" {
            Some(reason.clone())
        } else {
            None
        },
        source: "planner".to_string(),
        method: "static".to_string(),
        acquired: now.clone(),
        sequence: None,
        scope: "project".to_string(),
        clock_epoch: "unix".to_string(),
    };

    (plan, decision, observation)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile_contract;
    use crate::types::{
        Assumption, Desired, Resource, SourceConfig,
    };
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!(
            "qurm-test-a-plan-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        base
    }

    fn context() -> PlanContext {
        PlanContext {
            desired: Some(Desired {
                run: "run-1".to_string(),
                generation: 3,
                target: "running".to_string(),
                targets: vec![],
                cause: "up".to_string(),
            }),
            observations: vec![],
            resources: vec![Resource {
                key: "port:18080".to_string(),
                state: "free".to_string(),
                holder: None,
                measured: None,
                reserved: None,
                enforced_limit: None,
            }],
            assumptions: vec![Assumption {
                id: "trust".to_string(),
                scope: "project".to_string(),
                condition: "local-trusted".to_string(),
            }],
            policy: "local-native/v1".to_string(),
            os: "macos".to_string(),
            arch: "arm64".to_string(),
        }
    }

    fn compile(content: &str, dir: &Path) -> Contract {
        let cfg = dir.join("qurm.toml");
        let (c, r) = compile_contract(&SourceConfig {
            path: cfg.to_string_lossy().into_owned(),
            content: content.to_string(),
        });
        assert_eq!(r.exit_code, 0, "{:?}", r.diagnostics);
        c.unwrap()
    }

    fn cmd(verb: &str, root: &str, service: Option<&str>) -> Command {
        Command {
            verb: verb.to_string(),
            root: root.to_string(),
            service: service.map(|s| s.to_string()),
            json: true,
        }
    }

    const BASE: &str = r#"schema = 1
[project]
name = "ledger"
trust = "local-trusted"

[services.db]
kind = "postgres"
major = 17
storage = "project-persistent"
port = "auto"
ready_timeout_s = 30

[services.api]
kind = "process"
argv = ["./bin/api"]
depends_on = ["db"]
ready_timeout_s = 20
ready = { http = "http://127.0.0.1:18080/health", status = 200 }

[services.api.env]
PGHOST = "${db.host}"
PORT = "18080"
"#;

    fn version_obs(scope: &str, value: Option<&str>, id: Option<&str>) -> Observation {
        Observation {
            id: id.map(|s| s.to_string()),
            execution: None,
            attribute: "artifact_version".to_string(),
            value: value.map(|s| s.to_string()),
            error: None,
            source: "test".to_string(),
            method: "static".to_string(),
            acquired: "0".to_string(),
            sequence: None,
            scope: scope.to_string(),
            clock_epoch: "unix".to_string(),
        }
    }

    #[test]
    fn plan_is_reproducible_and_read_only() {
        let dir = temp_dir("repro");
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::write(bin.join("api"), b"binary-v1").unwrap();
        let contract = compile(BASE, &dir);
        let root = dir.to_string_lossy().into_owned();
        let ctx = context();
        let files_before: Vec<_> = fs::read_dir(&bin)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();

        let (p1, d1, o1) = plan_native(&cmd("plan", &root, None), &contract, &ctx);
        let (p2, d2, o2) = plan_native(&cmd("plan", &root, None), &contract, &ctx);

        assert_eq!(p1.digest, p2.digest);
        assert_eq!(p1.id, None);
        assert_eq!(p2.id, None);
        assert_eq!(d1.verdict, "adopt");
        assert_eq!(d2.verdict, "adopt");
        assert_eq!(o1.attribute, "plan");
        assert_eq!(o1.value.as_deref(), Some("adopt"));
        assert_eq!(o1.source, "planner");
        assert_eq!(o1.method, "static");
        assert_eq!(o1.scope, "project");
        assert_eq!(o1.id, None);
        assert_eq!(o2.id, None);
        assert_eq!(o2.source, "planner");
        assert_eq!(p1.backend, "native");
        assert_eq!(p1.schema_version, 1);
        assert_eq!(p1.contract_digest, contract.digest);
        assert_eq!(p1.project, contract.project);
        assert_eq!(p1.decision, None);
        assert!(p1.checks.iter().any(|c| c.requirement == "postgres_major"
            && c.verdict == "unknown"
            && c.required));
        // plan (read-only) still adopts with confirmation pending in reason
        assert!(d1.reason.contains("postgres_major"));
        assert!(d1.reason.contains("確認待ち"));
        // desired copied
        assert_eq!(p1.desired, ctx.desired);
        // auto port untouched: lifecycle in contract not mutated, plan has no port allocation field
        assert!(
            contract
                .services
                .iter()
                .find(|s| s.id.ends_with("#db"))
                .unwrap()
                .lifecycle
                .auto_port
        );
        // artifact digest computed from actual file
        let api_art = p1
            .artifacts
            .iter()
            .find(|a| a.service.ends_with("#api"))
            .unwrap();
        assert_eq!(api_art.digest.len(), 64);
        assert!(api_art.verification_conditions.iter().any(|c| c.kind == "content_digest"
            && c.required
            && c.expected == api_art.digest));
        assert!(api_art.verification_conditions.iter().any(|c| c.kind == "path_identity"
            && c.expected == api_art.path));
        let db_art = p1
            .artifacts
            .iter()
            .find(|a| a.service.ends_with("#db"))
            .unwrap();
        assert_eq!(db_art.path, "postgres");
        let postgres_on_path = std::env::var_os("PATH").is_some_and(|paths| {
            std::env::split_paths(&paths).any(|dir| dir.join("postgres").is_file())
        });
        if postgres_on_path {
            assert_eq!(db_art.digest.len(), 64);
        } else {
            assert!(db_art.digest.is_empty());
        }
        assert!(db_art.verification_conditions.iter().any(|c| c.kind == "tool_version"
            && c.expected == "17"));
        // no new files created
        let files_after: Vec<_> = fs::read_dir(&bin)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(files_before, files_after);

        // up with required unknown rejects
        let (p_up, d_up, o_up) = plan_native(&cmd("up", &root, None), &contract, &ctx);
        assert!(p_up.id.is_none());
        assert_eq!(d_up.verdict, "reject");
        assert!(d_up.reason.contains("postgres_major"));
        assert_eq!(o_up.value.as_deref(), Some("reject"));
        assert!(o_up.error.is_some());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_observation_is_unknown_plan_and_reject_up_but_matching_satisfies() {
        let dir = temp_dir("version");
        let contract = compile(BASE, &dir);
        let root = dir.to_string_lossy().into_owned();

        // matching version observation
        let mut ctx = context();
        ctx.observations = vec![version_obs("db", Some("17.2"), Some("obs-1"))];
        let (plan, dec, _) = plan_native(&cmd("up", &root, None), &contract, &ctx);
        assert_eq!(dec.verdict, "adopt", "{}", dec.reason);
        let a = plan
            .checks
            .iter()
            .find(|c| c.requirement == "postgres_major")
            .unwrap();
        assert_eq!(a.verdict, "satisfied");
        let db_art = plan
            .artifacts
            .iter()
            .find(|a| a.service.ends_with("#db"))
            .unwrap();
        assert_eq!(db_art.version, "17.2");
        assert_eq!(plan.context.observation_ids, vec!["obs-1".to_string()]);
        assert_eq!(dec.observations, vec!["obs-1".to_string()]);

        // mismatched major -> unsupported -> reject
        let mut ctx2 = context();
        ctx2.observations = vec![version_obs("db", Some("16.1"), None)];
        let (_, dec2, _) = plan_native(&cmd("plan", &root, None), &contract, &ctx2);
        assert_eq!(dec2.verdict, "reject");
        assert!(dec2.reason.contains("postgres_major"));

        // observation with missing value counts as unknown, not success
        let mut ctx3 = context();
        ctx3.observations = vec![
            version_obs("db", Some("17.2"), None),
            version_obs("db", None, None),
        ];
        let (p3, d3, _) = plan_native(&cmd("plan", &root, None), &contract, &ctx3);
        assert_eq!(d3.verdict, "adopt");
        assert_eq!(
            p3.checks
                .iter()
                .find(|c| c.requirement == "postgres_major")
                .unwrap()
                .verdict,
            "unknown"
        );
        let (_, d3_up, _) = plan_native(&cmd("up", &root, None), &contract, &ctx3);
        assert_eq!(d3_up.verdict, "reject");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn separate_kernel_and_memory_limit_are_unsupported_and_reject() {
        let dir = temp_dir("unsupported");
        let content = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.app]
kind = "process"
argv = ["/bin/true"]
require_separate_kernel = true
memory_limit_mib = 512
ready_timeout_s = 5
"#;
        let contract = compile(content, &dir);
        let root = dir.to_string_lossy().into_owned();
        let ctx = context();
        for verb in ["plan", "up"] {
            let (plan, dec, obs) = plan_native(&cmd(verb, &root, None), &contract, &ctx);
            let sk = plan
                .checks
                .iter()
                .find(|c| c.requirement == "separate_kernel")
                .unwrap();
            assert_eq!(sk.verdict, "unsupported");
            let mem = plan
                .checks
                .iter()
                .find(|c| c.requirement == "memory_limit")
                .unwrap();
            assert_eq!(mem.verdict, "unsupported");
            assert_eq!(dec.verdict, "reject", "{}", verb);
            assert!(dec.reason.contains("separate_kernel"));
            assert!(dec.reason.contains("memory_limit_mib"));
            assert_eq!(obs.error.is_some(), true);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn target_closure_and_deterministic_order() {
        let dir = temp_dir("closure");
        let content = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.db]
kind = "postgres"
major = 17
storage = "project-persistent"
port = "auto"
ready_timeout_s = 5
[services.api]
kind = "process"
argv = ["/bin/true"]
depends_on = ["db"]
ready_timeout_s = 5
[services.worker]
kind = "process"
argv = ["/bin/true"]
ready_timeout_s = 5
[services.zeta]
kind = "process"
argv = ["/bin/true"]
ready_timeout_s = 5
[services.alpha]
kind = "process"
argv = ["/bin/true"]
ready_timeout_s = 5
"#;
        let contract = compile(content, &dir);
        let root = dir.to_string_lossy().into_owned();
        let mut ctx = context();
        ctx.observations = vec![version_obs("db", Some("17.0"), None)];

        // service closure: api -> db only, not worker/zeta/alpha
        let (plan, dec, _) = plan_native(&cmd("plan", &root, Some("api")), &contract, &ctx);
        assert_eq!(dec.verdict, "adopt", "{}", dec.reason);
        let names: Vec<String> = plan
            .ordered
            .iter()
            .map(|s| s.rsplit('#').next().unwrap().to_string())
            .collect();
        assert_eq!(names, vec!["db".to_string(), "api".to_string()]);
        assert_eq!(dec.target, "api");

        // all services: independent sorted by name (alpha, worker, zeta), db before api
        let (plan_all, _, _) = plan_native(&cmd("plan", &root, None), &contract, &ctx);
        let names_all: Vec<String> = plan_all
            .ordered
            .iter()
            .map(|s| s.rsplit('#').next().unwrap().to_string())
            .collect();
        assert_eq!(names_all[0], "alpha");
        let db_pos = names_all.iter().position(|n| n == "db").unwrap();
        let api_pos = names_all.iter().position(|n| n == "api").unwrap();
        assert!(db_pos < api_pos);
        // ties are name-sorted: alpha, db, worker, zeta relative order deterministic
        let independent: Vec<&String> = names_all
            .iter()
            .filter(|n| *n == "alpha" || *n == "worker" || *n == "zeta")
            .collect();
        assert_eq!(independent, vec!["alpha", "worker", "zeta"]);

        // two calls same digest
        let (p_a, _, _) = plan_native(&cmd("plan", &root, None), &contract, &ctx);
        let (p_b, _, _) = plan_native(&cmd("plan", &root, None), &contract, &ctx);
        assert_eq!(p_a.digest, p_b.digest);

        // unknown target service rejects
        let (_, dec_unknown, _) =
            plan_native(&cmd("plan", &root, Some("nope")), &contract, &ctx);
        assert_eq!(dec_unknown.verdict, "reject");
        assert!(dec_unknown.reason.contains("nope"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_only_adopts_when_post_spawn_with_timeout() {
        let dir = temp_dir("pending");
        let content = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.app]
kind = "process"
argv = ["/bin/true"]
ready_timeout_s = 5
"#;
        let mut contract = compile(content, &dir);
        // inject a post_spawn requirement for testing
        contract.services[0].requirements.push(Requirement {
            id: "custom_check".to_string(),
            required: true,
            capability: "custom_check".to_string(),
            value: "1".to_string(),
            timing: "post_spawn".to_string(),
        });
        let root = dir.to_string_lossy().into_owned();
        let ctx = context();
        let (plan, dec, _) = plan_native(&cmd("plan", &root, None), &contract, &ctx);
        let c = plan
            .checks
            .iter()
            .find(|c| c.requirement == "custom_check")
            .unwrap();
        assert_eq!(c.verdict, "pending");
        assert!(c.check.is_some());
        assert_eq!(dec.verdict, "adopt");
        assert!(dec.reason.contains("pending"));

        // Without timeout, post_spawn cannot be deferred -> unsupported reject
        contract.services[0].readiness.timeout_ms = 0;
        let (plan2, dec2, _) = plan_native(&cmd("plan", &root, None), &contract, &ctx);
        let c2 = plan2
            .checks
            .iter()
            .find(|c| c.requirement == "custom_check")
            .unwrap();
        assert_eq!(c2.verdict, "unsupported");
        assert_eq!(dec2.verdict, "reject");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn optional_unknown_capability_does_not_reject_but_records_reason() {
        let dir = temp_dir("optional");
        let content = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.app]
kind = "process"
argv = ["/bin/true"]
ready_timeout_s = 5
"#;
        let mut contract = compile(content, &dir);
        contract.services[0].requirements.push(Requirement {
            id: "nice_to_have".to_string(),
            required: false,
            capability: "gpu_isolation".to_string(),
            value: "1".to_string(),
            timing: "preflight".to_string(),
        });
        let root = dir.to_string_lossy().into_owned();
        let ctx = context();
        let (plan, dec, _) = plan_native(&cmd("up", &root, None), &contract, &ctx);
        let c = plan
            .checks
            .iter()
            .find(|c| c.requirement == "nice_to_have")
            .unwrap();
        assert_eq!(c.verdict, "unknown");
        assert!(c.reason.contains("gpu_isolation"));
        assert_eq!(dec.verdict, "adopt", "{}", dec.reason);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_reference_in_contract_is_rejected() {
        let dir = temp_dir("badref");
        let content = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.db]
kind = "postgres"
major = 17
storage = "project-persistent"
port = "auto"
ready_timeout_s = 5
[services.api]
kind = "process"
argv = ["/bin/true"]
depends_on = ["db"]
ready_timeout_s = 5
[services.api.env]
PGHOST = "${db.host}"
"#;
        let mut contract = compile(content, &dir);
        // Force an invalid reference (non-dependency) into the compiled contract
        contract
            .services
            .iter_mut()
            .find(|s| s.id.ends_with("#api"))
            .unwrap()
            .dependencies
            .clear();
        let root = dir.to_string_lossy().into_owned();
        let ctx = context();
        let mut ctx2 = ctx;
        ctx2.observations = vec![version_obs("db", Some("17"), None)];
        let (_, dec, _) = plan_native(&cmd("plan", &root, None), &contract, &ctx2);
        assert_eq!(dec.verdict, "reject");
        assert!(dec.reason.contains("invalid env reference"));
        let _ = fs::remove_dir_all(&dir);
    }
}
