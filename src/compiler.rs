//! Contract compiler: config validation, normalization, Execution IR.
//! Slice A owned. Frozen public API: init_config, compile_contract.
use crate::types::{
    ArtifactRef, Contract, Diagnostic, EnvBinding, Lifecycle, ProjectId, ReadinessCheck, Report,
    Requirement, RevisionId, ServiceId, ServiceSpec, SourceConfig,
};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use toml::Value;

pub const CONFIG_TEMPLATE: &str = r#"schema = 1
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
PGPORT = "${db.port}"
PGDATABASE = "${db.database}"
PGUSER = "${db.user}"
PORT = "18080"
"#;

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn file_sha256(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    use std::io::Read;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

/// Lexically normalize a path, making it absolute (relative to cwd).
/// Canonicalizes when the path exists.
pub(crate) fn normalize_path(path: &Path) -> String {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if let Ok(canon) = fs::canonicalize(&out) {
        return canon.to_string_lossy().into_owned();
    }
    out.to_string_lossy().into_owned()
}

pub(crate) fn normalize_dir(path: &Path) -> String {
    normalize_path(path)
}

pub(crate) fn project_id_for_root(root: &str) -> ProjectId {
    format!("proj-{}", sha256_hex(root.as_bytes()))
}

fn diag(code: &str, message: String, subject: Option<String>) -> Diagnostic {
    Diagnostic {
        code: code.to_string(),
        severity: "error".to_string(),
        message,
        subject,
    }
}

fn fail_report(diags: Vec<Diagnostic>) -> (Option<Contract>, Report) {
    let codes: Vec<String> = diags.iter().map(|d| d.code.clone()).collect();
    (
        None,
        Report {
            schema_version: 1,
            project: None,
            result: "invalid".to_string(),
            diagnostic_codes: codes,
            exit_code: 2,
            history: None,
            current: None,
            recovery_blockers: None,
            diagnostics: diags,
        },
    )
}

fn ok_report(project: Option<ProjectId>) -> Report {
    Report {
        schema_version: 1,
        project,
        result: "ok".to_string(),
        diagnostic_codes: Vec::new(),
        exit_code: 0,
        history: None,
        current: None,
        recovery_blockers: None,
        diagnostics: Vec::new(),
    }
}

fn line_col(content: &str, offset: usize) -> (usize, usize) {
    let mut line = 1usize;
    let mut col = 1usize;
    for (i, ch) in content.char_indices() {
        if i >= offset {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

/// `qurm init`: create the config template exclusively; never overwrite.
pub fn init_config(cmd: &crate::types::Command) -> Report {
    let raw = Path::new(&cmd.root);
    let ends_sep = cmd.root.ends_with('/') || cmd.root.ends_with(std::path::MAIN_SEPARATOR);
    let is_dir_hint = raw.is_dir() || ends_sep;
    let config_path = if is_dir_hint {
        raw.join("qurm.toml")
    } else {
        raw.to_path_buf()
    };

    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            if let Err(e) = fs::create_dir_all(parent) {
                return Report {
                    schema_version: 1,
                    project: None,
                    result: "invalid".to_string(),
                    diagnostic_codes: vec!["CONFIG_WRITE".to_string()],
                    exit_code: 2,
                    history: None,
                    current: None,
                    recovery_blockers: None,
                    diagnostics: vec![diag(
                        "CONFIG_WRITE",
                        format!(
                            "failed to create config directory `{}`: {}",
                            parent.display(),
                            e
                        ),
                        None,
                    )],
                };
            }
        }
    }

    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&config_path)
    {
        Ok(mut f) => {
            if let Err(e) = f.write_all(CONFIG_TEMPLATE.as_bytes()).and_then(|_| f.sync_all()) {
                return Report {
                    schema_version: 1,
                    project: None,
                    result: "invalid".to_string(),
                    diagnostic_codes: vec!["CONFIG_WRITE".to_string()],
                    exit_code: 2,
                    history: None,
                    current: None,
                    recovery_blockers: None,
                    diagnostics: vec![diag(
                        "CONFIG_WRITE",
                        format!("failed to write `{}`: {}", config_path.display(), e),
                        None,
                    )],
                };
            }
            let root = config_path
                .parent()
                .map(normalize_dir)
                .unwrap_or_else(|| normalize_dir(Path::new(".")));
            ok_report(Some(project_id_for_root(&root)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Report {
            schema_version: 1,
            project: None,
            result: "already_exists".to_string(),
            diagnostic_codes: vec!["CONFIG_EXISTS".to_string()],
            exit_code: 2,
            history: None,
            current: None,
            recovery_blockers: None,
            diagnostics: vec![diag(
                "CONFIG_EXISTS",
                format!(
                    "config file already exists; refusing to overwrite: {}",
                    config_path.display()
                ),
                Some(config_path.to_string_lossy().into_owned()),
            )],
        },
        Err(e) => Report {
            schema_version: 1,
            project: None,
            result: "invalid".to_string(),
            diagnostic_codes: vec!["CONFIG_WRITE".to_string()],
            exit_code: 2,
            history: None,
            current: None,
            recovery_blockers: None,
            diagnostics: vec![diag(
                "CONFIG_WRITE",
                format!("failed to create `{}`: {}", config_path.display(), e),
                None,
            )],
        },
    }
}

#[derive(Default)]
struct RawService {
    kind: String,
    argv: Option<Vec<String>>,
    deps: Vec<String>,
    env: Vec<(String, String)>,
    major: Option<i64>,
    storage: Option<String>,
    port: Option<i64>,
    auto_port: bool,
    ready_timeout_s: Option<i64>,
    ready_http: Option<String>,
    ready_status: Option<i64>,
    require_separate_kernel: bool,
    memory_limit_mib: Option<i64>,
}

fn collect_unknown(table: &toml::Table, allowed: &[&str], path: &str, diags: &mut Vec<Diagnostic>) {
    for key in table.keys() {
        if !allowed.contains(&key.as_str()) {
            let loc = if path.is_empty() {
                key.clone()
            } else {
                format!("{}.{}", path, key)
            };
            diags.push(diag(
                "CONFIG_UNKNOWN_KEY",
                format!("unknown key `{}` at `{}`", key, loc),
                Some(loc),
            ));
        }
    }
}

fn type_error(
    path: &str,
    expected: &str,
    actual: &Value,
    diags: &mut Vec<Diagnostic>,
) -> Option<()> {
    let kind = match actual {
        Value::String(_) => "string",
        Value::Integer(_) => "integer",
        Value::Float(_) => "float",
        Value::Boolean(_) => "boolean",
        Value::Array(_) => "array",
        Value::Table(_) => "table",
        Value::Datetime(_) => "datetime",
    };
    diags.push(diag(
        "CONFIG_TYPE",
        format!(
            "type mismatch at `{}`: expected {}, found {}",
            path, expected, kind
        ),
        Some(path.to_string()),
    ));
    None
}

fn get_i64(table: &toml::Table, key: &str, path: &str, diags: &mut Vec<Diagnostic>) -> Option<i64> {
    match table.get(key) {
        None => None,
        Some(Value::Integer(v)) => Some(*v),
        Some(other) => {
            type_error(&format!("{}.{}", path, key), "integer", other, diags);
            None
        }
    }
}

fn get_string(
    table: &toml::Table,
    key: &str,
    path: &str,
    diags: &mut Vec<Diagnostic>,
) -> Option<String> {
    match table.get(key) {
        None => None,
        Some(Value::String(v)) => Some(v.clone()),
        Some(other) => {
            type_error(&format!("{}.{}", path, key), "string", other, diags);
            None
        }
    }
}

fn parse_service(
    name: &str,
    value: &Value,
    diags: &mut Vec<Diagnostic>,
) -> Option<RawService> {
    let svc_path = format!("services.{}", name);
    let table = match value {
        Value::Table(t) => t,
        other => {
            type_error(&svc_path, "table", other, diags);
            return None;
        }
    };
    let mut raw = RawService::default();

    // kind first (determines allowed keys)
    let kind = match table.get("kind") {
        Some(Value::String(k)) => k.clone(),
        Some(other) => {
            type_error(&format!("{}.kind", svc_path), "string", other, diags);
            return None;
        }
        None => {
            diags.push(diag(
                "CONFIG_MISSING",
                format!("missing required key `kind` at `{}`", svc_path),
                Some(svc_path.clone()),
            ));
            return None;
        }
    };
    if kind != "postgres" && kind != "process" {
        diags.push(diag(
            "CONFIG_INVALID",
            format!(
                "invalid value at `{}.kind` (expected \"postgres\" or \"process\")",
                svc_path
            ),
            Some(format!("{}.kind", svc_path)),
        ));
        return None;
    }
    raw.kind = kind.clone();

    let allowed: &[&str] = if kind == "postgres" {
        &[
            "kind",
            "major",
            "storage",
            "port",
            "ready_timeout_s",
            "depends_on",
            "env",
            "require_separate_kernel",
            "memory_limit_mib",
        ]
    } else {
        &[
            "kind",
            "argv",
            "depends_on",
            "ready_timeout_s",
            "ready",
            "env",
            "require_separate_kernel",
            "memory_limit_mib",
        ]
    };
    collect_unknown(table, allowed, &svc_path, diags);

    if kind == "postgres" {
        match table.get("major") {
            Some(Value::Integer(v)) if *v > 0 => raw.major = Some(*v),
            Some(Value::Integer(_)) => diags.push(diag(
                "CONFIG_INVALID",
                format!("`{}.major` must be a positive integer", svc_path),
                Some(format!("{}.major", svc_path)),
            )),
            Some(other) => {
                type_error(&format!("{}.major", svc_path), "integer", other, diags);
            }
            None => diags.push(diag(
                "CONFIG_MISSING",
                format!("missing required key `major` at `{}`", svc_path),
                Some(svc_path.clone()),
            )),
        }
        match get_string(table, "storage", &svc_path, diags) {
            Some(s) if !s.is_empty() => raw.storage = Some(s),
            Some(_) => diags.push(diag(
                "CONFIG_INVALID",
                format!("`{}.storage` must be a non-empty string", svc_path),
                Some(format!("{}.storage", svc_path)),
            )),
            None => {
                if !table.contains_key("storage") {
                    diags.push(diag(
                        "CONFIG_MISSING",
                        format!("missing required key `storage` at `{}`", svc_path),
                        Some(svc_path.clone()),
                    ));
                }
            }
        }
        match table.get("port") {
            Some(Value::String(s)) if s == "auto" => {
                raw.auto_port = true;
                raw.port = None;
            }
            Some(Value::Integer(p)) if *p > 0 && *p <= 65535 => {
                raw.port = Some(*p);
                raw.auto_port = false;
            }
            Some(Value::Integer(_)) => diags.push(diag(
                "CONFIG_INVALID",
                format!(
                    "`{}.port` must be \"auto\" or an integer in 1..=65535",
                    svc_path
                ),
                Some(format!("{}.port", svc_path)),
            )),
            Some(Value::String(_)) => diags.push(diag(
                "CONFIG_INVALID",
                format!(
                    "invalid value at `{}.port` (expected \"auto\" or integer)",
                    svc_path
                ),
                Some(format!("{}.port", svc_path)),
            )),
            Some(other) => {
                type_error(&format!("{}.port", svc_path), "string or integer", other, diags);
            }
            None => diags.push(diag(
                "CONFIG_MISSING",
                format!("missing required key `port` at `{}`", svc_path),
                Some(svc_path.clone()),
            )),
        }
        if let Some(argv) = table.get("argv") {
            let _ = argv;
            diags.push(diag(
                "CONFIG_INVALID",
                format!(
                    "key `argv` is not allowed at `{}.argv` for kind \"postgres\"",
                    svc_path
                ),
                Some(format!("{}.argv", svc_path)),
            ));
        }
    } else {
        // process
        match table.get("argv") {
            Some(Value::Array(arr)) => {
                let mut out = Vec::new();
                let mut ok = true;
                for (i, item) in arr.iter().enumerate() {
                    match item {
                        Value::String(s) => out.push(s.clone()),
                        other => {
                            type_error(
                                &format!("{}.argv[{}]", svc_path, i),
                                "string",
                                other,
                                diags,
                            );
                            ok = false;
                        }
                    }
                }
                if out.is_empty() {
                    diags.push(diag(
                        "CONFIG_INVALID",
                        format!("`{}.argv` must not be empty", svc_path),
                        Some(format!("{}.argv", svc_path)),
                    ));
                } else if out[0].is_empty() {
                    diags.push(diag(
                        "CONFIG_INVALID",
                        format!("`{}.argv[0]` must not be empty", svc_path),
                        Some(format!("{}.argv[0]", svc_path)),
                    ));
                } else if ok {
                    raw.argv = Some(out);
                }
            }
            Some(other) => {
                type_error(&format!("{}.argv", svc_path), "array of strings", other, diags);
            }
            None => diags.push(diag(
                "CONFIG_MISSING",
                format!("missing required key `argv` at `{}`", svc_path),
                Some(svc_path.clone()),
            )),
        }
        if let Some(ready_val) = table.get("ready") {
            let ready_path = format!("{}.ready", svc_path);
            match ready_val {
                Value::Table(rt) => {
                    collect_unknown(rt, &["http", "status"], &ready_path, diags);
                    match rt.get("http") {
                        Some(Value::String(s)) if !s.is_empty() => raw.ready_http = Some(s.clone()),
                        Some(Value::String(_)) => diags.push(diag(
                            "CONFIG_INVALID",
                            format!("`{}.http` must be a non-empty string", ready_path),
                            Some(format!("{}.http", ready_path)),
                        )),
                        Some(other) => {
                            type_error(&format!("{}.http", ready_path), "string", other, diags);
                        }
                        None => diags.push(diag(
                            "CONFIG_MISSING",
                            format!("missing required key `http` at `{}`", ready_path),
                            Some(ready_path.clone()),
                        )),
                    }
                    match rt.get("status") {
                        Some(Value::Integer(v)) if *v >= 100 && *v <= 599 => {
                            raw.ready_status = Some(*v)
                        }
                        Some(Value::Integer(_)) => diags.push(diag(
                            "CONFIG_INVALID",
                            format!("`{}.status` must be an HTTP status code", ready_path),
                            Some(format!("{}.status", ready_path)),
                        )),
                        Some(other) => {
                            type_error(&format!("{}.status", ready_path), "integer", other, diags);
                        }
                        None => diags.push(diag(
                            "CONFIG_MISSING",
                            format!("missing required key `status` at `{}`", ready_path),
                            Some(ready_path.clone()),
                        )),
                    }
                }
                other => {
                    type_error(&ready_path, "table", other, diags);
                }
            }
        }
    }

    // common fields
    if let Some(timeout) = get_i64(table, "ready_timeout_s", &svc_path, diags) {
        if timeout <= 0 {
            diags.push(diag(
                "CONFIG_INVALID",
                format!("`{}.ready_timeout_s` must be a positive integer", svc_path),
                Some(format!("{}.ready_timeout_s", svc_path)),
            ));
        } else {
            raw.ready_timeout_s = Some(timeout);
        }
    } else if !table.contains_key("ready_timeout_s") {
        diags.push(diag(
            "CONFIG_MISSING",
            format!("missing required key `ready_timeout_s` at `{}`", svc_path),
            Some(svc_path.clone()),
        ));
    }

    match table.get("depends_on") {
        Some(Value::Array(arr)) => {
            let mut seen = BTreeSet::new();
            for (i, item) in arr.iter().enumerate() {
                match item {
                    Value::String(s) => {
                        if s.is_empty() {
                            diags.push(diag(
                                "CONFIG_INVALID",
                                format!(
                                    "`{}.depends_on[{}]` must not be empty",
                                    svc_path, i
                                ),
                                Some(format!("{}.depends_on[{}]", svc_path, i)),
                            ));
                        } else if !seen.insert(s.clone()) {
                            diags.push(diag(
                                "CONFIG_INVALID",
                                format!(
                                    "duplicate dependency `{}` at `{}.depends_on`",
                                    s, svc_path
                                ),
                                Some(format!("{}.depends_on", svc_path)),
                            ));
                        } else {
                            raw.deps.push(s.clone());
                        }
                    }
                    other => {
                        type_error(
                            &format!("{}.depends_on[{}]", svc_path, i),
                            "string",
                            other,
                            diags,
                        );
                    }
                }
            }
        }
        Some(other) => {
            type_error(
                &format!("{}.depends_on", svc_path),
                "array of strings",
                other,
                diags,
            );
        }
        None => {}
    }

    if let Some(env_val) = table.get("env") {
        let env_path = format!("{}.env", svc_path);
        match env_val {
            Value::Table(et) => {
                for (k, v) in et {
                    let key_path = format!("{}.{}", env_path, k);
                    match v {
                        Value::String(s) => raw.env.push((k.clone(), s.clone())),
                        other => {
                            type_error(&key_path, "string", other, diags);
                        }
                    }
                }
            }
            other => {
                type_error(&env_path, "table", other, diags);
            }
        }
    }

    match table.get("require_separate_kernel") {
        Some(Value::Boolean(b)) => raw.require_separate_kernel = *b,
        Some(other) => {
            type_error(
                &format!("{}.require_separate_kernel", svc_path),
                "boolean",
                other,
                diags,
            );
        }
        None => {}
    }

    match table.get("memory_limit_mib") {
        Some(Value::Integer(v)) if *v > 0 => raw.memory_limit_mib = Some(*v),
        Some(Value::Integer(_)) => diags.push(diag(
            "CONFIG_INVALID",
            format!("`{}.memory_limit_mib` must be a positive integer", svc_path),
            Some(format!("{}.memory_limit_mib", svc_path)),
        )),
        Some(other) => {
            type_error(
                &format!("{}.memory_limit_mib", svc_path),
                "integer",
                other,
                diags,
            );
        }
        None => {}
    }

    raw.deps.sort();
    raw.env.sort_by(|a, b| a.0.cmp(&b.0));
    Some(raw)
}

fn detect_cycles(
    deps: &BTreeMap<String, Vec<String>>,
    diags: &mut Vec<Diagnostic>,
) {
    fn dfs(
        node: &str,
        deps: &BTreeMap<String, Vec<String>>,
        state: &mut BTreeMap<String, u8>,
        stack: &mut Vec<String>,
        reported: &mut BTreeSet<String>,
        diags: &mut Vec<Diagnostic>,
    ) {
        state.insert(node.to_string(), 1);
        stack.push(node.to_string());
        if let Some(children) = deps.get(node) {
            for child in children {
                if child == node {
                    continue; // self dependency reported separately
                }
                match state.get(child).copied().unwrap_or(0) {
                    0 => dfs(child, deps, state, stack, reported, diags),
                    1 => {
                        if let Some(pos) = stack.iter().position(|n| n == child) {
                            let mut cyc: Vec<String> = stack[pos..].to_vec();
                            cyc.push(child.clone());
                            let key = cyc.join(" -> ");
                            if reported.insert(key.clone()) {
                                diags.push(diag(
                                    "CONFIG_CYCLE",
                                    format!("dependency cycle detected: {}", key),
                                    Some(child.clone()),
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        stack.pop();
        state.insert(node.to_string(), 2);
    }

    let mut state: BTreeMap<String, u8> = BTreeMap::new();
    let mut stack = Vec::new();
    let mut reported = BTreeSet::new();
    let nodes: Vec<String> = deps.keys().cloned().collect();
    for n in nodes {
        if state.get(&n).copied().unwrap_or(0) == 0 {
            dfs(&n, deps, &mut state, &mut stack, &mut reported, diags);
        }
    }
}

fn parse_env_ref(value: &str) -> Result<(&str, &str), String> {
    if let Some(idx) = value.find("${") {
        if !value.starts_with("${") || !value.ends_with('}') {
            return Err(
                "malformed reference (reference must be the whole value)".to_string(),
            );
        }
        let count_open = value.matches("${").count();
        let count_close = value.matches('}').count();
        if count_open != 1 || count_close != 1 || idx != 0 {
            return Err(
                "malformed reference (exactly one ${service.output} reference allowed)"
                    .to_string(),
            );
        }
        let inner = &value[2..value.len() - 1];
        match inner.rsplit_once('.') {
            Some((svc, out)) if !svc.is_empty() && !out.is_empty() => Ok((svc, out)),
            _ => Err("malformed reference (expected ${service.output})".to_string()),
        }
    } else {
        Err("no reference".to_string())
    }
}

fn contains_ref_marker(value: &str) -> bool {
    value.contains("${")
}

pub(crate) fn resolve_artifact_path(root: &str, path: &str) -> String {
    let p = Path::new(path);
    if p.is_absolute() {
        normalize_path(p)
    } else {
        normalize_path(&Path::new(root).join(p))
    }
}

pub(crate) fn artifact_file_digest(spec: &ServiceSpec, root: &str) -> Option<String> {
    let resolved = resolve_artifact_path(root, &spec.artifact.path);
    file_sha256(Path::new(&resolved))
}

fn env_canonical(env: &EnvBinding) -> serde_json::Value {
    if let Some(secret) = &env.secret {
        serde_json::json!({
            "name": env.name,
            "secret": secret.id,
        })
    } else {
        serde_json::json!({
            "name": env.name,
            "literal": env.literal,
            "dependency": env.dependency,
            "output": env.output,
        })
    }
}

fn service_canonical_no_artifact_digest(spec: &ServiceSpec) -> serde_json::Value {
    serde_json::json!({
        "id": spec.id,
        "kind": spec.kind,
        "dependencies": spec.dependencies,
        "artifact": {
            "argv": spec.artifact.argv,
            "path": spec.artifact.path,
            "identity": spec.artifact.identity,
            "version": spec.artifact.version,
        },
        "requirements": spec.requirements.iter().map(|r| serde_json::json!({
            "id": r.id, "required": r.required, "capability": r.capability,
            "value": r.value, "timing": r.timing,
        })).collect::<Vec<_>>(),
        "lifecycle": {
            "trust": spec.lifecycle.trust,
            "storage": spec.lifecycle.storage,
            "port": spec.lifecycle.port,
            "auto_port": spec.lifecycle.auto_port,
            "no_detach": spec.lifecycle.no_detach,
        },
        "readiness": {
            "kind": spec.readiness.kind,
            "target": spec.readiness.target,
            "expected_status": spec.readiness.expected_status,
            "timeout_ms": spec.readiness.timeout_ms,
        },
        "environment": spec.environment.iter().map(env_canonical).collect::<Vec<_>>(),
    })
}

fn contract_canonical(contract: &Contract) -> String {
    let value = serde_json::json!({
        "project": contract.project,
        "display_name": contract.display_name,
        "schema_version": contract.schema_version,
        "services": contract.services.iter().map(service_canonical_no_artifact_digest).collect::<Vec<_>>(),
    });
    serde_json::to_string(&value).unwrap_or_default()
}

/// RevisionId derived from normalized ServiceSpec plus actual artifact content digest
/// ("unverified" when the artifact cannot be read).
pub(crate) fn revision_id(spec: &ServiceSpec, root: &str) -> RevisionId {
    let artifact_digest = artifact_file_digest(spec, root)
        .unwrap_or_else(|| "unverified".to_string());
    let mut base = service_canonical_no_artifact_digest(spec);
    if let Some(obj) = base.as_object_mut() {
        if let Some(art) = obj.get_mut("artifact").and_then(|v| v.as_object_mut()) {
            art.insert(
                "content_digest".to_string(),
                serde_json::Value::String(artifact_digest),
            );
        }
    }
    let canonical = serde_json::to_string(&base).unwrap_or_default();
    format!("rev-{}", sha256_hex(canonical.as_bytes()))
}

pub fn compile_contract(src: &SourceConfig) -> (Option<Contract>, Report) {
    let mut diags: Vec<Diagnostic> = Vec::new();

    let root_table: toml::Table = match src.content.parse::<toml::Table>() {
        Ok(t) => t,
        Err(e) => {
            let (line, col) = e
                .span()
                .map(|sp| line_col(&src.content, sp.start))
                .unwrap_or((0, 0));
            // Use only the parser message, never the full Display (which includes
            // a snippet of the offending source line and could echo secrets).
            let msg = e.message().replace('\n', " ");
            diags.push(diag(
                "CONFIG_PARSE",
                format!(
                    "TOML parse error in `{}` at line {}:{}: {}",
                    src.path, line, col, msg
                ),
                Some(src.path.clone()),
            ));
            return fail_report(diags);
        }
    };

    collect_unknown(&root_table, &["schema", "project", "services"], "", &mut diags);

    // schema
    match root_table.get("schema") {
        Some(Value::Integer(1)) => {}
        Some(Value::Integer(_)) => diags.push(diag(
            "CONFIG_SCHEMA",
            "unsupported `schema` value (only schema = 1 is supported)".to_string(),
            Some("schema".to_string()),
        )),
        Some(other) => {
            type_error("schema", "integer", other, &mut diags);
        }
        None => diags.push(diag(
            "CONFIG_MISSING",
            "missing required key `schema`".to_string(),
            Some("schema".to_string()),
        )),
    }

    // project
    let mut display_name = String::new();
    let mut trust = String::new();
    match root_table.get("project") {
        Some(Value::Table(pt)) => {
            collect_unknown(pt, &["name", "trust"], "project", &mut diags);
            match pt.get("name") {
                Some(Value::String(s)) if !s.is_empty() => display_name = s.clone(),
                Some(Value::String(_)) => diags.push(diag(
                    "CONFIG_INVALID",
                    "`project.name` must be a non-empty string".to_string(),
                    Some("project.name".to_string()),
                )),
                Some(other) => {
                    type_error("project.name", "string", other, &mut diags);
                }
                None => diags.push(diag(
                    "CONFIG_MISSING",
                    "missing required key `project.name`".to_string(),
                    Some("project.name".to_string()),
                )),
            }
            match pt.get("trust") {
                Some(Value::String(s)) => {
                    if s == "local-trusted" {
                        trust = s.clone();
                    } else {
                        diags.push(diag(
                            "CONFIG_INVALID",
                            "invalid value at `project.trust` (only \"local-trusted\" is supported)"
                                .to_string(),
                            Some("project.trust".to_string()),
                        ));
                    }
                }
                Some(other) => {
                    type_error("project.trust", "string", other, &mut diags);
                }
                None => diags.push(diag(
                    "CONFIG_MISSING",
                    "missing required key `project.trust`".to_string(),
                    Some("project.trust".to_string()),
                )),
            }
        }
        Some(other) => {
            type_error("project", "table", other, &mut diags);
        }
        None => diags.push(diag(
            "CONFIG_MISSING",
            "missing required table `project`".to_string(),
            Some("project".to_string()),
        )),
    }

    // services
    let mut raws: BTreeMap<String, RawService> = BTreeMap::new();
    match root_table.get("services") {
        Some(Value::Table(st)) => {
            for (name, val) in st {
                if name.is_empty() {
                    diags.push(diag(
                        "CONFIG_INVALID",
                        "service name must not be empty".to_string(),
                        Some("services".to_string()),
                    ));
                    continue;
                }
                if let Some(raw) = parse_service(name, val, &mut diags) {
                    raws.insert(name.clone(), raw);
                }
            }
        }
        Some(other) => {
            type_error("services", "table", other, &mut diags);
        }
        None => diags.push(diag(
            "CONFIG_MISSING",
            "missing required table `services`".to_string(),
            Some("services".to_string()),
        )),
    }

    // dependency validation
    let all_names: BTreeSet<String> = raws.keys().cloned().collect();
    let mut dep_graph: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (name, raw) in &raws {
        let mut present_deps = Vec::new();
        for dep in &raw.deps {
            let loc = format!("services.{}.depends_on", name);
            if dep == name {
                diags.push(diag(
                    "CONFIG_DEPENDENCY",
                    format!("self dependency at `{}`: {} -> {}", loc, name, name),
                    Some(loc),
                ));
                continue;
            }
            if !all_names.contains(dep) {
                diags.push(diag(
                    "CONFIG_DEPENDENCY",
                    format!(
                        "undefined dependency `{}` at `{}` (service `{}` depends on `{}`)",
                        dep, loc, name, dep
                    ),
                    Some(loc),
                ));
                continue;
            }
            present_deps.push(dep.clone());
        }
        dep_graph.insert(name.clone(), present_deps);
    }
    detect_cycles(&dep_graph, &mut diags);

    // env reference validation
    for (name, raw) in &raws {
        for (key, val) in &raw.env {
            let loc = format!("services.{}.env.{}", name, key);
            if !contains_ref_marker(val) {
                continue; // literal
            }
            match parse_env_ref(val) {
                Ok((dep, output)) => {
                    if !matches!(output, "host" | "port" | "database" | "user") {
                        diags.push(diag(
                            "CONFIG_REFERENCE",
                            format!(
                                "invalid output in reference at `{}` (allowed: host, port, database, user)",
                                loc
                            ),
                            Some(loc.clone()),
                        ));
                    }
                    if !all_names.contains(dep) {
                        diags.push(diag(
                            "CONFIG_REFERENCE",
                            format!(
                                "undefined referenced service `{}` at `{}`",
                                dep, loc
                            ),
                            Some(loc.clone()),
                        ));
                    } else if !raw.deps.contains(&dep.to_string()) {
                        diags.push(diag(
                            "CONFIG_REFERENCE",
                            format!(
                                "reference to non-dependency service `{}` at `{}` (only direct dependencies are allowed)",
                                dep, loc
                            ),
                            Some(loc.clone()),
                        ));
                    }
                }
                Err(msg) => {
                    diags.push(diag(
                        "CONFIG_REFERENCE",
                        format!("{} at `{}`", msg, loc),
                        Some(loc),
                    ));
                }
            }
        }
    }

    if !diags.is_empty() {
        return fail_report(diags);
    }

    // Derive project root from the source config path's parent directory.
    let src_path = Path::new(&src.path);
    let parent = src_path.parent().filter(|p| !p.as_os_str().is_empty());
    let root_dir = match parent {
        Some(p) => normalize_dir(p),
        None => normalize_dir(Path::new(".")),
    };
    let project = project_id_for_root(&root_dir);

    // Build normalized ServiceSpecs
    let mut services: Vec<ServiceSpec> = Vec::new();
    for (name, raw) in &raws {
        let sid = format!("{}#{}", project, name);
        let dependencies: Vec<ServiceId> = raw
            .deps
            .iter()
            .map(|d| format!("{}#{}", project, d))
            .collect();

        let (artifact, lifecycle, readiness, requirements) = if raw.kind == "postgres" {
            let mut ok = true;
            if raw.major.is_none() || raw.storage.is_none() || raw.ready_timeout_s.is_none() {
                ok = false;
            }
            let _ = ok;
            let major = raw.major.unwrap_or(0);
            let storage = raw.storage.clone().unwrap_or_default();
            let timeout_ms = raw.ready_timeout_s.unwrap_or(0) * 1000;
            let artifact = ArtifactRef {
                argv: vec!["postgres".to_string()],
                path: "postgres".to_string(),
                identity: None,
                version: None,
            };
            let lifecycle = Lifecycle {
                trust: trust.clone(),
                storage: Some(storage),
                port: raw.port,
                auto_port: raw.auto_port,
                no_detach: true,
            };
            let readiness = ReadinessCheck {
                kind: "postgres".to_string(),
                target: None,
                expected_status: None,
                timeout_ms,
            };
            let mut requirements = Vec::new();
            requirements.push(Requirement {
                id: "postgres_major".to_string(),
                required: true,
                capability: "postgres_major".to_string(),
                value: major.to_string(),
                timing: "preflight".to_string(),
            });
            if raw.require_separate_kernel {
                requirements.push(Requirement {
                    id: "separate_kernel".to_string(),
                    required: true,
                    capability: "separate_kernel".to_string(),
                    value: "true".to_string(),
                    timing: "preflight".to_string(),
                });
            }
            if let Some(mem) = raw.memory_limit_mib {
                requirements.push(Requirement {
                    id: "memory_limit".to_string(),
                    required: true,
                    capability: "memory_limit_mib".to_string(),
                    value: mem.to_string(),
                    timing: "preflight".to_string(),
                });
            }
            (artifact, lifecycle, readiness, requirements)
        } else {
            let timeout_ms = raw.ready_timeout_s.unwrap_or(0) * 1000;
            let raw_argv = raw.argv.clone().unwrap_or_default();
            let mut argv = raw_argv;
            let path = if let Some(first) = argv.first_mut() {
                let normalized = if Path::new(first.as_str()).is_absolute() {
                    normalize_path(Path::new(first.as_str()))
                } else {
                    normalize_path(&Path::new(&root_dir).join(first.as_str()))
                };
                *first = normalized.clone();
                normalized
            } else {
                String::new()
            };
            let artifact = ArtifactRef {
                argv,
                path,
                identity: None,
                version: None,
            };
            let lifecycle = Lifecycle {
                trust: trust.clone(),
                storage: None,
                port: None,
                auto_port: false,
                no_detach: true,
            };
            let readiness = if let (Some(http), Some(status)) =
                (raw.ready_http.clone(), raw.ready_status)
            {
                ReadinessCheck {
                    kind: "http".to_string(),
                    target: Some(http),
                    expected_status: Some(status),
                    timeout_ms,
                }
            } else {
                ReadinessCheck {
                    kind: "child".to_string(),
                    target: None,
                    expected_status: None,
                    timeout_ms,
                }
            };
            let mut requirements = Vec::new();
            if raw.require_separate_kernel {
                requirements.push(Requirement {
                    id: "separate_kernel".to_string(),
                    required: true,
                    capability: "separate_kernel".to_string(),
                    value: "true".to_string(),
                    timing: "preflight".to_string(),
                });
            }
            if let Some(mem) = raw.memory_limit_mib {
                requirements.push(Requirement {
                    id: "memory_limit".to_string(),
                    required: true,
                    capability: "memory_limit_mib".to_string(),
                    value: mem.to_string(),
                    timing: "preflight".to_string(),
                });
            }
            (artifact, lifecycle, readiness, requirements)
        };

        let mut environment = Vec::new();
        for (env_name, val) in &raw.env {
            if contains_ref_marker(val) {
                if let Ok((dep, output)) = parse_env_ref(val) {
                    environment.push(EnvBinding {
                        name: env_name.clone(),
                        literal: None,
                        dependency: Some(format!("{}#{}", project, dep)),
                        output: Some(output.to_string()),
                        secret: None,
                    });
                    continue;
                }
            }
            environment.push(EnvBinding {
                name: env_name.clone(),
                literal: Some(val.clone()),
                dependency: None,
                output: None,
                secret: None,
            });
        }

        services.push(ServiceSpec {
            id: sid,
            kind: raw.kind.clone(),
            dependencies,
            artifact,
            requirements,
            lifecycle,
            readiness,
            environment,
        });
    }
    services.sort_by(|a, b| a.id.cmp(&b.id));

    let mut contract = Contract {
        project,
        display_name,
        schema_version: 1,
        digest: String::new(),
        services,
    };
    let canonical = contract_canonical(&contract);
    contract.digest = sha256_hex(canonical.as_bytes());

    let project_id = contract.project.clone();
    (Some(contract), ok_report(Some(project_id)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let base = std::env::temp_dir().join(format!(
            "qurm-test-a-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        base
    }

    fn compile(content: &str, path: &Path) -> (Option<Contract>, Report) {
        let (c, r) = compile_contract(&SourceConfig {
            path: path.to_string_lossy().into_owned(),
            content: content.to_string(),
        });
        (c, r)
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
PGPORT = "${db.port}"
PGDATABASE = "${db.database}"
PGUSER = "${db.user}"
PORT = "18080"
"#;

    #[test]
    fn init_creates_template_exclusively_and_does_not_overwrite() {
        let dir = temp_dir("init");
        let cfg_path = dir.join("qurm.toml");
        let cmd = Command {
            verb: "init".to_string(),
            root: cfg_path.to_string_lossy().into_owned(),
            service: None,
            json: false,
        };
        let r1 = init_config(&cmd);
        assert_eq!(r1.exit_code, 0, "{:?}", r1.diagnostics);
        assert_eq!(r1.result, "ok");
        let written = fs::read_to_string(&cfg_path).unwrap();
        assert_eq!(written, CONFIG_TEMPLATE);

        fs::write(&cfg_path, "# sentinel\n").unwrap();
        let r2 = init_config(&cmd);
        assert_eq!(r2.exit_code, 2);
        assert_eq!(r2.result, "already_exists");
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), "# sentinel\n");

        // Directory argument resolves to qurm.toml inside
        let dir2 = temp_dir("initdir");
        let cmd2 = Command {
            verb: "init".to_string(),
            root: dir2.to_string_lossy().into_owned(),
            service: None,
            json: false,
        };
        let r3 = init_config(&cmd2);
        assert_eq!(r3.exit_code, 0);
        assert!(dir2.join("qurm.toml").exists());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    #[test]
    fn template_compiles_and_normalizes_ids_and_artifact() {
        let dir = temp_dir("normal");
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let api_file = bin.join("api");
        fs::write(&api_file, b"#!/bin/sh\necho hi\n").unwrap();
        let cfg = dir.join("qurm.toml");

        let (contract, report) = compile(BASE, &cfg);
        assert_eq!(report.exit_code, 0, "{:?}", report.diagnostics);
        let contract = contract.unwrap();
        assert!(contract.project.starts_with("proj-"));
        assert_eq!(
            project_id_for_root("/qurm/fixed/root"),
            "proj-acd22bcf3d6daf48b092cba514f68090d69ede322a5c553ad7c3b4b13583b11d"
        );
        assert_eq!(contract.schema_version, 1);
        assert_eq!(contract.display_name, "ledger");
        assert_eq!(contract.services.len(), 2);

        let db = contract
            .services
            .iter()
            .find(|s| s.id.ends_with("#db"))
            .unwrap();
        let api = contract
            .services
            .iter()
            .find(|s| s.id.ends_with("#api"))
            .unwrap();
        assert_eq!(db.id, format!("{}#db", contract.project));
        assert_eq!(api.id, format!("{}#api", contract.project));
        assert_eq!(api.dependencies, vec![db.id.clone()]);
        assert_eq!(
            api.artifact.path,
            fs::canonicalize(&api_file).unwrap().to_string_lossy()
        );
        assert!(api.artifact.argv[0].starts_with('/'));
        assert_eq!(api.artifact.argv.len(), 1);
        assert_eq!(api.environment.len(), 5);
        let pghost = api
            .environment
            .iter()
            .find(|e| e.name == "PGHOST")
            .unwrap();
        assert_eq!(pghost.dependency.as_ref().unwrap(), &db.id);
        assert_eq!(pghost.output.as_deref(), Some("host"));
        assert!(pghost.literal.is_none());
        let port = api
            .environment
            .iter()
            .find(|e| e.name == "PORT")
            .unwrap();
        assert_eq!(port.literal.as_deref(), Some("18080"));
        assert!(port.dependency.is_none());

        // requirements
        assert!(db.requirements.iter().any(|r| r.capability == "postgres_major"
            && r.id == "postgres_major"
            && r.value == "17"
            && r.timing == "preflight"
            && r.required));
        assert!(db.lifecycle.auto_port);
        assert_eq!(db.lifecycle.port, None);
        assert_eq!(
            db.lifecycle.storage.as_deref(),
            Some("project-persistent")
        );
        assert_eq!(api.readiness.kind, "http");
        assert_eq!(api.readiness.expected_status, Some(200));
        assert_eq!(api.readiness.timeout_ms, 20000);
        assert!(contract.digest.len() == 64);

        // compile twice yields same digest
        let (c2, r2) = compile(BASE, &cfg);
        assert_eq!(r2.exit_code, 0);
        assert_eq!(c2.unwrap().digest, contract.digest);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn requirements_from_flags_and_memory() {
        let dir = temp_dir("req");
        let cfg = dir.join("qurm.toml");
        let content = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.s]
kind = "process"
argv = ["/bin/true"]
require_separate_kernel = true
memory_limit_mib = 256
ready_timeout_s = 5
"#;
        let (contract, report) = compile(content, &cfg);
        assert_eq!(report.exit_code, 0, "{:?}", report.diagnostics);
        let c = contract.unwrap();
        let reqs = &c.services[0].requirements;
        let sk = reqs.iter().find(|r| r.id == "separate_kernel").unwrap();
        assert_eq!(sk.capability, "separate_kernel");
        assert_eq!(sk.value, "true");
        assert!(sk.required);
        assert_eq!(sk.timing, "preflight");
        let mem = reqs.iter().find(|r| r.id == "memory_limit").unwrap();
        assert_eq!(mem.capability, "memory_limit_mib");
        assert_eq!(mem.value, "256");
        assert!(mem.required);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_keys_rejected_at_all_levels() {
        let dir = temp_dir("unknown");
        let cfg = dir.join("qurm.toml");
        // root
        let content = "changes = 1\nschema = 1\n".to_string();
        let (c, r) = compile(&content, &cfg);
        assert!(c.is_none());
        assert_eq!(r.exit_code, 2);
        assert!(r
            .diagnostics
            .iter()
            .any(|d| d.code == "CONFIG_UNKNOWN_KEY"
                && d.message.contains("changes")
                && d.message.contains("`changes`")));

        // project
        let content = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
bogus = 1
[services.s]
kind = "process"
argv = ["/bin/true"]
ready_timeout_s = 5
"#;
        let (c, r) = compile(content, &cfg);
        assert!(c.is_none() && r.exit_code == 2);
        assert!(r
            .diagnostics
            .iter()
            .any(|d| d.message.contains("bogus") && d.message.contains("project.bogus")));

        // service
        let content = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.s]
kind = "process"
argv = ["/bin/true"]
ready_timeout_s = 5
mystery = true
"#;
        let (c, r) = compile(content, &cfg);
        assert!(c.is_none() && r.exit_code == 2);
        assert!(r
            .diagnostics
            .iter()
            .any(|d| d.message.contains("mystery") && d.message.contains("services.s")));

        // ready
        let content = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.s]
kind = "process"
argv = ["/bin/true"]
ready_timeout_s = 5
ready = { http = "http://127.0.0.1:1/", status = 200, path = "/" }
"#;
        let (c, r) = compile(content, &cfg);
        assert!(c.is_none() && r.exit_code == 2);
        assert!(r
            .diagnostics
            .iter()
            .any(|d| d.message.contains("path") && d.message.contains("services.s.ready")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cycles_and_undefined_and_non_dependency_refs_rejected() {
        let dir = temp_dir("deps");
        let cfg = dir.join("qurm.toml");
        let cycle = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.a]
kind = "process"
argv = ["/bin/true"]
depends_on = ["b"]
ready_timeout_s = 5
[services.b]
kind = "process"
argv = ["/bin/true"]
depends_on = ["a"]
ready_timeout_s = 5
"#;
        let (c, r) = compile(cycle, &cfg);
        assert!(c.is_none());
        assert_eq!(r.exit_code, 2);
        let cyc = r
            .diagnostics
            .iter()
            .find(|d| d.code == "CONFIG_CYCLE")
            .expect("cycle diagnostic");
        assert!(cyc.message.contains("a -> b -> a") || cyc.message.contains("b -> a -> b"), "{}", cyc.message);

        let undefined = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.a]
kind = "process"
argv = ["/bin/true"]
depends_on = ["ghost"]
ready_timeout_s = 5
"#;
        let (c, r) = compile(undefined, &cfg);
        assert!(c.is_none() && r.exit_code == 2);
        assert!(r.diagnostics.iter().any(|d| d.code == "CONFIG_DEPENDENCY"
            && d.message.contains("ghost")));

        let self_dep = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.a]
kind = "process"
argv = ["/bin/true"]
depends_on = ["a"]
ready_timeout_s = 5
"#;
        let (c, r) = compile(self_dep, &cfg);
        assert!(c.is_none() && r.exit_code == 2);
        assert!(r.diagnostics.iter().any(|d| d.code == "CONFIG_DEPENDENCY"
            && d.message.contains("self dependency")));

        // env reference to non-dependency service
        let non_dep = r#"schema = 1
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
ready_timeout_s = 5
[services.api.env]
PGHOST = "${db.host}"
"#;
        let (c, r) = compile(non_dep, &cfg);
        assert!(c.is_none() && r.exit_code == 2);
        let d = r
            .diagnostics
            .iter()
            .find(|d| d.code == "CONFIG_REFERENCE")
            .unwrap();
        assert!(d.message.contains("non-dependency") && d.message.contains("services.api.env.PGHOST"), "{}", d.message);

        // undefined service and invalid output in ref
        let bad_ref = r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.api]
kind = "process"
argv = ["/bin/true"]
depends_on = []
ready_timeout_s = 5
[services.api.env]
X = "${nope.host}"
Y = "${api.password}"
"#;
        let (c, r) = compile(bad_ref, &cfg);
        assert!(c.is_none() && r.exit_code == 2);
        assert!(r.diagnostics.iter().any(|d| d.code == "CONFIG_REFERENCE"
            && d.message.contains("undefined referenced service")));
        assert!(r.diagnostics.iter().any(|d| d.code == "CONFIG_REFERENCE"
            && d.message.contains("invalid output") || d.message.contains("non-dependency")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reject_type_mismatch_and_semantic_errors() {
        let dir = temp_dir("types");
        let cfg = dir.join("qurm.toml");
        let bad_cases: Vec<(&str, String)> = vec![
            ("schema != 1", BASE.replace("schema = 1", "schema = 2")),
            ("bad trust", BASE.replace("local-trusted", "remote")),
            ("bad kind", BASE.replace("kind = \"postgres\"", "kind = \"docker\"")),
            ("postgres argv", BASE.replace("major = 17", "major = 17\nargv = [\"pg\"]")),
            ("bad port", BASE.replace("port = \"auto\"", "port = \"random\"")),
            ("bad timeout", BASE.replace("ready_timeout_s = 30", "ready_timeout_s = 0")),
            ("bad mem", BASE.replace("ready_timeout_s = 30", "ready_timeout_s = 30\nmemory_limit_mib = 0")),
            ("missing argv", r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.s]
kind = "process"
ready_timeout_s = 5
"#.to_string()),
            ("empty argv", r#"schema = 1
[project]
name = "p"
trust = "local-trusted"
[services.s]
kind = "process"
argv = []
ready_timeout_s = 5
"#.to_string()),
            ("type mismatch", BASE.replace("major = 17", "major = \"17\"")),
            ("duplicate key", format!("{}\n{}", BASE, "[services.db]\nkind = \"postgres\"")),
        ];
        for (label, content) in bad_cases {
            let (c, r) = compile(&content, &cfg);
            assert!(c.is_none(), "{}: expected failure", label);
            assert_eq!(r.exit_code, 2, "{}: exit", label);
            assert!(!r.diagnostics.is_empty(), "{}: empty diagnostics", label);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_error_diagnostic_does_not_echo_source_line() {
        let dir = temp_dir("parseleak");
        let cfg = dir.join("qurm.toml");
        let secret = "PGSECRET_TOKEN_9f3a7c";
        let content = format!(
            "schema = 1\n[services.db.env]\nPGPASSWORD = \"{}\n",
            secret
        );
        let (c, r) = compile(&content, &cfg);
        assert!(c.is_none());
        assert_eq!(r.exit_code, 2);
        let d = r
            .diagnostics
            .iter()
            .find(|d| d.code == "CONFIG_PARSE")
            .expect("parse diagnostic");
        assert!(!d.message.contains(secret), "diagnostic leaked secret: {}", d.message);
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains(secret), "report JSON leaked secret");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diagnostics_do_not_echo_config_values() {
        let dir = temp_dir("valuelk");
        let cfg = dir.join("qurm.toml");
        let cases: Vec<(&str, String, &str)> = vec![
            (
                "parse error unterminated string",
                "schema = 1\n[services.db.env]\nPGPASSWORD = \"SECRET_TOKEN_PARSE\n".to_string(),
                "SECRET_TOKEN_PARSE",
            ),
            (
                "parse error bare token",
                "schema = SECRET_TOKEN_BARE\n".to_string(),
                "SECRET_TOKEN_BARE",
            ),
            (
                "schema type error string",
                "schema = \"SECRET_TOKEN_SCHEMA\"\n".to_string(),
                "SECRET_TOKEN_SCHEMA",
            ),
            (
                "invalid trust string",
                "schema = 1\n[project]\nname = \"p\"\ntrust = \"SECRET_TOKEN_TRUST\"\n".to_string(),
                "SECRET_TOKEN_TRUST",
            ),
            (
                "invalid kind string",
                "schema = 1\n[project]\nname = \"p\"\ntrust = \"local-trusted\"\n[services.s]\nkind = \"SECRET_TOKEN_KIND\"\n".to_string(),
                "SECRET_TOKEN_KIND",
            ),
            (
                "invalid port string",
                "schema = 1\n[project]\nname = \"p\"\ntrust = \"local-trusted\"\n[services.db]\nkind = \"postgres\"\nmajor = 17\nstorage = \"project-persistent\"\nport = \"SECRET_TOKEN_PORT\"\nready_timeout_s = 5\n".to_string(),
                "SECRET_TOKEN_PORT",
            ),
            (
                "argv type error string",
                "schema = 1\n[project]\nname = \"p\"\ntrust = \"local-trusted\"\n[services.s]\nkind = \"process\"\nargv = \"SECRET_TOKEN_ARGV\"\nready_timeout_s = 5\n".to_string(),
                "SECRET_TOKEN_ARGV",
            ),
            (
                "env type error array",
                "schema = 1\n[project]\nname = \"p\"\ntrust = \"local-trusted\"\n[services.s]\nkind = \"process\"\nargv = [\"/bin/true\"]\nready_timeout_s = 5\n[services.s.env]\nPGPASSWORD = [\"SECRET_TOKEN_ENV\"]\n".to_string(),
                "SECRET_TOKEN_ENV",
            ),
            (
                "malformed env reference",
                "schema = 1\n[project]\nname = \"p\"\ntrust = \"local-trusted\"\n[services.s]\nkind = \"process\"\nargv = [\"/bin/true\"]\nready_timeout_s = 5\n[services.s.env]\nTOKEN = \"${SECRET_TOKEN_REF\"\n".to_string(),
                "SECRET_TOKEN_REF",
            ),
            (
                "invalid env reference output",
                "schema = 1\n[project]\nname = \"p\"\ntrust = \"local-trusted\"\n[services.db]\nkind = \"postgres\"\nmajor = 17\nstorage = \"project-persistent\"\nport = \"auto\"\nready_timeout_s = 5\n[services.api]\nkind = \"process\"\nargv = [\"/bin/true\"]\ndepends_on = [\"db\"]\nready_timeout_s = 5\n[services.api.env]\nX = \"${db.SECRET_TOKEN_OUT}\"\n".to_string(),
                "SECRET_TOKEN_OUT",
            ),
        ];
        for (label, content, secret) in cases {
            let (c, r) = compile(&content, &cfg);
            assert!(c.is_none(), "{label}: expected compile failure");
            assert_eq!(r.exit_code, 2, "{label}: exit code");
            let json = serde_json::to_string(&r).unwrap();
            assert!(
                !json.contains(secret),
                "{label}: diagnostic leaked config value {secret}: {json}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn revision_changes_with_artifact_content_and_marks_unverified() {
        let dir = temp_dir("rev");
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let api_file = bin.join("api");
        fs::write(&api_file, b"v1").unwrap();
        let cfg = dir.join("qurm.toml");
        let (contract, _) = compile(BASE, &cfg);
        let contract = contract.unwrap();
        let api = contract
            .services
            .iter()
            .find(|s| s.id.ends_with("#api"))
            .unwrap();
        let root = normalize_dir(&dir);
        let r1 = revision_id(api, &root);

        fs::write(&api_file, b"v2").unwrap();
        let r2 = revision_id(api, &root);
        assert_ne!(r1, r2);

        fs::remove_file(&api_file).unwrap();
        let r3 = revision_id(api, &root);
        assert_ne!(r2, r3);
        assert_ne!(r3, r1);
        // postgres has no artifact in root -> unverified, deterministic
        let db = contract
            .services
            .iter()
            .find(|s| s.id.ends_with("#db"))
            .unwrap();
        let rp1 = revision_id(db, &root);
        let rp2 = revision_id(db, &root);
        assert_eq!(rp1, rp2);
        let _ = fs::remove_dir_all(&dir);
    }
}
