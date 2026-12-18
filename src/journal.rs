//! Slice B: SQLite journal for Qurm (mod.journal).
//!
//! The writer is the single authoritative writer per state DB. Queries use a
//! read-only SQLite connection and never initialise or migrate the store.
use crate::types::*;
use rusqlite::{params, Connection, ErrorCode, OpenFlags, OptionalExtension, TransactionBehavior};
use std::path::Path;
use std::time::Duration;

pub const SCHEMA_VERSION: i64 = 1;

const SCHEMA_SQL: &str = r#"
CREATE TABLE meta(
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE runs(
    id TEXT PRIMARY KEY,
    project TEXT NOT NULL,
    node TEXT NOT NULL,
    plan TEXT NOT NULL,
    control_endpoint TEXT NOT NULL,
    failure TEXT,
    json TEXT NOT NULL
);
CREATE TABLE desired(
    run TEXT PRIMARY KEY REFERENCES runs(id),
    generation INTEGER NOT NULL,
    target TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE TABLE desired_history(
    run TEXT NOT NULL,
    generation INTEGER NOT NULL,
    target TEXT NOT NULL,
    json TEXT NOT NULL,
    PRIMARY KEY (run, generation)
);
CREATE TABLE plans(
    id TEXT PRIMARY KEY,
    json TEXT NOT NULL
);
CREATE TABLE decisions(
    id TEXT PRIMARY KEY,
    json TEXT NOT NULL
);
CREATE TABLE operations(
    id TEXT PRIMARY KEY,
    run TEXT NOT NULL REFERENCES runs(id),
    generation INTEGER NOT NULL,
    json TEXT NOT NULL
);
CREATE TABLE attempts(
    id TEXT PRIMARY KEY,
    operation TEXT NOT NULL REFERENCES operations(id),
    execution TEXT,
    ordinal INTEGER NOT NULL,
    result TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE TABLE executions(
    id TEXT PRIMARY KEY,
    run TEXT NOT NULL REFERENCES runs(id),
    instance TEXT NOT NULL,
    revision TEXT NOT NULL,
    phase TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE TABLE observations(
    id TEXT PRIMARY KEY,
    execution TEXT,
    attribute TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE TABLE evidence(
    id TEXT PRIMARY KEY,
    observation_id TEXT REFERENCES observations(id),
    json TEXT NOT NULL
);
CREATE TABLE events(
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run TEXT NOT NULL,
    json TEXT NOT NULL
);
CREATE TABLE divergences(
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    json TEXT NOT NULL
);
CREATE INDEX idx_operations_run ON operations(run);
CREATE INDEX idx_attempts_operation ON attempts(operation);
CREATE INDEX idx_executions_run ON executions(run);
CREATE INDEX idx_observations_execution ON observations(execution);
CREATE INDEX idx_events_run ON events(run);
"#;

fn db_err(e: rusqlite::Error) -> String {
    format!("sqlite: {e}")
}

fn is_busy(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(err, _)
            if matches!(err.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

fn is_corrupt(e: &rusqlite::Error) -> bool {
    matches!(
        e,
        rusqlite::Error::SqliteFailure(err, _)
            if matches!(err.code, ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase)
    )
}

fn classify_read_error(e: &rusqlite::Error) -> (&'static str, &'static str) {
    if is_busy(e) {
        ("busy", "store_busy")
    } else if is_corrupt(e) {
        ("recovery_required", "recovery_required")
    } else {
        let msg = e.to_string().to_ascii_lowercase();
        if msg.contains("readonly") || msg.contains("read-only") || msg.contains("recovery") {
            ("recovery_required", "recovery_required")
        } else {
            ("unavailable", "store_unavailable")
        }
    }
}

fn diag(code: &str, severity: &str, message: impl Into<String>, subject: Option<String>) -> Diagnostic {
    Diagnostic {
        code: code.to_string(),
        severity: severity.to_string(),
        message: message.into(),
        subject,
    }
}

fn report_ok(project: Option<ProjectId>) -> Report {
    Report {
        schema_version: SCHEMA_VERSION,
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

fn report_fail(
    project: Option<ProjectId>,
    result: &str,
    code: &str,
    exit_code: i64,
    message: impl Into<String>,
) -> Report {
    let message = message.into();
    Report {
        schema_version: SCHEMA_VERSION,
        project,
        result: result.to_string(),
        diagnostic_codes: vec![code.to_string()],
        exit_code,
        history: None,
        current: None,
        recovery_blockers: None,
        diagnostics: vec![diag(code, "error", message, None)],
    }
}

fn to_json<T: serde::Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string(value).map_err(|e| format!("serialize: {e}"))
}

fn from_json<T: serde::de::DeserializeOwned>(value: &str) -> Result<T, String> {
    serde_json::from_str(value).map_err(|e| format!("deserialize: {e}"))
}

fn open_writer(db_path: &str) -> Result<Connection, String> {
    if let Some(parent) = Path::new(db_path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create parent: {e}"))?;
        }
    }
    let mut conn = Connection::open(db_path).map_err(db_err)?;
    conn.busy_timeout(Duration::from_millis(250)).map_err(db_err)?;
    conn.execute_batch(
        "PRAGMA foreign_keys=ON; PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;",
    )
    .map_err(db_err)?;
    init_schema(&mut conn)?;
    Ok(conn)
}

fn init_schema(conn: &mut Connection) -> Result<(), String> {
    let user_version: i64 = conn
        .query_row("PRAGMA user_version", [], |r| r.get(0))
        .map_err(db_err)?;
    let meta_exists: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='meta'",
            [],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    if meta_exists > 0 {
        let meta_version: Option<String> = conn
            .query_row(
                "SELECT value FROM meta WHERE key='schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        if meta_version.as_deref() != Some("1") || user_version != SCHEMA_VERSION {
            return Err("schema_mismatch".to_string());
        }
        return Ok(());
    }
    if user_version != 0 {
        return Err("schema_mismatch".to_string());
    }
    let tx = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(db_err)?;
    tx.execute_batch(SCHEMA_SQL).map_err(db_err)?;
    tx.execute(
        "INSERT OR REPLACE INTO meta(key,value) VALUES('schema_version', ?1)",
        params![SCHEMA_VERSION.to_string()],
    )
    .map_err(db_err)?;
    tx.pragma_update(None, "user_version", SCHEMA_VERSION)
        .map_err(db_err)?;
    tx.commit().map_err(db_err)?;
    Ok(())
}

fn next_id(conn: &Connection, prefix: &str, table: &str) -> Result<String, String> {
    let key = format!("seq:{prefix}");
    let mut n: i64 = conn
        .query_row("SELECT value FROM meta WHERE key=?1", params![key], |r| {
            r.get::<_, String>(0)
        })
        .optional()
        .map_err(db_err)?
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(0);
    loop {
        n += 1;
        let candidate = format!("{prefix}-{n}");
        let exists: i64 = conn
            .query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE id=?1"),
                params![candidate],
                |r| r.get(0),
            )
            .map_err(db_err)?;
        if exists == 0 {
            conn.execute(
                "INSERT INTO meta(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![key, n.to_string()],
            )
            .map_err(db_err)?;
            return Ok(candidate);
        }
    }
}

fn insert_observation(conn: &Connection, mut obs: Observation) -> Result<Observation, String> {
    if obs.id.as_deref().map(|s| s.is_empty()).unwrap_or(true) {
        obs.id = Some(next_id(conn, "obs", "observations")?);
    }
    let json = to_json(&obs)?;
    conn.execute(
        "INSERT INTO observations(id,execution,attribute,json) VALUES(?1,?2,?3,?4)",
        params![
            obs.id.as_deref(),
            obs.execution.as_deref(),
            obs.attribute.as_str(),
            json
        ],
    )
    .map_err(db_err)?;
    Ok(obs)
}

fn insert_evidence(conn: &Connection, mut ev: Evidence) -> Result<Evidence, String> {
    if ev.id.as_deref().map(|s| s.is_empty()).unwrap_or(true) {
        ev.id = Some(next_id(conn, "ev", "evidence")?);
    }
    let json = to_json(&ev)?;
    conn.execute(
        "INSERT INTO evidence(id,observation_id,json) VALUES(?1,?2,?3)",
        params![ev.id.as_deref(), ev.observation_id.as_deref(), json],
    )
    .map_err(db_err)?;
    Ok(ev)
}

fn insert_run(conn: &Connection, run: &Run) -> Result<(), String> {
    let json = to_json(run)?;
    conn.execute(
        "INSERT INTO runs(id,project,node,plan,control_endpoint,failure,json) VALUES(?1,?2,?3,?4,?5,?6,?7)",
        params![
            run.id.as_str(),
            run.project.as_str(),
            run.node.as_str(),
            run.plan.as_str(),
            run.control_endpoint.as_str(),
            run.failure.as_deref(),
            json
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn upsert_run(conn: &Connection, run: &Run) -> Result<(), String> {
    let json = to_json(run)?;
    conn.execute(
        "INSERT INTO runs(id,project,node,plan,control_endpoint,failure,json) VALUES(?1,?2,?3,?4,?5,?6,?7) \
         ON CONFLICT(id) DO UPDATE SET project=excluded.project,node=excluded.node,plan=excluded.plan,\
         control_endpoint=excluded.control_endpoint,failure=excluded.failure,json=excluded.json",
        params![
            run.id.as_str(),
            run.project.as_str(),
            run.node.as_str(),
            run.plan.as_str(),
            run.control_endpoint.as_str(),
            run.failure.as_deref(),
            json
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn upsert_execution(conn: &Connection, exec: &Execution) -> Result<(), String> {
    let json = to_json(exec)?;
    conn.execute(
        "INSERT INTO executions(id,run,instance,revision,phase,json) VALUES(?1,?2,?3,?4,?5,?6) \
         ON CONFLICT(id) DO UPDATE SET run=excluded.run,instance=excluded.instance,\
         revision=excluded.revision,phase=excluded.phase,json=excluded.json",
        params![
            exec.id.as_str(),
            exec.run.as_str(),
            exec.instance.as_str(),
            exec.revision.as_str(),
            exec.phase.as_str(),
            json
        ],
    )
    .map_err(db_err)?;
    Ok(())
}

fn insert_plan(conn: &Connection, plan: &Plan) -> Result<(), String> {
    let id = plan.id.as_deref().ok_or_else(|| "plan id missing".to_string())?;
    let json = to_json(plan)?;
    conn.execute(
        "INSERT INTO plans(id,json) VALUES(?1,?2)",
        params![id, json],
    )
    .map_err(db_err)?;
    Ok(())
}

fn insert_decision(conn: &Connection, decision: &Decision) -> Result<(), String> {
    let id = decision
        .id
        .as_deref()
        .ok_or_else(|| "decision id missing".to_string())?;
    let json = to_json(decision)?;
    conn.execute(
        "INSERT INTO decisions(id,json) VALUES(?1,?2)",
        params![id, json],
    )
    .map_err(db_err)?;
    Ok(())
}

fn query_rows(
    conn: &Connection,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
) -> rusqlite::Result<Vec<String>> {
    let mut stmt = conn.prepare(sql)?;
    let mapped = stmt.query_map(params, |row| row.get::<_, String>(0))?;
    let mut out = Vec::new();
    for item in mapped {
        out.push(item?);
    }
    Ok(out)
}

fn query_row_pairs(
    conn: &Connection,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
) -> rusqlite::Result<Vec<(String, String)>> {
    let mut stmt = conn.prepare(sql)?;
    let mapped = stmt.query_map(params, |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
    let mut out = Vec::new();
    for item in mapped {
        out.push(item?);
    }
    Ok(out)
}

fn observation_in_view_project(
    obs: &Observation,
    run_id: Option<&str>,
    project: &str,
    execution_ids: &[String],
) -> bool {
    if let Some(exec_id) = obs.execution.as_deref() {
        return execution_ids.iter().any(|id| id == exec_id);
    }
    if obs.scope == project || run_id.map(|r| obs.scope == r).unwrap_or(false) {
        return true;
    }
    execution_ids.iter().any(|id| {
        obs.scope == *id
            || obs.scope == format!("execution:{id}")
            || obs.scope == format!("exec:{id}")
    })
}

fn note_read_error(view: &mut ReadView, err: &rusqlite::Error, subject: &str) {
    let (state, code) = classify_read_error(err);
    if view.store_state == "available" || view.store_state == "unrecorded" {
        view.store_state = state.to_string();
    }
    let exists = view.diagnostics.iter().any(|d| d.code == code);
    if !exists {
        view.diagnostics.push(diag(
            code,
            "error",
            format!("state store read failed: {err}"),
            Some(subject.to_string()),
        ));
    }
}

fn load_view_tolerant(
    conn: &Connection,
    locations: StorageLocations,
    subject: &str,
    project_filter: Option<&str>,
    suppress_errors: bool,
) -> ReadView {
    let mut view = ReadView {
        locations,
        run: None,
        desired: None,
        plan: None,
        executions: Vec::new(),
        observations: Vec::new(),
        decisions: Vec::new(),
        divergence: Vec::new(),
        store_state: "available".to_string(),
        diagnostics: Vec::new(),
        events: Vec::new(),
    };

    let parse_error = |view: &mut ReadView, what: &str, err: String| {
        if !suppress_errors {
            let code = "corrupt_record";
            if !view.diagnostics.iter().any(|d| d.code == code && d.subject.as_deref() == Some(what)) {
                view.diagnostics.push(diag(
                    code,
                    "error",
                    format!("failed to decode {what}: {err}"),
                    Some(what.to_string()),
                ));
            }
        }
    };

    // Latest Run (for the requested project when filtering).
    let run_row = match project_filter {
        Some(project) => conn
            .query_row(
                "SELECT json FROM runs WHERE project=?1 ORDER BY rowid DESC LIMIT 1",
                params![project],
                |r| r.get::<_, String>(0),
            )
            .optional(),
        None => conn
            .query_row(
                "SELECT json FROM runs ORDER BY rowid DESC LIMIT 1",
                [],
                |r| r.get::<_, String>(0),
            )
            .optional(),
    };
    match run_row {
        Ok(Some(json)) => match serde_json::from_str::<Run>(&json) {
            Ok(v) => view.run = Some(v),
            Err(e) => parse_error(&mut view, "run", e.to_string()),
        },
        Ok(None) => {}
        Err(e) => {
            if !suppress_errors {
                note_read_error(&mut view, &e, subject);
            }
        }
    }
    if project_filter.is_some() && view.run.is_none() {
        // Do not leak another project's history; treat this project as unrecorded.
        view.store_state = "unrecorded".to_string();
        return view;
    }

    // Desired projection for the latest Run.
    if let Some(run_id) = view.run.as_ref().map(|r| r.id.clone()) {
        match conn
            .query_row(
                "SELECT json FROM desired WHERE run=?1",
                params![run_id.as_str()],
                |r| r.get::<_, String>(0),
            )
            .optional()
        {
            Ok(Some(json)) => match serde_json::from_str::<Desired>(&json) {
                Ok(v) => view.desired = Some(v),
                Err(e) => parse_error(&mut view, "desired", e.to_string()),
            },
            Ok(None) => {}
            Err(e) => {
                if !suppress_errors {
                    note_read_error(&mut view, &e, subject);
                }
            }
        }
    }

    // Applied Plan referenced by the Run.
    let plan_id = view.run.as_ref().map(|r| r.plan.clone());
    if let Some(plan_id) = plan_id.filter(|id| !id.is_empty()) {
        match conn
            .query_row(
                "SELECT json FROM plans WHERE id=?1",
                params![plan_id.as_str()],
                |r| r.get::<_, String>(0),
            )
            .optional()
        {
            Ok(Some(json)) => match serde_json::from_str::<Plan>(&json) {
                Ok(v) => {
                    let allowed = project_filter
                        .map(|project| v.project == project)
                        .unwrap_or(true);
                    if allowed {
                        view.plan = Some(v);
                    }
                }
                Err(e) => parse_error(&mut view, "plan", e.to_string()),
            },
            Ok(None) => {}
            Err(e) => {
                if !suppress_errors {
                    note_read_error(&mut view, &e, subject);
                }
            }
        }
    }

    // Executions (for latest Run; project filter returns none when no Run).
    let run_id_for_rows = view.run.as_ref().map(|r| r.id.clone());
    let exec_rows = match (&run_id_for_rows, project_filter) {
        (Some(id), _) => query_rows(
            conn,
            "SELECT json FROM executions WHERE run=?1 ORDER BY rowid ASC",
            &[id],
        ),
        (None, Some(_)) => Ok(Vec::new()),
        (None, None) => query_rows(conn, "SELECT json FROM executions ORDER BY rowid ASC", &[]),
    };
    match exec_rows {
        Ok(rows) => {
            for json in rows {
                match serde_json::from_str::<Execution>(&json) {
                    Ok(v) => view.executions.push(v),
                    Err(e) => parse_error(&mut view, "execution", e.to_string()),
                }
            }
        }
        Err(e) => {
            if !suppress_errors {
                note_read_error(&mut view, &e, subject);
            }
        }
    }

    // Synthetic projections for reserved ExecutionIds that only exist on
    // Attempt rows (crash after record_intent / before record_result).
    let mut synthetic_attempt_observations: Vec<Observation> = Vec::new();
    if let Some(run) = view.run.clone() {
        let missing_exec = query_row_pairs(
            conn,
            "SELECT a.json, o.json FROM attempts a JOIN operations o ON a.operation=o.id \
             WHERE a.execution IS NOT NULL AND a.execution != '' \
             AND NOT EXISTS (SELECT 1 FROM executions e WHERE e.id=a.execution) \
             AND o.run=?1 ORDER BY a.rowid ASC",
            &[&run.id],
        );
        match missing_exec {
            Ok(pairs) => {
                for (attempt_json, op_json) in pairs {
                    let attempt: Attempt = match serde_json::from_str(&attempt_json) {
                        Ok(v) => v,
                        Err(e) => {
                            parse_error(&mut view, "attempt", e.to_string());
                            continue;
                        }
                    };
                    let op: Operation = match serde_json::from_str(&op_json) {
                        Ok(v) => v,
                        Err(e) => {
                            parse_error(&mut view, "operation", e.to_string());
                            continue;
                        }
                    };
                    let Some(exec_id) = attempt.execution.clone() else {
                        continue;
                    };
                    if !view.executions.iter().any(|e| e.id == exec_id) {
                        view.executions.push(Execution {
                            id: exec_id.clone(),
                            run: op.run.clone(),
                            instance: op.instance.clone(),
                            revision: op.revision.clone(),
                            node: if run.id == op.run {
                                run.node.clone()
                            } else {
                                String::new()
                            },
                            phase: "unknown".to_string(),
                            port: None,
                            measured_artifact: None,
                            termination: None,
                        });
                    }
                    let projected = if matches!(
                        attempt.result.as_str(),
                        "" | "none" | "pending" | "unissued" | "unknown"
                    ) {
                        "unknown"
                    } else {
                        attempt.result.as_str()
                    };
                    synthetic_attempt_observations.push(Observation {
                        id: None,
                        execution: Some(exec_id.clone()),
                        attribute: "attempt_result".to_string(),
                        value: Some(projected.to_string()),
                        error: None,
                        source: "journal_projection".to_string(),
                        method: "read_history_projection".to_string(),
                        acquired: String::new(),
                        sequence: None,
                        scope: exec_id,
                        clock_epoch: "projection".to_string(),
                    });
                }
            }
            Err(e) => {
                if !suppress_errors {
                    note_read_error(&mut view, &e, subject);
                }
            }
        }
    }

    // Observations, in recording order (filtered to this project/view).
    let execution_ids: Vec<String> = view.executions.iter().map(|e| e.id.clone()).collect();
    match query_rows(conn, "SELECT json FROM observations ORDER BY rowid ASC", &[]) {
        Ok(rows) => {
            for json in rows {
                match serde_json::from_str::<Observation>(&json) {
                    Ok(v) => {
                        let allowed = match project_filter {
                            Some(project) => observation_in_view_project(
                                &v,
                                run_id_for_rows.as_deref(),
                                project,
                                &execution_ids,
                            ),
                            None => true,
                        };
                        if allowed {
                            view.observations.push(v);
                        }
                    }
                    Err(e) => parse_error(&mut view, "observation", e.to_string()),
                }
            }
        }
        Err(e) => {
            if !suppress_errors {
                note_read_error(&mut view, &e, subject);
            }
        }
    }
    let existing_attempt_obs: std::collections::BTreeSet<String> = view
        .observations
        .iter()
        .filter(|o| o.attribute == "attempt_result")
        .filter_map(|o| o.execution.clone())
        .collect();
    for obs in synthetic_attempt_observations {
        let exec_id = obs.execution.clone().unwrap_or_default();
        if !existing_attempt_obs.contains(&exec_id) {
            view.observations.push(obs);
        }
    }

    // Decisions, in recording order.
    match query_rows(conn, "SELECT json FROM decisions ORDER BY rowid ASC", &[]) {
        Ok(rows) => {
            for json in rows {
                match serde_json::from_str::<Decision>(&json) {
                    Ok(v) => view.decisions.push(v),
                    Err(e) => parse_error(&mut view, "decision", e.to_string()),
                }
            }
        }
        Err(e) => {
            if !suppress_errors {
                note_read_error(&mut view, &e, subject);
            }
        }
    }

    // Divergences, in recording order.
    match query_rows(conn, "SELECT json FROM divergences ORDER BY seq ASC", &[]) {
        Ok(rows) => {
            for json in rows {
                match serde_json::from_str::<Divergence>(&json) {
                    Ok(v) => view.divergence.push(v),
                    Err(e) => parse_error(&mut view, "divergence", e.to_string()),
                }
            }
        }
        Err(e) => {
            if !suppress_errors {
                note_read_error(&mut view, &e, subject);
            }
        }
    }

    // Events for the latest Run (project filter returns none when no Run).
    let event_rows = match (&run_id_for_rows, project_filter) {
        (Some(id), _) => query_rows(
            conn,
            "SELECT json FROM events WHERE run=?1 ORDER BY seq ASC",
            &[id],
        ),
        (None, Some(_)) => Ok(Vec::new()),
        (None, None) => query_rows(conn, "SELECT json FROM events ORDER BY seq ASC", &[]),
    };
    match event_rows {
        Ok(rows) => {
            for json in rows {
                match serde_json::from_str::<Event>(&json) {
                    Ok(v) => view.events.push(v),
                    Err(e) => parse_error(&mut view, "event", e.to_string()),
                }
            }
        }
        Err(e) => {
            if !suppress_errors {
                note_read_error(&mut view, &e, subject);
            }
        }
    }

    view
}

fn error_view(
    locations: StorageLocations,
    state: &str,
    code: &str,
    message: String,
    subject: &str,
) -> ReadView {
    ReadView {
        locations,
        run: None,
        desired: None,
        plan: None,
        executions: Vec::new(),
        observations: Vec::new(),
        decisions: Vec::new(),
        divergence: Vec::new(),
        store_state: state.to_string(),
        diagnostics: vec![diag(code, "error", message, Some(subject.to_string()))],
        events: Vec::new(),
    }
}

/// Read-only history projection. Never creates, migrates, or writes the DB.
pub fn read_history(cmd: &Command, db_path: &str) -> ReadView {
    let locations = storage_locations(&cmd.root);
    let normalized_root = crate::compiler::normalize_dir(Path::new(&cmd.root));
    let target_project = crate::compiler::project_id_for_root(&normalized_root);
    let path = Path::new(db_path);
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return ReadView {
                locations,
                run: None,
                desired: None,
                plan: None,
                executions: Vec::new(),
                observations: Vec::new(),
                decisions: Vec::new(),
                divergence: Vec::new(),
                store_state: "unrecorded".to_string(),
                diagnostics: Vec::new(),
                events: Vec::new(),
            };
        }
        Err(e) => {
            return error_view(
                locations,
                "unavailable",
                "store_unavailable",
                format!("cannot stat state store: {e}"),
                db_path,
            );
        }
        Ok(md) if md.is_dir() => {
            return error_view(
                locations,
                "unavailable",
                "store_unavailable",
                "state store path is a directory".to_string(),
                db_path,
            );
        }
        Ok(_) => {}
    }

    let conn = match Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY) {
        Ok(c) => c,
        Err(e) => {
            let (state, code) = classify_read_error(&e);
            return error_view(
                locations,
                state,
                code,
                format!("cannot open state store read-only: {e}"),
                db_path,
            );
        }
    };
    let _ = conn.busy_timeout(Duration::from_millis(50));

    let user_version = match conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0)) {
        Ok(v) => v,
        Err(e) => {
            let (state, code) = classify_read_error(&e);
            return error_view(
                locations,
                state,
                code,
                format!("state store is unreadable: {e}"),
                db_path,
            );
        }
    };

    let meta_version = conn
        .query_row(
            "SELECT value FROM meta WHERE key='schema_version'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional();

    match meta_version {
        Ok(Some(v)) if v == "1" && user_version == SCHEMA_VERSION => {
            let view = load_view_tolerant(
                &conn,
                locations,
                db_path,
                Some(&target_project),
                false,
            );
            if view.run.is_none() && view.store_state == "unrecorded" {
                let count: i64 = conn
                    .query_row("SELECT COUNT(*) FROM runs", [], |r| r.get(0))
                    .unwrap_or(0);
                if count > 0 {
                    let mut view = view;
                    view.diagnostics.push(diag(
                        "project_mismatch",
                        "warning",
                        format!(
                            "state store has records for other projects, but none for {target_project}"
                        ),
                        Some(db_path.to_string()),
                    ));
                    view
                } else {
                    view
                }
            } else {
                view
            }
        }
        Ok(_) => {
            let mut view = load_view_tolerant(
                &conn,
                locations.clone(),
                db_path,
                Some(&target_project),
                true,
            );
            view.store_state = "schema_mismatch".to_string();
            view.diagnostics.push(diag(
                "schema_mismatch",
                "error",
                format!(
                    "state store schema version mismatch (expected {SCHEMA_VERSION}, user_version={user_version})"
                ),
                Some(db_path.to_string()),
            ));
            view
        }
        Err(e) if is_busy(&e) => error_view(
            locations,
            "busy",
            "store_busy",
            format!("state store is busy: {e}"),
            db_path,
        ),
        Err(e) if is_corrupt(&e) || classify_read_error(&e).0 == "recovery_required" => error_view(
            locations,
            "recovery_required",
            "recovery_required",
            format!("state store requires recovery: {e}"),
            db_path,
        ),
        Err(e) => {
            if user_version != SCHEMA_VERSION {
                let mut view = load_view_tolerant(
                    &conn,
                    locations.clone(),
                    db_path,
                    Some(&target_project),
                    true,
                );
                view.store_state = "schema_mismatch".to_string();
                view.diagnostics.push(diag(
                    "schema_mismatch",
                    "error",
                    format!(
                        "state store schema version mismatch (expected {SCHEMA_VERSION}, user_version={user_version})"
                    ),
                    Some(db_path.to_string()),
                ));
                view
            } else {
                error_view(
                    locations,
                    "unavailable",
                    "store_unavailable",
                    format!("state store is unreadable: {e}"),
                    db_path,
                )
            }
        }
    }
}

/// Load historical exit receipts for the selected run, using the same read-only store.
pub(crate) fn read_exit_receipts(db_path: &str, run: &Run) -> Result<Vec<Evidence>, String> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(db_err)?;
    query_rows(
        &conn,
        "SELECT evidence.json FROM evidence
         JOIN observations ON observations.id = evidence.observation_id
         JOIN executions ON executions.id = observations.execution
         JOIN runs ON runs.id = executions.run
         WHERE runs.id = ?1 AND runs.project = ?2 AND observations.attribute = 'liveness'
         ORDER BY evidence.rowid",
        &[&run.id, &run.project],
    )
    .map_err(db_err)?
    .iter()
    .map(|json| from_json::<Evidence>(json))
    .filter(|entry| entry.as_ref().map_or(true, |ev| ev.kind == "ExitReceipt"))
    .collect()
}

/// Project an Attempt result as seen by a reader: unfinished intents ("pending"
/// or "unissued") remain "unknown" until an explicit result is recorded.
pub fn projected_attempt_result(db_path: &str, attempt_id: &str) -> Option<String> {
    let conn = Connection::open_with_flags(db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    let result: Option<String> = conn
        .query_row(
            "SELECT result FROM attempts WHERE id=?1",
            params![attempt_id],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()?;
    result.map(|r| {
        if r == "pending" || r == "unissued" || r == "none" {
            "unknown".to_string()
        } else {
            r
        }
    })
}

fn table_id_exists(conn: &Connection, table: &str, id: &str) -> Result<bool, String> {
    let count: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM {table} WHERE id=?1"),
            params![id],
            |r| r.get(0),
        )
        .map_err(db_err)?;
    Ok(count > 0)
}

fn validate_observation_ids(
    conn: &Connection,
    ids: &[ObservationId],
    label: &str,
) -> Result<(), String> {
    for id in ids {
        if !table_id_exists(conn, "observations", id)? {
            return Err(format!("{label}: observation {id} not found"));
        }
    }
    Ok(())
}

fn same_operation_identity(a: &Operation, b: &Operation) -> bool {
    a.id == b.id
        && a.run == b.run
        && a.generation == b.generation
        && a.kind == b.kind
        && a.instance == b.instance
        && a.execution == b.execution
        && a.revision == b.revision
}

fn entity_creation_kind(kind: &str) -> Option<&'static str> {
    if kind == "spawn" || kind.starts_with("spawn_") || kind.starts_with("spawn-") {
        Some("spawn")
    } else if kind == "initialize"
        || kind.starts_with("initialize_")
        || kind.starts_with("initialize-")
    {
        Some("initialize")
    } else {
        None
    }
}

/// Commit the adopted Run, running Desired generation, applied Plan, adoption
/// Decision, and any supporting observations in one transaction.
pub fn commit_run(commit: &RunCommit, recovery_receipts: &[Evidence], db_path: &str) -> (Option<CommittedRun>, Report) {
    let project = Some(commit.run.project.clone());
    if commit.lock.live_guard.trim().is_empty() {
        return (
            None,
            report_fail(
                project,
                "lock_not_held",
                "lock_not_held",
                4,
                "project lock live_guard is empty",
            ),
        );
    }
    if commit.run.project != commit.lock.project || commit.run.project != commit.plan.project {
        return (
            None,
            report_fail(
                project,
                "project_mismatch",
                "project_mismatch",
                5,
                format!(
                    "run project {}, lock project {}, plan project {} must match",
                    commit.run.project, commit.lock.project, commit.plan.project
                ),
            ),
        );
    }

    let result = (|| -> Result<CommittedRun, String> {
        let mut conn = open_writer(db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        let plan_id = match commit.plan.id.as_deref() {
            Some(id) if !id.is_empty() => id.to_string(),
            _ => next_id(&tx, "plan", "plans")?,
        };
        let decision_id = match commit.decision.id.as_deref() {
            Some(id) if !id.is_empty() => id.to_string(),
            _ => next_id(&tx, "decision", "decisions")?,
        };

        let mut run = commit.run.clone();
        run.plan = plan_id.clone();

        let mut desired = commit.desired.clone();
        desired.run = run.id.clone();
        desired.target = "running".to_string();

        let mut plan = commit.plan.clone();
        plan.id = Some(plan_id.clone());
        plan.decision = Some(decision_id.clone());

        let mut decision = commit.decision.clone();
        decision.id = Some(decision_id.clone());
        if decision.plan.is_none() {
            decision.plan = Some(plan_id.clone());
        }

        if !plan.project.is_empty() && plan.project != run.project {
            return Err(format!(
                "plan project {} does not match run project {}",
                plan.project, run.project
            ));
        }
        if let Some(planned_decision) = plan.decision.as_deref() {
            if !planned_decision.is_empty() && planned_decision != decision_id {
                return Err(format!(
                    "plan decision {planned_decision} does not match adoption decision {decision_id}"
                ));
            }
        }
        if let Some(planned_desired) = plan.desired.as_ref() {
            if planned_desired.run != run.id
                || planned_desired.generation != desired.generation
                || planned_desired.target != "running"
            {
                return Err(format!(
                    "plan desired does not match committed desired generation {} for run {}",
                    desired.generation, run.id
                ));
            }
        }
        if let Some(decided_plan) = decision.plan.as_deref() {
            if !decided_plan.is_empty() && decided_plan != plan_id {
                return Err(format!(
                    "decision plan {decided_plan} does not match applied plan {plan_id}"
                ));
            }
        }

        let mut recorded_obs_ids = Vec::new();
        for obs in &commit.observations_to_record {
            let stored = insert_observation(&tx, obs.clone())?;
            if let Some(id) = stored.id {
                recorded_obs_ids.push(id);
            }
        }
        for receipt in recovery_receipts {
            let observation = commit.observations_to_record.iter().find(|obs| {
                obs.id.is_some() && obs.id == receipt.observation_id
                    && obs.execution.as_deref() == Some(receipt.target.as_str())
                    && obs.attribute == "liveness" && obs.value.as_deref() == Some("exited")
                    && obs.source == "recovery_probe" && obs.error.is_none()
            }).ok_or_else(|| "recovery receipt has no matching exit observation".to_string())?;
            let previous_project: Option<String> = tx.query_row(
                "SELECT runs.project FROM executions JOIN runs ON runs.id=executions.run WHERE executions.id=?1",
                [&receipt.target], |row| row.get(0),
            ).optional().map_err(db_err)?;
            if receipt.kind != "ExitReceipt" || receipt.source != "recovery_probe"
                || previous_project.as_deref() != Some(run.project.as_str())
            {
                return Err("invalid recovery receipt target or provenance".into());
            }
            insert_evidence(&tx, receipt.clone())?;
            if let Some(id) = &observation.id {
                if !decision.observations.contains(id) { decision.observations.push(id.clone()); }
            }
        }
        for id in recorded_obs_ids {
            if !plan.context.observation_ids.contains(&id) {
                plan.context.observation_ids.push(id);
            }
        }
        validate_observation_ids(&tx, &plan.context.observation_ids, "plan")?;
        validate_observation_ids(&tx, &decision.observations, "decision")?;

        insert_run(&tx, &run)?;
        tx.execute(
            "INSERT INTO desired(run,generation,target,json) VALUES(?1,?2,?3,?4)",
            params![
                run.id.as_str(),
                desired.generation,
                desired.target.as_str(),
                to_json(&desired)?
            ],
        )
        .map_err(db_err)?;
        tx.execute(
            "INSERT INTO desired_history(run,generation,target,json) VALUES(?1,?2,?3,?4)",
            params![
                run.id.as_str(),
                desired.generation,
                desired.target.as_str(),
                to_json(&desired)?
            ],
        )
        .map_err(db_err)?;
        insert_plan(&tx, &plan)?;
        insert_decision(&tx, &decision)?;
        tx.commit().map_err(db_err)?;

        Ok(CommittedRun {
            run,
            generation: desired.generation,
            plan: plan_id,
            adoption: decision_id,
        })
    })();

    match result {
        Ok(committed) => (Some(committed), report_ok(project)),
        Err(e) => (
            None,
            report_fail(
                project,
                "persistence_failed",
                "persistence_failed",
                5,
                format!("commit_run failed: {e}"),
            ),
        ),
    }
}

/// Commit a new Stopped Desired generation and its Decision atomically.
pub fn commit_stop_goal(
    committed: &CommittedRun,
    desired: &Desired,
    decision: &Decision,
    db_path: &str,
) -> (Option<CommittedRun>, Report) {
    let project = Some(committed.run.project.clone());
    if desired.run != committed.run.id {
        return (
            None,
            report_fail(
                project,
                "generation_mismatch",
                "persistence_failed",
                5,
                format!(
                    "desired run {} does not match committed run {}",
                    desired.run, committed.run.id
                ),
            ),
        );
    }

    #[derive(Debug)]
    enum StopErr {
        Reject(String),
        Persist(String),
    }
    let result = (|| -> Result<CommittedRun, StopErr> {
        let mut conn = open_writer(db_path).map_err(StopErr::Persist)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| StopErr::Persist(db_err(e)))?;

        let current: Option<(i64, String)> = tx
            .query_row(
                "SELECT generation,target FROM desired WHERE run=?1",
                params![committed.run.id.as_str()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StopErr::Persist(db_err(e)))?;
        let Some((current_gen, _current_target)) = current else {
            return Err(StopErr::Reject("desired row not found".to_string()));
        };
        if current_gen != committed.generation || desired.generation != current_gen + 1 {
            return Err(StopErr::Reject(format!(
                "generation mismatch: current={current_gen}, committed={}, requested={}",
                committed.generation, desired.generation
            )));
        }
        let run_project: Option<String> = tx
            .query_row(
                "SELECT project FROM runs WHERE id=?1",
                params![committed.run.id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StopErr::Persist(db_err(e)))?;
        let Some(run_project) = run_project else {
            return Err(StopErr::Reject("committed run not found".to_string()));
        };
        if run_project != committed.run.project {
            return Err(StopErr::Reject(format!(
                "run project {run_project} does not match committed project {}",
                committed.run.project
            )));
        }

        let mut new_desired = desired.clone();
        new_desired.run = committed.run.id.clone();
        new_desired.target = "stopped".to_string();
        let mut new_decision = decision.clone();
        if new_decision.id.as_deref().map(|s| s.is_empty()).unwrap_or(true) {
            new_decision.id =
                Some(next_id(&tx, "decision", "decisions").map_err(StopErr::Persist)?);
        }
        let new_gen = new_desired.generation;

        tx.execute(
            "UPDATE desired SET generation=?1,target=?2,json=?3 WHERE run=?4",
            params![
                new_gen,
                new_desired.target.as_str(),
                to_json(&new_desired).map_err(StopErr::Persist)?,
                committed.run.id.as_str()
            ],
        )
        .map_err(|e| StopErr::Persist(db_err(e)))?;
        tx.execute(
            "INSERT INTO desired_history(run,generation,target,json) VALUES(?1,?2,?3,?4)",
            params![
                committed.run.id.as_str(),
                new_gen,
                new_desired.target.as_str(),
                to_json(&new_desired).map_err(StopErr::Persist)?
            ],
        )
        .map_err(|e| StopErr::Persist(db_err(e)))?;
        insert_decision(&tx, &new_decision).map_err(StopErr::Persist)?;
        tx.commit().map_err(|e| StopErr::Persist(db_err(e)))?;

        Ok(CommittedRun {
            run: committed.run.clone(),
            generation: new_gen,
            plan: committed.plan.clone(),
            adoption: committed.adoption.clone(),
        })
    })();

    match result {
        Ok(c) => (Some(c), report_ok(project)),
        Err(StopErr::Reject(msg)) => (
            None,
            report_fail(
                project,
                "generation_mismatch",
                "persistence_failed",
                5,
                msg,
            ),
        ),
        Err(StopErr::Persist(msg)) => (
            None,
            report_fail(
                project,
                "persistence_failed",
                "persistence_failed",
                5,
                format!("commit_stop_goal failed: {msg}"),
            ),
        ),
    }
}

/// Persist intent (Operation + Attempt) before an external action. Returns a
/// permit only when the committed run/generation and lock/context match.
pub fn record_intent(
    committed: &CommittedRun,
    op: &Operation,
    attempt: &Attempt,
    ctx: &ActuationContext,
    db_path: &str,
) -> (Option<ActionPermit>, Report) {
    let project = Some(committed.run.project.clone());
    enum IntentErr {
        Reject(String),
        Persist(String),
    }
    let result = (|| -> Result<ActionPermit, IntentErr> {
        if ctx.committed.run.id != committed.run.id {
            return Err(IntentErr::Reject("context committed run mismatch".to_string()));
        }
        if ctx.committed.run.project != committed.run.project {
            return Err(IntentErr::Reject("context committed project mismatch".to_string()));
        }
        if ctx.lock.project != committed.run.project {
            return Err(IntentErr::Reject(format!(
                "lock project {} does not match committed project {}",
                ctx.lock.project, committed.run.project
            )));
        }
        if ctx.generation != committed.generation {
            return Err(IntentErr::Reject(format!(
                "context generation {} does not match committed generation {}",
                ctx.generation, committed.generation
            )));
        }
        if op.run != committed.run.id {
            return Err(IntentErr::Reject("operation run mismatch".to_string()));
        }
        if op.generation != committed.generation {
            return Err(IntentErr::Reject(format!(
                "operation generation {} does not match committed generation {}",
                op.generation, committed.generation
            )));
        }
        if attempt.operation != op.id {
            return Err(IntentErr::Reject("attempt operation mismatch".to_string()));
        }

        let mut conn = open_writer(db_path).map_err(IntentErr::Persist)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| IntentErr::Persist(db_err(e)))?;

        let run_project: Option<String> = tx
            .query_row(
                "SELECT project FROM runs WHERE id=?1",
                params![committed.run.id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| IntentErr::Persist(db_err(e)))?;
        let Some(run_project) = run_project else {
            return Err(IntentErr::Reject("committed run not found in store".to_string()));
        };
        if run_project != committed.run.project {
            return Err(IntentErr::Reject(format!(
                "stored run project {run_project} does not match committed project {}",
                committed.run.project
            )));
        }
        let current_generation: Option<i64> = tx
            .query_row(
                "SELECT generation FROM desired WHERE run=?1",
                params![committed.run.id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| IntentErr::Persist(db_err(e)))?;
        if let Some(current) = current_generation {
            if current != committed.generation {
                return Err(IntentErr::Reject(format!(
                    "stale committed generation: store={current}, committed={}",
                    committed.generation
                )));
            }
        }

        // An OperationId may be reused for a bounded retry, but only if the
        // persisted Operation is identical and all prior attempts have a
        // definite result. New attempts must use a fresh ExecutionId.
        let existing_op_json: Option<String> = tx
            .query_row(
                "SELECT json FROM operations WHERE id=?1",
                params![op.id.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| IntentErr::Persist(db_err(e)))?;
        let operation_exists = if let Some(json) = existing_op_json {
            let stored: Operation =
                from_json(&json).map_err(IntentErr::Persist)?;
            if !same_operation_identity(&stored, op) {
                return Err(IntentErr::Reject(
                    "operation id already exists with different target/preconditions".to_string(),
                ));
            }
            let mut stmt = tx
                .prepare("SELECT result FROM attempts WHERE operation=?1 ORDER BY ordinal ASC")
                .map_err(|e| IntentErr::Persist(db_err(e)))?;
            let rows = stmt
                .query_map(params![op.id.as_str()], |r| r.get::<_, String>(0))
                .map_err(|e| IntentErr::Persist(db_err(e)))?;
            for row in rows {
                let result = row.map_err(|e| IntentErr::Persist(db_err(e)))?;
                if matches!(
                    result.as_str(),
                    "" | "none" | "pending" | "unissued" | "unknown"
                ) {
                    return Err(IntentErr::Reject(format!(
                        "previous attempt of operation {} is not resolved: {result}",
                        op.id
                    )));
                }
            }
            true
        } else {
            false
        };

        if let Some(execution_id) = attempt.execution.as_ref() {
            if let Some(current_kind) = entity_creation_kind(&op.kind) {
                let mut stmt = tx
                    .prepare(
                        "SELECT o.json FROM attempts a JOIN operations o ON a.operation=o.id \
                         WHERE a.execution=?1",
                    )
                    .map_err(|e| IntentErr::Persist(db_err(e)))?;
                let existing_ops = stmt
                    .query_map(params![execution_id.as_str()], |r| r.get::<_, String>(0))
                    .map_err(|e| IntentErr::Persist(db_err(e)))?;
                for op_json in existing_ops {
                    let op_json = op_json.map_err(|e| IntentErr::Persist(db_err(e)))?;
                    let existing_op: Operation =
                        from_json(&op_json).map_err(IntentErr::Persist)?;
                    let kind = existing_op.kind;
                    let existing_kind = entity_creation_kind(&kind);
                    // spawn may follow initialize for the same reserved ExecutionId
                    // (initialize prepares storage, spawn creates the process), but a
                    // second spawn reservation is rejected. initialize cannot follow any
                    // entity-creation attempt for the same ExecutionId.
                    let conflicts = match current_kind {
                        "spawn" => existing_kind == Some("spawn"),
                        "initialize" => existing_kind.is_some(),
                        _ => false,
                    };
                    if conflicts {
                        return Err(IntentErr::Reject(format!(
                            "execution id {execution_id} was already reserved by {kind} attempt"
                        )));
                    }
                }
            }
        }

        if !operation_exists {
            tx.execute(
                "INSERT INTO operations(id,run,generation,json) VALUES(?1,?2,?3,?4)",
                params![
                    op.id.as_str(),
                    op.run.as_str(),
                    op.generation,
                    to_json(op).map_err(IntentErr::Persist)?
                ],
            )
            .map_err(|e| IntentErr::Persist(db_err(e)))?;
        }
        tx.execute(
            "INSERT INTO attempts(id,operation,execution,ordinal,result,json) VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                attempt.id.as_str(),
                attempt.operation.as_str(),
                attempt.execution.as_deref(),
                attempt.ordinal,
                attempt.result.as_str(),
                to_json(attempt).map_err(IntentErr::Persist)?
            ],
        )
        .map_err(|e| IntentErr::Persist(db_err(e)))?;

        tx.commit().map_err(|e| IntentErr::Persist(db_err(e)))?;

        Ok(ActionPermit {
            attempt: attempt.id.clone(),
            execution: attempt.execution.clone(),
            generation: committed.generation,
            expected: ctx.clone(),
        })
    })();

    match result {
        Ok(permit) => (Some(permit), report_ok(project)),
        Err(IntentErr::Reject(msg)) => (
            None,
            report_fail(project, "intent_rejected", "precondition_failed", 5, msg),
        ),
        Err(IntentErr::Persist(msg)) => (
            None,
            report_fail(
                project,
                "persistence_failed",
                "persistence_failed",
                5,
                format!("record_intent failed; action must not be issued: {msg}"),
            ),
        ),
    }
}

/// Record the result of an external action, observations/evidence, optional
/// projection updates, and decision/divergence/event records in one tx.
pub fn record_result(
    effect: &EffectResult,
    evidence: &[Evidence],
    decision: Option<&Decision>,
    divergence: Option<&Divergence>,
    event: Option<&Event>,
    execution: Option<&Execution>,
    run: Option<&Run>,
    db_path: &str,
) -> (Option<ReadView>, Report) {
    let project = run.map(|r| r.project.clone());

    let result = (|| -> Result<ReadView, String> {
        let mut conn = open_writer(db_path)?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(db_err)?;

        // Attempt result update.
        let attempt_json: Option<String> = tx
            .query_row(
                "SELECT json FROM attempts WHERE id=?1",
                params![effect.attempt.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(db_err)?;
        let Some(attempt_json) = attempt_json else {
            return Err(format!("attempt not found: {}", effect.attempt));
        };
        let mut attempt: Attempt = from_json(&attempt_json)?;
        attempt.result = effect.result.clone();
        tx.execute(
            "UPDATE attempts SET result=?1,json=?2 WHERE id=?3",
            params![
                attempt.result.as_str(),
                to_json(&attempt)?,
                effect.attempt.as_str()
            ],
        )
        .map_err(db_err)?;

        if let Some(run) = run {
            let existing_project: Option<String> = tx
                .query_row(
                    "SELECT project FROM runs WHERE id=?1",
                    params![run.id.as_str()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if let Some(existing_project) = existing_project {
                if existing_project != run.project {
                    return Err(format!(
                        "run project {existing_project} does not match supplied project {}",
                        run.project
                    ));
                }
            }
        }
        if let Some(execution) = execution {
            match attempt.execution.as_deref() {
                Some(attempt_execution) if attempt_execution == execution.id => {}
                Some(other) => {
                    return Err(format!(
                        "execution projection {} does not match attempt execution {other}",
                        execution.id
                    ));
                }
                None => {
                    return Err(format!(
                        "execution projection {} has no attempt reservation",
                        execution.id
                    ));
                }
            }
            if let Some(run) = run {
                if execution.run != run.id {
                    return Err(format!(
                        "execution run {} does not match run projection {}",
                        execution.run, run.id
                    ));
                }
            }
            let existing_project: Option<String> = tx
                .query_row(
                    "SELECT project FROM runs WHERE id=?1",
                    params![execution.run.as_str()],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            if let (Some(existing_project), Some(run)) = (existing_project, run) {
                if existing_project != run.project {
                    return Err(format!(
                        "execution run project {existing_project} does not match supplied project {}",
                        run.project
                    ));
                }
            }
        }

        // Observations first so evidence.observation_id FK can be checked.
        for obs in &effect.observations {
            insert_observation(&tx, obs.clone())?;
        }
        for ev in evidence {
            let Some(obs_id) = ev.observation_id.as_deref() else {
                return Err(format!(
                    "persistent evidence requires observation_id (target {})",
                    ev.target
                ));
            };
            if ev.target.trim().is_empty() {
                return Err("persistent evidence requires a target ExecutionId".to_string());
            }
            let obs_json: Option<String> = tx
                .query_row(
                    "SELECT json FROM observations WHERE id=?1",
                    params![obs_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db_err)?;
            let Some(obs_json) = obs_json else {
                return Err(format!("evidence observation {obs_id} not found"));
            };
            let obs: Observation = from_json(&obs_json)?;
            if let Some(obs_execution) = obs.execution.as_deref() {
                if obs_execution != ev.target {
                    return Err(format!(
                        "evidence target {} does not match observation execution {obs_execution}",
                        ev.target
                    ));
                }
            }
            insert_evidence(&tx, ev.clone())?;
        }

        // Projection updates for Run/Execution.
        if let Some(run) = run {
            upsert_run(&tx, run)?;
        }
        if let Some(execution) = execution {
            if !table_id_exists(&tx, "runs", &execution.run)? {
                return Err(format!("execution run {} not found", execution.run));
            }
            upsert_execution(&tx, execution)?;
        }

        // Decision insertion with stable-state duplicate suppression.
        if let Some(decision) = decision {
            let existing_jsons = query_rows(&tx, "SELECT json FROM decisions ORDER BY rowid ASC", &[])
                .map_err(db_err)?;
            let mut duplicate = false;
            for js in &existing_jsons {
                if let Ok(existing) = serde_json::from_str::<Decision>(js) {
                    if decision.id.is_some() && existing.id == decision.id {
                        duplicate = true;
                        break;
                    }
                    let same_basis = existing.target == decision.target
                        && existing.verdict == decision.verdict
                        && existing.reason == decision.reason
                        && existing.generation == decision.generation
                        && existing.plan == decision.plan
                        && existing.operation == decision.operation
                        && existing.observations == decision.observations
                        && existing.policy == decision.policy;
                    if same_basis {
                        duplicate = true;
                        break;
                    }
                }
            }
            if !duplicate {
                let mut stored = decision.clone();
                if let Some(plan_id) = stored.plan.as_deref() {
                    if !plan_id.is_empty() && !table_id_exists(&tx, "plans", plan_id)? {
                        return Err(format!("decision plan {plan_id} not found"));
                    }
                }
                if let Some(op_id) = stored.operation.as_deref() {
                    if !op_id.is_empty() && !table_id_exists(&tx, "operations", op_id)? {
                        return Err(format!("decision operation {op_id} not found"));
                    }
                }
                validate_observation_ids(&tx, &stored.observations, "decision")?;
                if stored.id.as_deref().map(|s| s.is_empty()).unwrap_or(true) {
                    stored.id = Some(next_id(&tx, "decision", "decisions")?);
                }
                insert_decision(&tx, &stored)?;
            }
        }

        if let Some(div) = divergence {
            validate_observation_ids(&tx, &div.evidence, "divergence")?;
            tx.execute(
                "INSERT INTO divergences(json) VALUES(?1)",
                params![to_json(div)?],
            )
            .map_err(db_err)?;
        }
        if let Some(ev) = event {
            if !table_id_exists(&tx, "runs", &ev.run)? {
                return Err(format!("event run {} not found", ev.run));
            }
            if let Some(attempt_id) = ev.attempt.as_deref() {
                if !table_id_exists(&tx, "attempts", attempt_id)? {
                    return Err(format!("event attempt {attempt_id} not found"));
                }
            }
            if let Some(execution_id) = ev.execution.as_deref() {
                if !table_id_exists(&tx, "executions", execution_id)? {
                    return Err(format!("event execution {execution_id} not found"));
                }
            }
            tx.execute(
                "INSERT INTO events(run,json) VALUES(?1,?2)",
                params![ev.run.as_str(), to_json(ev)?],
            )
            .map_err(db_err)?;
        }

        tx.commit().map_err(db_err)?;

        let locations = StorageLocations {
            state_db: db_path.to_string(),
            ..StorageLocations::empty()
        };
        Ok(load_view_tolerant(&conn, locations, db_path, None, false))
    })();

    match result {
        Ok(view) => (Some(view), report_ok(project)),
        Err(e) => (
            None,
            report_fail(
                project,
                "persistence_failed",
                "persistence_failed",
                5,
                format!(
                    "record_result failed: {e}; recording is unavailable, stop confirmed targets via the emergency stop path"
                ),
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

    struct TempDb {
        dir: std::path::PathBuf,
        db_path: String,
        root: String,
    }

    impl TempDb {
        fn new(name: &str) -> Self {
            let n = NEXT_TMP.fetch_add(1, Ordering::SeqCst);
            let pid = std::process::id();
            let dir = std::env::temp_dir().join(format!("qurm-journal-{name}-{pid}-{n}"));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let db_path = dir.join("state.db").to_string_lossy().to_string();
            let root = dir.join("project").to_string_lossy().to_string();
            Self { dir, db_path, root }
        }
        fn cmd(&self) -> Command {
            Command {
                verb: "inspect".to_string(),
                root: self.root.clone(),
                service: None,
                json: true,
            }
        }
        fn project(&self) -> String {
            let normalized = crate::compiler::normalize_dir(Path::new(&self.root));
            crate::compiler::project_id_for_root(&normalized)
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn sample_desired(run: &str, generation: i64) -> Desired {
        Desired {
            run: run.to_string(),
            generation,
            target: "running".to_string(),
            targets: vec![DesiredTarget {
                service: "svc".to_string(),
                instance: "inst-0".to_string(),
                revision: "rev-1".to_string(),
                required_conditions: Vec::new(),
            }],
            cause: "up".to_string(),
        }
    }

    fn sample_plan(project: &str) -> Plan {
        Plan {
            id: None,
            digest: "plan-digest".to_string(),
            project: project.to_string(),
            decision: None,
            contract_digest: "contract-digest".to_string(),
            desired: None,
            ordered: vec!["db".to_string()],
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
            schema_version: SCHEMA_VERSION,
        }
    }

    fn sample_decision(project: &str) -> Decision {
        Decision {
            id: None,
            target: project.to_string(),
            generation: Some(1),
            plan: None,
            operation: None,
            observations: Vec::new(),
            policy: "local-safe-stop/v1".to_string(),
            verdict: "adopt".to_string(),
            reason: "plan accepted".to_string(),
            recorded_at: Some("t1".to_string()),
        }
    }

    fn sample_run(project: &str) -> Run {
        Run {
            id: "run-1".to_string(),
            project: project.to_string(),
            node: "node-1".to_string(),
            plan: String::new(),
            control_endpoint: "/tmp/qurm-control".to_string(),
            failure: None,
            termination: None,
        }
    }

    fn commit_sample(t: &TempDb) -> CommittedRun {
        let project = t.project();
        let mut run = sample_run(&project);
        run.plan = String::new();
        let obs = Observation {
            id: None,
            execution: None,
            attribute: "phase".to_string(),
            value: Some("starting".to_string()),
            error: None,
            source: "test".to_string(),
            method: "record".to_string(),
            acquired: "t1".to_string(),
            sequence: None,
            scope: "run-1".to_string(),
            clock_epoch: "epoch".to_string(),
        };
        let rc = RunCommit {
            run,
            desired: sample_desired("run-1", 1),
            plan: sample_plan(&project),
            decision: sample_decision(&project),
            lock: ProjectLock {
                project,
                live_guard: "guard-live".to_string(),
            },
            observations_to_record: vec![obs],
        };
        let (committed, report) = commit_run(&rc, &[], &t.db_path);
        assert_eq!(report.exit_code, 0, "{:?}", report);
        committed.expect("commit_run should succeed")
    }

    fn sample_ctx(committed: &CommittedRun) -> ActuationContext {
        ActuationContext {
            committed: committed.clone(),
            lock: ProjectLock {
                project: committed.run.project.clone(),
                live_guard: "guard-live".to_string(),
            },
            target: Some("exec-1".to_string()),
            generation: committed.generation,
            artifact: PlannedArtifact {
                service: "db".to_string(),
                revision: "rev-1".to_string(),
                path: "/bin/postgres".to_string(),
                digest: "sha256:abc".to_string(),
                version: "17".to_string(),
                verification_conditions: Vec::new(),
            },
            resources: Vec::new(),
            assumptions: Vec::new(),
        }
    }

    fn sample_op_attempt() -> (Operation, Attempt) {
        let op = Operation {
            id: "op-1".to_string(),
            run: "run-1".to_string(),
            generation: 1,
            kind: "spawn".to_string(),
            instance: "inst-0".to_string(),
            execution: Some("exec-1".to_string()),
            revision: "rev-1".to_string(),
            resources: Vec::new(),
        };
        let attempt = Attempt {
            id: "att-1".to_string(),
            operation: "op-1".to_string(),
            execution: Some("exec-1".to_string()),
            ordinal: 1,
            result: "pending".to_string(),
        };
        (op, attempt)
    }

    #[test]
    fn commit_run_roundtrip_through_read_history() {
        let t = TempDb::new("roundtrip");
        let committed = commit_sample(&t);
        assert_eq!(committed.generation, 1);
        assert!(committed.plan.starts_with("plan-"));
        assert!(committed.adoption.starts_with("decision-"));
        assert_eq!(committed.run.plan, committed.plan);

        let view = read_history(&t.cmd(), &t.db_path);
        assert_eq!(view.store_state, "available");
        assert!(view.diagnostics.is_empty(), "{:?}", view.diagnostics);
        assert_eq!(view.locations, storage_locations(&t.root));
        assert_eq!(view.run.as_ref().unwrap().id, "run-1");
        assert_eq!(view.desired.as_ref().unwrap().target, "running");
        assert_eq!(view.desired.as_ref().unwrap().generation, 1);
        let plan = view.plan.as_ref().unwrap();
        assert_eq!(plan.id.as_deref(), Some(committed.plan.as_str()));
        assert_eq!(plan.decision.as_deref(), Some(committed.adoption.as_str()));
        assert_eq!(plan.context.observation_ids.len(), 1);
        assert!(plan.context.observation_ids[0].starts_with("obs-"));
        assert_eq!(view.observations.len(), 1);
        assert_eq!(view.decisions.len(), 1);
        assert_eq!(
            view.decisions[0].id.as_deref(),
            Some(committed.adoption.as_str())
        );
    }

    #[test]
    fn commit_run_rejects_empty_lock_guard() {
        let t = TempDb::new("lock");
        let project = t.project();
        let mut rc = RunCommit {
            run: sample_run(&project),
            desired: sample_desired("run-1", 1),
            plan: sample_plan(&project),
            decision: sample_decision(&project),
            lock: ProjectLock {
                project,
                live_guard: "  ".to_string(),
            },
            observations_to_record: Vec::new(),
        };
        rc.run.plan = String::new();
        let (committed, report) = commit_run(&rc, &[], &t.db_path);
        assert!(committed.is_none());
        assert_eq!(report.exit_code, 4);
        assert_eq!(report.result, "lock_not_held");
        assert!(report.diagnostic_codes.iter().any(|c| c == "lock_not_held"));
        assert!(!Path::new(&t.db_path).exists());
    }

    #[test]
    fn read_history_does_not_create_db_or_side_files() {
        let t = TempDb::new("absent");
        let view = read_history(&t.cmd(), &t.db_path);
        assert_eq!(view.store_state, "unrecorded");
        assert!(view.run.is_none());
        assert!(view.desired.is_none());
        assert!(!Path::new(&t.db_path).exists());

        let _ = commit_sample(&t);
        let _ = read_history(&t.cmd(), &t.db_path);
        let names: Vec<String> = std::fs::read_dir(&t.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(
            names.iter().all(|n| !n.ends_with("-wal")
                && !n.ends_with("-shm")
                && !n.ends_with("-journal")),
            "unexpected side files: {names:?}"
        );
    }

    #[test]
    fn read_history_detects_schema_mismatch_without_writing() {
        let t = TempDb::new("schema");
        let _ = commit_sample(&t);
        {
            let conn = Connection::open(&t.db_path).unwrap();
            conn.execute(
                "UPDATE meta SET value='2' WHERE key='schema_version'",
                [],
            )
            .unwrap();
            conn.pragma_update(None, "user_version", 2i64).unwrap();
        }
        let before = std::fs::read(&t.db_path).unwrap();
        let view = read_history(&t.cmd(), &t.db_path);
        assert_eq!(view.store_state, "schema_mismatch");
        assert!(view
            .diagnostics
            .iter()
            .any(|d| d.code == "schema_mismatch"));
        let after = std::fs::read(&t.db_path).unwrap();
        assert_eq!(before, after, "read_history must not write");
    }

    #[test]
    fn record_intent_unfinished_attempt_projects_unknown_until_result() {
        let t = TempDb::new("intent");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let (op, attempt) = sample_op_attempt();
        let (permit, report) = record_intent(&committed, &op, &attempt, &ctx, &t.db_path);
        assert_eq!(report.exit_code, 0, "{:?}", report);
        let permit = permit.expect("permit");
        assert_eq!(permit.attempt, "att-1");
        assert_eq!(permit.execution.as_deref(), Some("exec-1"));
        assert_eq!(permit.generation, 1);
        assert_eq!(
            projected_attempt_result(&t.db_path, "att-1").as_deref(),
            Some("unknown")
        );
        // Unfinished attempts remain unknown in storage; read view still loads.
        let view = read_history(&t.cmd(), &t.db_path);
        assert_eq!(view.store_state, "available");
        assert!(view.diagnostics.is_empty());

        let effect = EffectResult {
            attempt: "att-1".to_string(),
            result: "no_effect".to_string(),
            observations: Vec::new(),
            reason: "bind failed before spawn".to_string(),
        };
        let (updated, report) = record_result(
            &effect,
            &[],
            None,
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert_eq!(report.exit_code, 0, "{:?}", report);
        assert!(updated.is_some());
        assert_eq!(
            projected_attempt_result(&t.db_path, "att-1").as_deref(),
            Some("no_effect")
        );
    }

    #[test]
    fn record_intent_checks_preconditions_and_returns_no_permit_on_mismatch() {
        let t = TempDb::new("intent-reject");
        let committed = commit_sample(&t);
        let mut ctx = sample_ctx(&committed);
        ctx.generation = 99;
        let (op, attempt) = sample_op_attempt();
        let (permit, report) = record_intent(&committed, &op, &attempt, &ctx, &t.db_path);
        assert!(permit.is_none());
        assert_ne!(report.exit_code, 0);
        assert!(report.diagnostic_codes.iter().any(|c| c == "precondition_failed"));
    }

    #[test]
    fn commit_stop_goal_enforces_generation_and_leaves_previous_on_failure() {
        let t = TempDb::new("stopgoal");
        let committed = commit_sample(&t);
        let decision = Decision {
            id: Some("dec-stop".to_string()),
            target: committed.run.project.clone(),
            generation: Some(3),
            plan: Some(committed.plan.clone()),
            operation: None,
            observations: Vec::new(),
            policy: "local-safe-stop/v1".to_string(),
            verdict: "defer".to_string(),
            reason: "failure safe stop".to_string(),
            recorded_at: Some("t2".to_string()),
        };

        // Wrong generation (skips current+1).
        let bad_desired = sample_desired("run-1", 3);
        let (result, report) =
            commit_stop_goal(&committed, &bad_desired, &decision, &t.db_path);
        assert!(result.is_none());
        assert_eq!(report.exit_code, 5);
        assert!(report
            .diagnostic_codes
            .iter()
            .any(|c| c == "persistence_failed"));
        let view = read_history(&t.cmd(), &t.db_path);
        assert_eq!(view.desired.as_ref().unwrap().generation, 1);
        assert_eq!(view.desired.as_ref().unwrap().target, "running");
        assert_eq!(view.decisions.len(), 1);

        // Correct next generation.
        let mut good_desired = sample_desired("run-1", 2);
        good_desired.target = "stopped".to_string();
        let mut good_decision = decision.clone();
        good_decision.generation = Some(2);
        let (result, report) =
            commit_stop_goal(&committed, &good_desired, &good_decision, &t.db_path);
        assert_eq!(report.exit_code, 0, "{:?}", report);
        let c2 = result.expect("stop generation committed");
        assert_eq!(c2.generation, 2);
        let view = read_history(&t.cmd(), &t.db_path);
        assert_eq!(view.desired.as_ref().unwrap().generation, 2);
        assert_eq!(view.desired.as_ref().unwrap().target, "stopped");
        assert!(view
            .decisions
            .iter()
            .any(|d| d.id.as_deref() == Some("dec-stop")));
    }

    #[test]
    fn record_result_enforces_evidence_observation_fk_and_rolls_back() {
        let t = TempDb::new("fk");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let (op, attempt) = sample_op_attempt();
        let (permit, _) = record_intent(&committed, &op, &attempt, &ctx, &t.db_path);
        assert!(permit.is_some());

        let effect_bad = EffectResult {
            attempt: "att-1".to_string(),
            result: "effect".to_string(),
            observations: Vec::new(),
            reason: "spawned".to_string(),
        };
        let bad_evidence = Evidence {
            id: None,
            kind: "SpawnReceipt".to_string(),
            observation_id: Some("missing-obs".to_string()),
            target: "exec-1".to_string(),
            source: "test".to_string(),
            acquired: "t2".to_string(),
            scope: "exec-1".to_string(),
            invalidation_conditions: Vec::new(),
        };
        let (view, report) = record_result(
            &effect_bad,
            &[bad_evidence],
            None,
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert!(view.is_none());
        assert_eq!(report.exit_code, 5);
        assert!(report.diagnostic_codes.iter().any(|c| c == "persistence_failed"));
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("emergency stop")));
        // Rollback: attempt is still unfinished/unknown and view has no evidence.
        assert_eq!(
            projected_attempt_result(&t.db_path, "att-1").as_deref(),
            Some("unknown")
        );

        let obs = Observation {
            id: Some("obs-2".to_string()),
            execution: Some("exec-1".to_string()),
            attribute: "phase".to_string(),
            value: Some("starting".to_string()),
            error: None,
            source: "test".to_string(),
            method: "observe".to_string(),
            acquired: "t2".to_string(),
            sequence: Some(1),
            scope: "exec-1".to_string(),
            clock_epoch: "epoch".to_string(),
        };
        let effect_ok = EffectResult {
            attempt: "att-1".to_string(),
            result: "effect".to_string(),
            observations: vec![obs],
            reason: "spawned".to_string(),
        };
        let good_evidence = Evidence {
            id: Some("ev-1".to_string()),
            kind: "SpawnReceipt".to_string(),
            observation_id: Some("obs-2".to_string()),
            target: "exec-1".to_string(),
            source: "test".to_string(),
            acquired: "t2".to_string(),
            scope: "exec-1".to_string(),
            invalidation_conditions: Vec::new(),
        };
        let (view, report) = record_result(
            &effect_ok,
            &[good_evidence],
            None,
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert_eq!(report.exit_code, 0, "{:?}", report);
        let view = view.unwrap();
        assert_eq!(view.store_state, "available");
        assert!(view.observations.iter().any(|o| o.id.as_deref() == Some("obs-2")));
        assert_eq!(
            projected_attempt_result(&t.db_path, "att-1").as_deref(),
            Some("effect")
        );
    }

    #[test]
    fn record_result_suppresses_duplicate_stable_decision() {
        let t = TempDb::new("decision-dedup");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let (op, attempt) = sample_op_attempt();
        let (permit, _) = record_intent(&committed, &op, &attempt, &ctx, &t.db_path);
        assert!(permit.is_some());

        let decision = Decision {
            id: None,
            target: "db".to_string(),
            generation: Some(1),
            plan: Some(committed.plan.clone()),
            operation: Some("op-1".to_string()),
            observations: Vec::new(),
            policy: "local-safe-stop/v1".to_string(),
            verdict: "maintain".to_string(),
            reason: "state matches desired".to_string(),
            recorded_at: Some("t3".to_string()),
        };
        let effect = EffectResult {
            attempt: "att-1".to_string(),
            result: "effect".to_string(),
            observations: Vec::new(),
            reason: "spawned".to_string(),
        };
        let (_, r1) = record_result(
            &effect,
            &[],
            Some(&decision),
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert_eq!(r1.exit_code, 0, "{:?}", r1);
        let (_, r2) = record_result(
            &effect,
            &[],
            Some(&decision),
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert_eq!(r2.exit_code, 0, "{:?}", r2);
        let view = read_history(&t.cmd(), &t.db_path);
        let maint: Vec<_> = view
            .decisions
            .iter()
            .filter(|d| d.target == "db" && d.verdict == "maintain")
            .collect();
        assert_eq!(maint.len(), 1, "duplicate maintain decision must not be reinserted");
    }

    #[test]
    fn record_result_records_changed_basis_as_new_decision() {
        let t = TempDb::new("decision-basis");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let (op, attempt) = sample_op_attempt();
        let (permit, _) = record_intent(&committed, &op, &attempt, &ctx, &t.db_path);
        assert!(permit.is_some());

        let obs = Observation {
            id: Some("obs-dec-1".to_string()),
            execution: Some("exec-1".to_string()),
            attribute: "phase".to_string(),
            value: Some("ready".to_string()),
            error: None,
            source: "test".to_string(),
            method: "test".to_string(),
            acquired: "t".to_string(),
            sequence: Some(1),
            scope: "execution:exec-1".to_string(),
            clock_epoch: "epoch".to_string(),
        };
        let effect = EffectResult {
            attempt: "att-1".to_string(),
            result: "effect".to_string(),
            observations: vec![obs],
            reason: "spawned".to_string(),
        };
        let decision = Decision {
            id: None,
            target: "db".to_string(),
            generation: Some(1),
            plan: Some(committed.plan.clone()),
            operation: Some("op-1".to_string()),
            observations: vec!["obs-dec-1".to_string()],
            policy: "local-safe-stop/v1".to_string(),
            verdict: "maintain".to_string(),
            reason: "state matches desired".to_string(),
            recorded_at: Some("t3".to_string()),
        };
        let (_, r1) = record_result(
            &effect,
            &[],
            Some(&decision),
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert_eq!(r1.exit_code, 0, "{:?}", r1);
        let obs2 = Observation {
            id: Some("obs-dec-2".to_string()),
            execution: Some("exec-1".to_string()),
            attribute: "phase".to_string(),
            value: Some("ready".to_string()),
            error: None,
            source: "test".to_string(),
            method: "test".to_string(),
            acquired: "t4".to_string(),
            sequence: Some(2),
            scope: "execution:exec-1".to_string(),
            clock_epoch: "epoch".to_string(),
        };
        let mut changed = decision.clone();
        changed.observations = vec!["obs-dec-2".to_string()];
        let effect_with_new_obs = EffectResult {
            attempt: "att-1".to_string(),
            result: "effect".to_string(),
            observations: vec![obs2],
            reason: "spawned".to_string(),
        };
        let (_, r2) = record_result(
            &effect_with_new_obs,
            &[],
            Some(&changed),
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert_eq!(r2.exit_code, 0, "{:?}", r2);
        let view = read_history(&t.cmd(), &t.db_path);
        let maint: Vec<_> = view
            .decisions
            .iter()
            .filter(|d| d.target == "db" && d.verdict == "maintain")
            .collect();
        assert_eq!(maint.len(), 2, "changed basis must remain in history");
    }

    #[test]
    fn record_intent_retries_same_operation_with_new_attempt_and_rejects_reuse() {
        let t = TempDb::new("retry");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let (op, attempt1) = sample_op_attempt();
        assert!(record_intent(&committed, &op, &attempt1, &ctx, &t.db_path)
            .0
            .is_some());
        // Reserved execution is synthesized from the Attempt without writing.
        let view = read_history(&t.cmd(), &t.db_path);
        let reserved = view
            .executions
            .iter()
            .find(|e| e.id == "exec-1")
            .expect("reserved execution projected");
        assert_eq!(reserved.phase, "unknown");
        assert!(view.observations.iter().any(|o| {
            o.execution.as_deref() == Some("exec-1")
                && o.attribute == "attempt_result"
                && o.value.as_deref() == Some("unknown")
        }));
        {
            let conn = Connection::open(&t.db_path).unwrap();
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM executions WHERE id='exec-1'",
                    [],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(count, 0, "projection must not write an execution row");
        }
        let attempt2 = Attempt {
            id: "att-2".to_string(),
            operation: "op-1".to_string(),
            execution: Some("exec-2".to_string()),
            ordinal: 2,
            result: "pending".to_string(),
        };
        // Prior attempt still pending -> retry must be rejected.
        let (permit, _) =
            record_intent(&committed, &op, &attempt2, &ctx, &t.db_path);
        assert!(permit.is_none());

        let effect = EffectResult {
            attempt: "att-1".to_string(),
            result: "no_effect".to_string(),
            observations: Vec::new(),
            reason: "collision".to_string(),
        };
        let (_, r) = record_result(
            &effect,
            &[],
            None,
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert_eq!(r.exit_code, 0, "{:?}", r);

        // Same OperationId, new AttemptId/ExecutionId succeeds after terminal result.
        let (permit, report) =
            record_intent(&committed, &op, &attempt2, &ctx, &t.db_path);
        assert_eq!(report.exit_code, 0, "{:?}", report);
        let permit = permit.expect("retry permit");
        assert_eq!(permit.attempt, "att-2");
        assert_eq!(permit.execution.as_deref(), Some("exec-2"));

        let effect2 = EffectResult {
            attempt: "att-2".to_string(),
            result: "no_effect".to_string(),
            observations: Vec::new(),
            reason: "collision again".to_string(),
        };
        let (_, r) = record_result(
            &effect2,
            &[],
            None,
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert_eq!(r.exit_code, 0, "{:?}", r);

        // ExecutionId reuse between attempts is rejected.
        let attempt3 = Attempt {
            id: "att-3".to_string(),
            operation: "op-1".to_string(),
            execution: Some("exec-2".to_string()),
            ordinal: 3,
            result: "pending".to_string(),
        };
        let (permit, report) =
            record_intent(&committed, &op, &attempt3, &ctx, &t.db_path);
        assert!(permit.is_none());
        assert!(report.diagnostic_codes.iter().any(|c| c == "precondition_failed"));

        // Stale generation on Operation is rejected.
        let mut stale_op = op.clone();
        stale_op.id = "op-stale".to_string();
        stale_op.generation = 0;
        let attempt_new = Attempt {
            id: "att-new".to_string(),
            operation: "op-stale".to_string(),
            execution: Some("exec-3".to_string()),
            ordinal: 1,
            result: "pending".to_string(),
        };
        let (permit, _) =
            record_intent(&committed, &stale_op, &attempt_new, &ctx, &t.db_path);
        assert!(permit.is_none());
    }

    fn recovery_ctx(run_id: &str) -> PlanContext {
        let obs = |attr: &str| Observation {
            id: Some(format!("obs-{}", attr.replace('.', "-"))),
            execution: None,
            attribute: attr.to_string(),
            value: Some("confirmed".to_string()),
            error: None,
            source: if attr == "recovery.lock_held" {
                "live_lock_probe".to_string()
            } else {
                "test".to_string()
            },
            method: "test".to_string(),
            acquired: "t1".to_string(),
            sequence: None,
            scope: run_id.to_string(),
            clock_epoch: "epoch".to_string(),
        };
        PlanContext {
            desired: None,
            observations: vec![
                obs("recovery.resources_released"),
                obs("recovery.storage_safe"),
                obs("recovery.effects_resolved"),
                obs("recovery.lock_held"),
            ],
            resources: Vec::new(),
            assumptions: Vec::new(),
            policy: "local-safe-stop/v1".to_string(),
            os: "macos".to_string(),
            arch: "arm64".to_string(),
        }
    }

    #[test]
    fn operation_reinsertion_rejects_changed_identity() {
        let t = TempDb::new("op-identity");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let (op, attempt1) = sample_op_attempt();
        assert!(record_intent(&committed, &op, &attempt1, &ctx, &t.db_path)
            .0
            .is_some());
        let effect = EffectResult {
            attempt: "att-1".to_string(),
            result: "no_effect".to_string(),
            observations: Vec::new(),
            reason: "collision".to_string(),
        };
        let (_, r) = record_result(
            &effect,
            &[],
            None,
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert_eq!(r.exit_code, 0, "{:?}", r);

        let mut changed_op = op.clone();
        changed_op.revision = "rev-other".to_string();
        let attempt_changed = Attempt {
            id: "att-changed".to_string(),
            operation: "op-1".to_string(),
            execution: Some("exec-4".to_string()),
            ordinal: 2,
            result: "pending".to_string(),
        };
        let (permit, report) =
            record_intent(&committed, &changed_op, &attempt_changed, &ctx, &t.db_path);
        assert!(permit.is_none());
        assert!(report
            .diagnostic_codes
            .iter()
            .any(|c| c == "precondition_failed"));
    }

    #[test]
    fn spawn_attempt_then_stop_attempt_on_same_execution_succeeds_and_projects_stopped() {
        let t = TempDb::new("spawn-then-stop");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let (spawn_op, spawn_attempt1) = sample_op_attempt();
        let (permit, report) =
            record_intent(&committed, &spawn_op, &spawn_attempt1, &ctx, &t.db_path);
        assert_eq!(report.exit_code, 0, "{:?}", report);
        assert!(permit.is_some());

        let spawn_effect = EffectResult {
            attempt: "att-1".to_string(),
            result: "effect".to_string(),
            observations: Vec::new(),
            reason: "spawned".to_string(),
        };
        let exec_starting = Execution {
            id: "exec-1".to_string(),
            run: "run-1".to_string(),
            instance: "inst-0".to_string(),
            revision: "rev-1".to_string(),
            node: "node-1".to_string(),
            phase: "starting".to_string(),
            port: None,
            measured_artifact: None,
            termination: None,
        };
        let (_, report) = record_result(
            &spawn_effect,
            &[],
            None,
            None,
            None,
            Some(&exec_starting),
            None,
            &t.db_path,
        );
        assert_eq!(report.exit_code, 0, "{:?}", report);

        let stop_op = Operation {
            id: "op-stop".to_string(),
            run: "run-1".to_string(),
            generation: committed.generation,
            kind: "stop".to_string(),
            instance: "inst-0".to_string(),
            execution: Some("exec-1".to_string()),
            revision: "rev-1".to_string(),
            resources: Vec::new(),
        };
        let stop_attempt = Attempt {
            id: "att-stop".to_string(),
            operation: "op-stop".to_string(),
            execution: Some("exec-1".to_string()),
            ordinal: 1,
            result: "pending".to_string(),
        };
        let (permit, report) =
            record_intent(&committed, &stop_op, &stop_attempt, &ctx, &t.db_path);
        assert_eq!(report.exit_code, 0, "{:?}", report);
        assert_eq!(permit.expect("stop permit").attempt, "att-stop");

        let stop_effect = EffectResult {
            attempt: "att-stop".to_string(),
            result: "effect".to_string(),
            observations: Vec::new(),
            reason: "stopped".to_string(),
        };
        let mut exec_stopped = exec_starting.clone();
        exec_stopped.phase = "stopped".to_string();
        exec_stopped.termination = Some(Termination {
            reason_code: "stopped".to_string(),
            recorded_at: "t9".to_string(),
            exit_code: None,
            signal: Some(15),
            observations: Vec::new(),
        });
        let (_, report) = record_result(
            &stop_effect,
            &[],
            None,
            None,
            None,
            Some(&exec_stopped),
            None,
            &t.db_path,
        );
        assert_eq!(report.exit_code, 0, "{:?}", report);
        let view = read_history(&t.cmd(), &t.db_path);
        let exec = view
            .executions
            .iter()
            .find(|e| e.id == "exec-1")
            .expect("execution projected");
        assert_eq!(exec.phase, "stopped");
        assert_eq!(
            exec.termination.as_ref().map(|t| t.reason_code.as_str()),
            Some("stopped")
        );
    }

    #[test]
    fn spawn_double_reservation_on_same_execution_is_rejected() {
        let t = TempDb::new("spawn-double");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let (spawn_op, spawn_attempt1) = sample_op_attempt();
        let (permit, report) =
            record_intent(&committed, &spawn_op, &spawn_attempt1, &ctx, &t.db_path);
        assert_eq!(report.exit_code, 0, "{:?}", report);
        assert!(permit.is_some());

        let spawn_op2 = Operation {
            id: "op-2".to_string(),
            run: "run-1".to_string(),
            generation: committed.generation,
            kind: "spawn".to_string(),
            instance: "inst-0".to_string(),
            execution: Some("exec-1".to_string()),
            revision: "rev-1".to_string(),
            resources: Vec::new(),
        };
        let spawn_attempt2 = Attempt {
            id: "att-2".to_string(),
            operation: "op-2".to_string(),
            execution: Some("exec-1".to_string()),
            ordinal: 1,
            result: "pending".to_string(),
        };
        let (permit, report) =
            record_intent(&committed, &spawn_op2, &spawn_attempt2, &ctx, &t.db_path);
        assert!(permit.is_none());
        assert!(report
            .diagnostic_codes
            .iter()
            .any(|c| c == "precondition_failed"));
    }

    #[test]
    fn initialize_then_spawn_on_same_execution_succeeds() {
        let t = TempDb::new("init-then-spawn");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let init_op = Operation {
            id: "op-init".to_string(),
            run: "run-1".to_string(),
            generation: committed.generation,
            kind: "initialize".to_string(),
            instance: "inst-0".to_string(),
            execution: Some("exec-1".to_string()),
            revision: "rev-1".to_string(),
            resources: Vec::new(),
        };
        let init_attempt = Attempt {
            id: "att-init".to_string(),
            operation: "op-init".to_string(),
            execution: Some("exec-1".to_string()),
            ordinal: 1,
            result: "unissued".to_string(),
        };
        let (permit, report) =
            record_intent(&committed, &init_op, &init_attempt, &ctx, &t.db_path);
        assert_eq!(report.exit_code, 0, "{:?}", report);
        assert!(permit.is_some());

        let init_effect = EffectResult {
            attempt: "att-init".to_string(),
            result: "no_effect".to_string(),
            observations: Vec::new(),
            reason: "already_initialized".to_string(),
        };
        let exec_starting = Execution {
            id: "exec-1".to_string(),
            run: "run-1".to_string(),
            instance: "inst-0".to_string(),
            revision: "rev-1".to_string(),
            node: "node-1".to_string(),
            phase: "starting".to_string(),
            port: None,
            measured_artifact: None,
            termination: None,
        };
        let (_, report) = record_result(
            &init_effect,
            &[],
            None,
            None,
            None,
            Some(&exec_starting),
            None,
            &t.db_path,
        );
        assert_eq!(report.exit_code, 0, "{:?}", report);

        let spawn_op = Operation {
            id: "op-spawn".to_string(),
            run: "run-1".to_string(),
            generation: committed.generation,
            kind: "spawn".to_string(),
            instance: "inst-0".to_string(),
            execution: Some("exec-1".to_string()),
            revision: "rev-1".to_string(),
            resources: Vec::new(),
        };
        let spawn_attempt = Attempt {
            id: "att-spawn".to_string(),
            operation: "op-spawn".to_string(),
            execution: Some("exec-1".to_string()),
            ordinal: 1,
            result: "unissued".to_string(),
        };
        let (permit, report) =
            record_intent(&committed, &spawn_op, &spawn_attempt, &ctx, &t.db_path);
        assert_eq!(report.exit_code, 0, "{:?}", report);
        assert_eq!(permit.expect("spawn permit").attempt, "att-spawn");
    }

    #[test]
    fn reserved_execution_from_attempt_blocks_recovery_until_no_effect() {
        let t = TempDb::new("reserved-recovery");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let (op, attempt) = sample_op_attempt();
        assert!(record_intent(&committed, &op, &attempt, &ctx, &t.db_path)
            .0
            .is_some());

        let view = read_history(&t.cmd(), &t.db_path);
        let rctx = recovery_ctx("run-1");
        let (recovery, decision) = crate::observer::evaluate_recovery(&view, &[], &rctx);
        let prev = recovery
            .conditions
            .iter()
            .find(|c| c.kind == "previous_exited")
            .unwrap();
        assert_eq!(prev.previous_exits.len(), 1);
        assert_eq!(prev.previous_exits[0].execution, "exec-1");
        assert_eq!(prev.previous_exits[0].verdict, "unknown");
        assert_eq!(recovery.disposition, "defer");
        assert_eq!(decision.verdict, "defer");

        let effect = EffectResult {
            attempt: "att-1".to_string(),
            result: "no_effect".to_string(),
            observations: Vec::new(),
            reason: "not spawned".to_string(),
        };
        let (_, r) = record_result(
            &effect,
            &[],
            None,
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert_eq!(r.exit_code, 0, "{:?}", r);
        let view2 = read_history(&t.cmd(), &t.db_path);
        assert!(view2.observations.iter().any(|o| {
            o.execution.as_deref() == Some("exec-1")
                && o.attribute == "attempt_result"
                && o.value.as_deref() == Some("no_effect")
        }));
        let (recovery2, decision2) = crate::observer::evaluate_recovery(&view2, &[], &rctx);
        let prev2 = recovery2
            .conditions
            .iter()
            .find(|c| c.kind == "previous_exited")
            .unwrap();
        assert_eq!(prev2.verdict, "confirmed");
        assert_eq!(prev2.previous_exits[0].outcome, "not_spawned");
        assert_eq!(recovery2.disposition, "resume");
        assert_eq!(decision2.verdict, "adopt");
    }

    #[test]
    fn read_history_filters_other_projects_and_record_intent_checks_project() {
        let t = TempDb::new("project-filter");
        let committed = commit_sample(&t);
        let project = t.project();

        let other_cmd = Command {
            verb: "inspect".to_string(),
            root: t.dir.join("other-project").to_string_lossy().to_string(),
            service: None,
            json: true,
        };
        let view = read_history(&other_cmd, &t.db_path);
        assert_eq!(view.store_state, "unrecorded");
        assert!(view.run.is_none());
        assert!(view.desired.is_none());
        assert!(view.plan.is_none());
        assert!(view.executions.is_empty());
        assert!(view.observations.is_empty());
        assert!(view.events.is_empty());
        assert!(view
            .diagnostics
            .iter()
            .any(|d| d.code == "project_mismatch"));

        let ctx = sample_ctx(&committed);
        let mut bad_ctx = ctx.clone();
        bad_ctx.lock.project = "other-project".to_string();
        let (op, attempt) = sample_op_attempt();
        let (permit, report) =
            record_intent(&committed, &op, &attempt, &bad_ctx, &t.db_path);
        assert!(permit.is_none());
        assert!(report
            .diagnostic_codes
            .iter()
            .any(|c| c == "precondition_failed"));
        assert_eq!(committed.run.project, project);
    }

    #[test]
    fn record_result_projects_run_failure_termination_and_execution() {
        let t = TempDb::new("run-projection");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let (op, attempt) = sample_op_attempt();
        assert!(record_intent(&committed, &op, &attempt, &ctx, &t.db_path)
            .0
            .is_some());

        let termination = Termination {
            reason_code: "process_exit".to_string(),
            recorded_at: "t9".to_string(),
            exit_code: Some(5),
            signal: None,
            observations: Vec::new(),
        };
        let mut updated_run = committed.run.clone();
        updated_run.failure = Some("api exited before ready".to_string());
        updated_run.termination = Some(termination.clone());
        let updated_exec = Execution {
            id: "exec-1".to_string(),
            run: "run-1".to_string(),
            instance: "inst-0".to_string(),
            revision: "rev-1".to_string(),
            node: "node-1".to_string(),
            phase: "failed".to_string(),
            port: None,
            measured_artifact: None,
            termination: Some(termination.clone()),
        };
        let effect = EffectResult {
            attempt: "att-1".to_string(),
            result: "no_effect".to_string(),
            observations: Vec::new(),
            reason: "spawn failed".to_string(),
        };
        let (_, report) = record_result(
            &effect,
            &[],
            None,
            None,
            None,
            Some(&updated_exec),
            Some(&updated_run),
            &t.db_path,
        );
        assert_eq!(report.exit_code, 0, "{:?}", report);

        let view = read_history(&t.cmd(), &t.db_path);
        let run = view.run.as_ref().unwrap();
        assert_eq!(run.failure.as_deref(), Some("api exited before ready"));
        assert_eq!(
            run.termination.as_ref().map(|t| t.reason_code.as_str()),
            Some("process_exit")
        );
        let exec = view
            .executions
            .iter()
            .find(|e| e.id == "exec-1")
            .unwrap();
        assert_eq!(exec.phase, "failed");
        assert_eq!(
            exec.termination.as_ref().map(|t| t.exit_code),
            Some(Some(5))
        );
    }

    #[test]
    fn commit_run_rejects_dangling_or_mismatched_references() {
        // Nonexistent ObservationId.
        let t1 = TempDb::new("bad-obs-ref");
        let p1 = t1.project();
        let mut plan = sample_plan(&p1);
        plan.context.observation_ids = vec!["missing-obs".to_string()];
        let rc = RunCommit {
            run: sample_run(&p1),
            desired: sample_desired("run-1", 1),
            plan,
            decision: sample_decision(&p1),
            lock: ProjectLock {
                project: p1.clone(),
                live_guard: "guard-live".to_string(),
            },
            observations_to_record: Vec::new(),
        };
        let (committed, report) = commit_run(&rc, &[], &t1.db_path);
        assert!(committed.is_none());
        assert_eq!(report.exit_code, 5);

        // Decision pointing at a different plan.
        let t2 = TempDb::new("bad-decision-plan");
        let p2 = t2.project();
        let mut decision = sample_decision(&p2);
        decision.plan = Some("other-plan".to_string());
        let rc = RunCommit {
            run: sample_run(&p2),
            desired: sample_desired("run-1", 1),
            plan: sample_plan(&p2),
            decision,
            lock: ProjectLock {
                project: p2.clone(),
                live_guard: "guard-live".to_string(),
            },
            observations_to_record: Vec::new(),
        };
        let (committed, _) = commit_run(&rc, &[], &t2.db_path);
        assert!(committed.is_none());

        // plan.desired generation differs from committed generation.
        let t3 = TempDb::new("bad-plan-desired");
        let p3 = t3.project();
        let mut plan = sample_plan(&p3);
        plan.desired = Some(sample_desired("run-1", 2));
        let rc = RunCommit {
            run: sample_run(&p3),
            desired: sample_desired("run-1", 1),
            plan,
            decision: sample_decision(&p3),
            lock: ProjectLock {
                project: p3.clone(),
                live_guard: "guard-live".to_string(),
            },
            observations_to_record: Vec::new(),
        };
        let (committed, _) = commit_run(&rc, &[], &t3.db_path);
        assert!(committed.is_none());

        // Project mismatch between run and lock is rejected.
        let t4 = TempDb::new("project-mismatch");
        let p4 = t4.project();
        let rc = RunCommit {
            run: sample_run(&p4),
            desired: sample_desired("run-1", 1),
            plan: sample_plan(&p4),
            decision: sample_decision(&p4),
            lock: ProjectLock {
                project: "other-project".to_string(),
                live_guard: "guard-live".to_string(),
            },
            observations_to_record: Vec::new(),
        };
        let (committed, report) = commit_run(&rc, &[], &t4.db_path);
        assert!(committed.is_none());
        assert!(report.diagnostic_codes.iter().any(|c| c == "project_mismatch"));
    }

    #[test]
    fn record_result_requires_evidence_observation_and_matching_attempt_execution() {
        let t = TempDb::new("result-refs");
        let committed = commit_sample(&t);
        let ctx = sample_ctx(&committed);
        let (op, attempt) = sample_op_attempt();
        assert!(record_intent(&committed, &op, &attempt, &ctx, &t.db_path)
            .0
            .is_some());

        let effect = EffectResult {
            attempt: "att-1".to_string(),
            result: "effect".to_string(),
            observations: Vec::new(),
            reason: "spawned".to_string(),
        };
        let ev_none = Evidence {
            id: None,
            kind: "ChildHandle".to_string(),
            observation_id: None,
            target: "exec-1".to_string(),
            source: "test".to_string(),
            acquired: "t".to_string(),
            scope: "execution:exec-1".to_string(),
            invalidation_conditions: Vec::new(),
        };
        let (view, report) = record_result(
            &effect,
            &[ev_none],
            None,
            None,
            None,
            None,
            None,
            &t.db_path,
        );
        assert!(view.is_none());
        assert_eq!(report.exit_code, 5);
        assert!(report
            .diagnostics
            .iter()
            .any(|d| d.message.contains("emergency stop")));

        let wrong_exec = Execution {
            id: "exec-other".to_string(),
            run: "run-1".to_string(),
            instance: "inst-0".to_string(),
            revision: "rev-1".to_string(),
            node: "node-1".to_string(),
            phase: "ready".to_string(),
            port: None,
            measured_artifact: None,
            termination: None,
        };
        let (view, report) = record_result(
            &effect,
            &[],
            None,
            None,
            None,
            Some(&wrong_exec),
            None,
            &t.db_path,
        );
        assert!(view.is_none());
        assert_eq!(report.exit_code, 5);
        assert_eq!(
            projected_attempt_result(&t.db_path, "att-1").as_deref(),
            Some("unknown")
        );
    }

    #[test]
    fn read_history_reports_busy_and_corrupt_without_modifying_store() {
        let t = TempDb::new("busy");
        let _ = commit_sample(&t);
        let before = std::fs::read(&t.db_path).unwrap();
        {
            let holder = Connection::open(&t.db_path).unwrap();
            holder.execute_batch("BEGIN EXCLUSIVE;").unwrap();
            let view = read_history(&t.cmd(), &t.db_path);
            assert_eq!(view.store_state, "busy");
            assert!(!view.diagnostics.is_empty());
            holder.execute_batch("ROLLBACK;").unwrap();
        }
        let after = std::fs::read(&t.db_path).unwrap();
        assert_eq!(before, after);

        let t2 = TempDb::new("corrupt");
        std::fs::write(&t2.db_path, b"not a sqlite database file").unwrap();
        let before = std::fs::read(&t2.db_path).unwrap();
        let view = read_history(&t2.cmd(), &t2.db_path);
        assert!(matches!(
            view.store_state.as_str(),
            "unavailable" | "recovery_required"
        ));
        assert!(!view.diagnostics.is_empty());
        assert_eq!(std::fs::read(&t2.db_path).unwrap(), before);
    }
}
