#!/usr/bin/env bash
# Crash-recovery regression trial (spec §4.4.2 / REQ-QURM-12).
#
# Against an isolated throwaway project (own mktemp root + own qurm cluster):
#   A. supervisor kill -9 with children alive  -> next up must defer (exit 6)
#   B. children killed too                     -> next up must resume via
#      recovery-probe exit evidence, WAL replay, pre-crash row intact
#   C. identity snapshots deleted (crash in the window before the snapshot
#      was persisted)                           -> next up must defer (exit 6)
#
# Requirements: macOS, Homebrew postgresql@17 (or any PG17 tools on PATH),
# python3, sqlite3 (via python3), lsof. QURM_BIN env overrides the binary;
# default builds target/debug/qurm with cargo.
set -u
cd "$(dirname "$0")/.." || exit 2
REPO=$PWD

PASS=0; FAIL=0
ok()   { echo "ok   - $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL - $1"; FAIL=$((FAIL+1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

if [ -z "${QURM_BIN:-}" ]; then
  cargo build --locked >/dev/null 2>&1 || { echo "cargo build failed" >&2; exit 2; }
  QURM_BIN="$REPO/target/debug/qurm"
fi
export PATH="/opt/homebrew/opt/postgresql@17/bin:$PATH"
for t in postgres initdb psql pg_ctl; do
  command -v "$t" >/dev/null 2>&1 || { echo "missing tool: $t (brew install postgresql@17)" >&2; exit 2; }
done

WORK=$(mktemp -d /tmp/qurm-crashrecovery.XXXXXX)
# Isolate the qurm ledger: all runs below write to a throwaway HOME inside
# $WORK, never the developer's real state.db. (cargo build above already ran
# under the real HOME so the cargo registry is reused.)
FAKE_HOME="$WORK/home"
mkdir -p "$FAKE_HOME"
export HOME="$FAKE_HOME"
STATE_DB="$FAKE_HOME/Library/Application Support/qurm/state.db"
HELPER_PIDS=()
cleanup() {
  for p in "${HELPER_PIDS[@]:-}"; do kill "$p" 2>/dev/null; done
  # Recover any trial processes still tied to this workdir (supervisors carry
  # --root $WORK in argv; postmasters carry the fake-HOME data path under it).
  pkill -9 -f -- "--root $WORK" 2>/dev/null
  pkill -9 -f -- "postgres -D $WORK" 2>/dev/null
  if [ "${KEEP:-0}" != 1 ]; then rm -rf "$WORK"; else echo "kept: $WORK"; fi
}
trap cleanup EXIT

cat > "$WORK/helper.py" <<'PY'
import os, sys, time
pid_a = os.fork()
if pid_a > 0:
    sys.exit(0)
os.setsid()
with open(sys.argv[1] + ".leader", "w") as f:
    f.write(str(os.getpid()))
pid_b = os.fork()
if pid_b == 0:
    with open(sys.argv[1] + ".supervisor", "w") as f:
        f.write(str(os.getpid()))
    os.execv(sys.argv[2], sys.argv[2:])
time.sleep(3600)
PY

mkproj() { # $1 = dir
  mkdir -p "$1"
  cat > "$1/qurm.toml" <<'EOF'
schema = 1
[project]
name = "crash-recovery-trial"
trust = "local-trusted"
[services.db]
kind = "postgres"
major = 17
storage = "project-persistent"
port = "auto"
ready_timeout_s = 30
EOF
}

wait_phase() { # $1 = root, $2 = phase
  for _ in $(seq 1 30); do
    "$QURM_BIN" --root "$1" status 2>/dev/null | grep -q "db#0 phase $2" && return 0
    sleep 1
  done
  return 1
}

run_id_of() { # $1 = root
  "$QURM_BIN" --root "$1" inspect --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["history"]["run"]["id"])' 2>/dev/null
}

# Ready of a NEW run: the latest run must differ from $2 and report ready, so
# a stale ready phase from the crashed run cannot satisfy the wait.
wait_new_ready() { # $1 = root, $2 = old run id
  for _ in $(seq 1 30); do
    RID=$(run_id_of "$1")
    if [ -n "$RID" ] && [ "$RID" != "$2" ]; then
      "$QURM_BIN" --root "$1" status 2>/dev/null | grep -q "db#0 phase ready" && return 0
    fi
    sleep 1
  done
  return 1
}

pgport_of() { # $1 = root
  "$QURM_BIN" --root "$1" inspect --json 2>/dev/null | python3 -c '
import json,sys
pd=json.load(sys.stdin)["history"]["locations"]["project_data"]
auth=json.load(open(pd + "/db/.qurm-auth.json"))
print(auth["port"])'
}

psql_probe() { # $1 = root, $2 = sql
  local pd port
  pd=$("$QURM_BIN" --root "$1" inspect --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["history"]["locations"]["project_data"])')
  port=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["port"])' "$pd/db/.qurm-auth.json")
  env -u PGPASSWORD PGPASSFILE="$pd/db/.qurm-pgpass" \
    timeout 15 psql -X -w -v ON_ERROR_STOP=1 -h 127.0.0.1 -p "$port" -U qurm -d postgres -Atc "$2" 2>/dev/null
}

state_query() { # $1 = python expr over sqlite connection `c`
  python3 - "$STATE_DB" "$1" <<'PY'
import json, sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
print(eval(sys.argv[2]))
PY
}

wait_pids() { # $1 = pidfile prefix
  for _ in $(seq 1 50); do
    [ -s "$1.supervisor" ] && [ -s "$1.leader" ] && return 0
    sleep 0.1
  done
  return 1
}

echo "== A/B: supervisor loss (snapshots present) =="
A="$WORK/a"; mkproj "$A"
nohup python3 "$WORK/helper.py" "$WORK/a.pids" "$QURM_BIN" --root "$A" up db > "$A/up1.log" 2>&1 &
wait_pids "$WORK/a.pids" || { echo "helper failed to start" >&2; exit 2; }
SUP=$(cat "$WORK/a.pids.supervisor"); LEAD=$(cat "$WORK/a.pids.leader")
HELPER_PIDS+=("$LEAD")
wait_phase "$A" ready && ok "A: db ready" || bad "A: db ready"
OLD_RUN=$(run_id_of "$A")
check "A: old run id captured" "[ -n \"$OLD_RUN\" ]"
PORT=$(pgport_of "$A")
PGPID=$(lsof -nP -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | awk 'NR==2{print $2}')
psql_probe "$A" 'CREATE TABLE IF NOT EXISTS crash_probe (id int PRIMARY KEY); INSERT INTO crash_probe VALUES (1) ON CONFLICT DO NOTHING;' >/dev/null
check "A: pre-crash row written" "[ \"\$(psql_probe "$A" 'SELECT id FROM crash_probe;')\" = 1 ]"

kill -9 "$SUP" 2>/dev/null; sleep 2
check "A: supervisor dead" "! ps -p $SUP >/dev/null 2>&1 || ps -p $SUP -o stat= | grep -q Z"
check "A: postmaster survived (orphan)" "ps -p $PGPID >/dev/null 2>&1"

timeout 20 "$QURM_BIN" --root "$A" up db > "$A/up-defer.log" 2>&1; RC=$?
check "A: up defers while child alive (exit 6)" "[ $RC -eq 6 ] && grep -Eq 'deferred|recovery' \"$A/up-defer.log\""

kill -9 "$PGPID" 2>/dev/null; sleep 2
nohup "$QURM_BIN" --root "$A" up db > "$A/up2.log" 2>&1 &
wait_new_ready "$A" "$OLD_RUN" && ok "B: new run resumes after children die" || bad "B: new run resumes after children die"
NEW_RUN=$(run_id_of "$A")
check "B: run id changed ($OLD_RUN -> $NEW_RUN)" "[ -n \"$NEW_RUN\" ] && [ \"$NEW_RUN\" != \"$OLD_RUN\" ]"
ROW=""
for _ in $(seq 1 10); do
  ROW=$(psql_probe "$A" 'SELECT id FROM crash_probe;' 2>/dev/null)
  [ "$ROW" = 1 ] && break
  sleep 1
done
check "B: pre-crash row intact after WAL replay" "[ \"$ROW\" = 1 ]"
[ "$ROW" = 1 ] || echo "  row=[$ROW] port=$(pgport_of "$A")"
# Evidence chain: new run's persisted Decision must reference the recovery
# probe observation, which the persisted ExitReceipt must link to.
CHAIN_OUT=$(python3 - "$STATE_DB" "$OLD_RUN" 2>&1 <<'PY'
import json, sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
old_run = sys.argv[2]
old_execs = [r[0] for r in c.execute("select id from executions where run=?", (old_run,))]
assert old_execs, "old run executions missing"
probe_obs = {}
for oid, j in c.execute("select id,json from observations where json_extract(json,'$.source')='recovery_probe'"):
    o = json.loads(j)
    if o.get("execution") in old_execs and o.get("attribute") == "liveness" and o.get("value") == "exited":
        probe_obs[oid] = o
assert probe_obs, "no persisted recovery_probe liveness observation for old executions"
ev_found = 0
for eid, j in c.execute("select id,json from evidence"):
    e = json.loads(j)
    if e.get("kind") == "ExitReceipt" and e.get("source") == "recovery_probe" \
       and e.get("observation_id") in probe_obs and e.get("target") in old_execs:
        ev_found += 1
assert ev_found >= 1, "no persisted recovery_probe ExitReceipt linked to probe observation"
dec_found = 0
for (j,) in c.execute("select json from decisions order by rowid desc limit 50"):
    d = json.loads(j)
    if any(oid in probe_obs for oid in (d.get("observations") or [])):
        dec_found += 1
        break
assert dec_found >= 1, "no persisted Decision references the probe observation"
print(f"chain ok: probe_obs={len(probe_obs)} exit_receipts={ev_found} decision_refs=1")
PY
); RC=$?
check "B: Decision -> probe observation -> ExitReceipt chain persisted" "[ $RC -eq 0 ]"
[ $RC -eq 0 ] || echo "  chain: $CHAIN_OUT"
DOWNOUT=$(timeout 30 "$QURM_BIN" --root "$A" down 2>&1); RC=$?
check "B: clean down after recovery" "[ $RC -eq 0 ]"
[ $RC -eq 0 ] || echo "  down rc=$RC out=$(echo "$DOWNOUT" | head -3)"

echo "== C: snapshot window (identity_snapshot rows absent) =="
B="$WORK/b"; mkproj "$B"
nohup python3 "$WORK/helper.py" "$WORK/b.pids" "$QURM_BIN" --root "$B" up db > "$B/up1.log" 2>&1 &
wait_pids "$WORK/b.pids" || { echo "helper failed to start" >&2; exit 2; }
SUP=$(cat "$WORK/b.pids.supervisor"); LEAD=$(cat "$WORK/b.pids.leader")
HELPER_PIDS+=("$LEAD")
wait_phase "$B" ready && ok "C: db ready" || bad "C: db ready"
PORT=$(pgport_of "$B")
PGPID=$(lsof -nP -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | awk 'NR==2{print $2}')
kill -9 "$SUP" 2>/dev/null; sleep 1
kill -9 "$PGPID" 2>/dev/null; sleep 1
PROJ=$("$QURM_BIN" --root "$B" inspect --json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["history"]["run"]["project"])')
# Simulate dying after spawn succeeded but before the identity snapshot was
# persisted: remove this project's snapshot rows from the shared journal.
python3 - "$STATE_DB" "$PROJ" <<'PY'
import sqlite3, sys
c = sqlite3.connect(sys.argv[1])
proj = sys.argv[2]
execs = [r[0] for r in c.execute("select id from executions where run in (select id from runs where project=?)", (proj,))]
if execs:
    ph = ",".join("?" * len(execs))
    c.execute(f"delete from observations where attribute='identity_snapshot' and execution in ({ph})", execs)
    c.commit()
print("deleted snapshots for execs:", execs)
PY
timeout 20 "$QURM_BIN" --root "$B" up db > "$B/up-defer.log" 2>&1; RC=$?
check "C: up defers without identity snapshot (exit 6)" "[ $RC -eq 6 ]"

kill "${HELPER_PIDS[@]}" 2>/dev/null
echo "== result: PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
