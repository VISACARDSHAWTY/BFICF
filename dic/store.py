import json
import time
from pathlib import Path

from gateway.db import connect
from gateway.utils import incident_id_hash
from dic.config import DIC_DATA_DIR, ACTIVE_DOMAIN
from dic.util import h

SCHEMA = [
    """CREATE TABLE IF NOT EXISTS incidents (
        incident_id_hash TEXT PRIMARY KEY,
        incident_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        incident_type TEXT NOT NULL,
        severity INTEGER NOT NULL,
        detected_at INTEGER NOT NULL,
        classification TEXT,
        incident_vector TEXT NOT NULL,
        vector_commitment TEXT,
        transaction_hash TEXT,
        block_number INTEGER,
        status TEXT NOT NULL,
        chain_state TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""",
    """CREATE TABLE IF NOT EXISTS observed_incidents (
        incident_id_hash TEXT PRIMARY KEY,
        registered_by TEXT,
        incident_type INTEGER,
        severity INTEGER,
        detected_at INTEGER,
        vector_commitment TEXT,
        block_number INTEGER,
        chain_state TEXT,
        seen_at INTEGER)""",
    """CREATE TABLE IF NOT EXISTS blobs (
        hash TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        payload TEXT NOT NULL,
        created_at INTEGER)""",
    """CREATE TABLE IF NOT EXISTS evidence (
        incident_id_hash TEXT NOT NULL,
        evidence_hash TEXT NOT NULL,
        kind TEXT NOT NULL,
        transaction_hash TEXT,
        created_at INTEGER,
        PRIMARY KEY (incident_id_hash, evidence_hash))""",
    """CREATE TABLE IF NOT EXISTS proposals (
        proposal_id INTEGER PRIMARY KEY,
        incident_id_hash TEXT,
        proposer TEXT,
        target_resource_hash TEXT,
        actions TEXT,
        voting_deadline INTEGER,
        status TEXT,
        decision TEXT,
        updated_at INTEGER)""",
    """CREATE TABLE IF NOT EXISTS votes (
        proposal_id INTEGER NOT NULL,
        voter TEXT NOT NULL,
        choice TEXT NOT NULL,
        rationale TEXT,
        status TEXT NOT NULL,
        updated_at INTEGER,
        PRIMARY KEY (proposal_id, voter))""",
    """CREATE TABLE IF NOT EXISTS execution_actions (
        action_id INTEGER PRIMARY KEY,
        domain TEXT NOT NULL,
        resource_id TEXT NOT NULL,
        action TEXT NOT NULL,
        status TEXT NOT NULL,
        receipt TEXT,
        proposal_id INTEGER,
        attempt INTEGER NOT NULL DEFAULT 0,
        receipt_hash TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""",
    """CREATE TABLE IF NOT EXISTS resources (
        resource_hash TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        onchain INTEGER NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS device_keys (
        device_hash TEXT PRIMARY KEY,
        address TEXT NOT NULL,
        private_key TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS tasks (
        task_key TEXT PRIMARY KEY,
        kind TEXT NOT NULL,
        run_at INTEGER NOT NULL,
        payload TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING',
        attempts INTEGER NOT NULL DEFAULT 0,
        last_error TEXT,
        created_at INTEGER,
        updated_at INTEGER)""",
    """CREATE TABLE IF NOT EXISTS audit_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts INTEGER NOT NULL,
        level TEXT NOT NULL,
        incident_id_hash TEXT,
        event TEXT NOT NULL,
        detail TEXT)""",
]


class Store:
    def __init__(self, db_path):
        self.db_path = Path(db_path)
        with connect(self.db_path) as db:
            for ddl in SCHEMA:
                db.execute(ddl)

    def _one(self, sql, params=()):
        with connect(self.db_path) as db:
            row = db.execute(sql, params).fetchone()
        return dict(row) if row else None

    def _all(self, sql, params=()):
        with connect(self.db_path) as db:
            return [dict(r) for r in db.execute(sql, params).fetchall()]

    def _run(self, sql, params=()):
        with connect(self.db_path) as db:
            db.execute(sql, params)

    def save_incident(self, data):
        id_hash = h(incident_id_hash(data["incident_id"]))
        with connect(self.db_path) as db:
            db.execute("""
                INSERT INTO incidents (incident_id_hash, incident_id, domain, incident_type, severity, detected_at,
                    classification, incident_vector, vector_commitment, transaction_hash, block_number, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id_hash) DO UPDATE SET
                    classification = COALESCE(excluded.classification, classification),
                    vector_commitment = COALESCE(excluded.vector_commitment, vector_commitment),
                    transaction_hash = COALESCE(excluded.transaction_hash, transaction_hash),
                    block_number = COALESCE(excluded.block_number, block_number),
                    status = excluded.status,
                    updated_at = CURRENT_TIMESTAMP
            """, (id_hash, data["incident_id"], data["domain"], data["incident_type"], data["severity"],
                  data["detected_at"], data.get("classification"),
                  json.dumps(data["incident_vector"], sort_keys=True),
                  data.get("vector_commitment"), data.get("transaction_hash"), data.get("block_number"),
                  data["status"]))

    def _incident_out(self, row):
        if row is None:
            return None
        row["incident_vector"] = json.loads(row["incident_vector"])
        return row

    def get_incident(self, incident_id):
        return self._incident_out(self._one(
            "SELECT * FROM incidents WHERE incident_id_hash = ?", (h(incident_id_hash(incident_id)),)))

    def get_incident_by_hash(self, id_hash):
        return self._incident_out(self._one("SELECT * FROM incidents WHERE incident_id_hash = ?", (h(id_hash),)))

    def set_incident_state(self, id_hash, chain_state):
        self._run("UPDATE incidents SET chain_state = ?, status = ?, updated_at = CURRENT_TIMESTAMP "
                  "WHERE incident_id_hash = ?", (chain_state, chain_state, h(id_hash)))

    def observe_incident(self, id_hash, registered_by, incident_type, severity, detected_at,
                         vector_commitment, block_number):
        self._run("""INSERT OR IGNORE INTO observed_incidents (incident_id_hash, registered_by, incident_type,
                     severity, detected_at, vector_commitment, block_number, chain_state, seen_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?, 'REGISTERED', ?)""",
                  (h(id_hash), registered_by, incident_type, severity, detected_at, h(vector_commitment),
                   block_number, int(time.time())))

    def get_observed_incident(self, id_hash):
        return self._one("SELECT * FROM observed_incidents WHERE incident_id_hash = ?", (h(id_hash),))

    def list_observed_incidents(self):
        return self._all("SELECT * FROM observed_incidents ORDER BY seen_at, incident_id_hash")

    def set_observed_state(self, id_hash, chain_state):
        self._run("UPDATE observed_incidents SET chain_state = ? WHERE incident_id_hash = ?",
                  (chain_state, h(id_hash)))

    def put_blob(self, hash_hex, kind, payload):
        self._run("INSERT OR IGNORE INTO blobs (hash, kind, payload, created_at) VALUES (?, ?, ?, ?)",
                  (h(hash_hex), kind, json.dumps(payload, sort_keys=True), int(time.time())))

    def get_blob(self, hash_hex):
        row = self._one("SELECT kind, payload FROM blobs WHERE hash = ?", (h(hash_hex),))
        return {"kind": row["kind"], "payload": json.loads(row["payload"])} if row else None

    def save_evidence(self, id_hash, evidence_hash, kind, transaction_hash):
        self._run("INSERT OR IGNORE INTO evidence VALUES (?, ?, ?, ?, ?)",
                  (h(id_hash), h(evidence_hash), kind, transaction_hash, int(time.time())))

    def list_evidence(self, id_hash):
        return self._all("SELECT * FROM evidence WHERE incident_id_hash = ?", (h(id_hash),))

    def save_proposal(self, proposal_id, **fields):
        row = self._one("SELECT proposal_id FROM proposals WHERE proposal_id = ?", (proposal_id,))
        fields["updated_at"] = int(time.time())
        if "actions" in fields and not isinstance(fields["actions"], str):
            fields["actions"] = json.dumps(fields["actions"])
        if row is None:
            fields["proposal_id"] = proposal_id
            cols = ", ".join(fields)
            self._run(f"INSERT INTO proposals ({cols}) VALUES ({', '.join('?' * len(fields))})", tuple(fields.values()))
        else:
            sets = ", ".join(f"{k} = ?" for k in fields)
            self._run(f"UPDATE proposals SET {sets} WHERE proposal_id = ?", (*fields.values(), proposal_id))

    def get_proposal(self, proposal_id):
        row = self._one("SELECT * FROM proposals WHERE proposal_id = ?", (proposal_id,))
        if row and row.get("actions"):
            row["actions"] = json.loads(row["actions"])
        return row

    def list_proposals_for_incident(self, id_hash):
        rows = self._all("SELECT * FROM proposals WHERE incident_id_hash = ? ORDER BY proposal_id", (h(id_hash),))
        for r in rows:
            r["actions"] = json.loads(r["actions"]) if r.get("actions") else []
        return rows

    def save_vote(self, proposal_id, voter, choice, rationale, status):
        self._run("""INSERT INTO votes (proposal_id, voter, choice, rationale, status, updated_at)
                     VALUES (?, ?, ?, ?, ?, ?)
                     ON CONFLICT(proposal_id, voter) DO UPDATE SET status = excluded.status, updated_at = excluded.updated_at""",
                  (proposal_id, voter.lower(), choice, rationale, status, int(time.time())))

    def get_vote(self, proposal_id, voter):
        return self._one("SELECT * FROM votes WHERE proposal_id = ? AND voter = ?", (proposal_id, voter.lower()))

    def save_execution_action(self, action_id, domain, resource_id, action, status, receipt=None,
                              proposal_id=None, attempt=None, receipt_hash=None):
        existing = self._one("SELECT attempt FROM execution_actions WHERE action_id = ?", (action_id,))
        attempt = attempt if attempt is not None else (existing["attempt"] if existing else 0)
        self._run("""
            INSERT INTO execution_actions (action_id, domain, resource_id, action, status, receipt, proposal_id,
                                           attempt, receipt_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(action_id) DO UPDATE SET
                status = excluded.status, receipt = excluded.receipt, attempt = excluded.attempt,
                receipt_hash = excluded.receipt_hash,
                proposal_id = COALESCE(excluded.proposal_id, proposal_id), updated_at = CURRENT_TIMESTAMP
        """, (action_id, domain.upper(), resource_id, action.upper(), status.upper(),
              json.dumps(receipt, sort_keys=True) if receipt is not None else None,
              proposal_id, attempt, receipt_hash))

    def get_execution_action_record(self, action_id):
        row = self._one("SELECT * FROM execution_actions WHERE action_id = ?", (action_id,))
        if row and row["receipt"]:
            row["receipt"] = json.loads(row["receipt"])
        return row

    def save_resource(self, resource_hash, name, kind="DEVICE", onchain=False):
        self._run("""INSERT INTO resources (resource_hash, name, kind, onchain) VALUES (?, ?, ?, ?)
                     ON CONFLICT(resource_hash) DO UPDATE SET onchain = MAX(onchain, excluded.onchain)""",
                  (h(resource_hash), name, kind, 1 if onchain else 0))

    def get_resource(self, resource_hash):
        return self._one("SELECT * FROM resources WHERE resource_hash = ?", (h(resource_hash),))

    def save_device_key(self, device_hash, address, private_key):
        self._run("INSERT OR IGNORE INTO device_keys VALUES (?, ?, ?)", (h(device_hash), address, private_key))

    def get_device_key(self, device_hash):
        return self._one("SELECT * FROM device_keys WHERE device_hash = ?", (h(device_hash),))

    def enqueue(self, task_key, kind, run_at, payload):
        now = int(time.time())
        with connect(self.db_path) as db:
            cur = db.execute("""INSERT OR IGNORE INTO tasks (task_key, kind, run_at, payload, created_at, updated_at)
                                VALUES (?, ?, ?, ?, ?, ?)""",
                             (task_key, kind, int(run_at), json.dumps(payload, sort_keys=True), now, now))
            return cur.rowcount == 1

    def due_tasks(self, now, limit=50):
        rows = self._all("SELECT * FROM tasks WHERE status = 'PENDING' AND run_at <= ? ORDER BY run_at, rowid LIMIT ?",
                         (int(now), limit))
        for r in rows:
            r["payload"] = json.loads(r["payload"])
        return rows

    def finish_task(self, task_key, status, error=None):
        self._run("UPDATE tasks SET status = ?, last_error = ?, updated_at = ? WHERE task_key = ?",
                  (status, error, int(time.time()), task_key))

    def reschedule_task(self, task_key, run_at, error=None, count_attempt=True):
        self._run("""UPDATE tasks SET run_at = ?, last_error = ?, updated_at = ?,
                     attempts = attempts + ? WHERE task_key = ?""",
                  (int(run_at), error, int(time.time()), 1 if count_attempt else 0, task_key))

    def task_attempts(self, task_key):
        row = self._one("SELECT attempts FROM tasks WHERE task_key = ?", (task_key,))
        return row["attempts"] if row else 0

    def next_task_time(self):
        row = self._one("SELECT MIN(run_at) AS t FROM tasks WHERE status = 'PENDING'")
        return row["t"] if row and row["t"] is not None else None

    def list_tasks(self, status=None, limit=200):
        if status:
            rows = self._all("SELECT * FROM tasks WHERE status = ? ORDER BY run_at, rowid LIMIT ?", (status, limit))
        else:
            rows = self._all("SELECT * FROM tasks ORDER BY run_at, rowid LIMIT ?", (limit,))
        for r in rows:
            r["payload"] = json.loads(r["payload"])
        return rows

    def log(self, event, level="INFO", incident_id_hash_value=None, **detail):
        self._run("INSERT INTO audit_log (ts, level, incident_id_hash, event, detail) VALUES (?, ?, ?, ?, ?)",
                  (int(time.time()), level, h(incident_id_hash_value) if incident_id_hash_value else None,
                   event, json.dumps(detail, sort_keys=True, default=str)))

    def get_log(self, limit=200, incident_id_hash_value=None):
        if incident_id_hash_value:
            rows = self._all("SELECT * FROM audit_log WHERE incident_id_hash = ? ORDER BY id DESC LIMIT ?",
                             (h(incident_id_hash_value), limit))
        else:
            rows = self._all("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
        for r in rows:
            r["detail"] = json.loads(r["detail"]) if r["detail"] else {}
        return rows


TABLE_NAMES = ["incidents", "observed_incidents", "blobs", "evidence", "proposals", "votes", "execution_actions",
               "resources", "device_keys", "tasks", "audit_log"]


def _table_counts(self):
    return {t: self._one(f"SELECT COUNT(*) AS c FROM {t}")["c"] for t in TABLE_NAMES}


def _table_rows(self, table, limit=100):
    if table not in TABLE_NAMES:
        raise ValueError(f"Unknown table: {table}")
    rows = self._all(f"SELECT * FROM {table} ORDER BY rowid DESC LIMIT ?", (limit,))
    for r in rows:
        if table == "device_keys":
            r["private_key"] = "(hidden)"
    return rows


Store.table_counts = _table_counts
Store.table_rows = _table_rows


def default_db_path(domain=None):
    return DIC_DATA_DIR / f"dic_{(domain or ACTIVE_DOMAIN).lower()}.sqlite3"


_default = {}


def default_store(domain=None):
    path = default_db_path(domain)
    if path not in _default:
        _default[path] = Store(path)
    return _default[path]


def initialize_store():
    default_store()


def save_incident(data: dict):
    default_store().save_incident(data)


def get_incident(incident_id: str):
    return default_store().get_incident(incident_id)


def save_execution_action(action_id, domain, resource_id, action, status, receipt=None, **extra):
    default_store().save_execution_action(action_id, domain, resource_id, action, status, receipt, **extra)


def get_execution_action_record(action_id: int):
    return default_store().get_execution_action_record(action_id)
