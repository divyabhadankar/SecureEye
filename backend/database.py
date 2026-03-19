"""
backend/database.py - SQLite Database
All data storage: users, sessions, scans, auth logs
"""
import sqlite3, json
from datetime import datetime
from pathlib import Path

DB_PATH = "secureeye.db"


class Database:
    def __init__(self):
        self._init()

    def _conn(self):
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        return conn

    def _init(self):
        with self._conn() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                username   TEXT UNIQUE NOT NULL,
                password   TEXT NOT NULL,
                email      TEXT,
                has_face   INTEGER DEFAULT 0,
                created_at TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token      TEXT PRIMARY KEY,
                user_id    INTEGER,
                username   TEXT,
                created_at TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS scans (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id     INTEGER,
                target      TEXT,
                ip          TEXT,
                port_range  TEXT,
                scan_type   TEXT,
                open_ports  INTEGER DEFAULT 0,
                risk_score  INTEGER DEFAULT 0,
                risk_level  TEXT DEFAULT 'CLEAN',
                vuln_count  INTEGER DEFAULT 0,
                duration    REAL DEFAULT 0,
                results_json TEXT,
                vulns_json   TEXT,
                created_at  TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS auth_log (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id    INTEGER,
                success    INTEGER,
                method     TEXT,
                created_at TEXT DEFAULT (datetime('now'))
            );
            """)

    # ── Users ────────────────────────────────────────────────────
    def create_user(self, username, password, email) -> int:
        with self._conn() as c:
            cur = c.execute(
                "INSERT INTO users (username, password, email) VALUES (?,?,?)",
                (username, password, email)
            )
            return cur.lastrowid

    def get_user_by_username(self, username) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
            return dict(row) if row else None

    def update_user_face(self, user_id, has_face: bool):
        with self._conn() as c:
            c.execute("UPDATE users SET has_face=? WHERE id=?", (int(has_face), user_id))

    # ── Sessions ─────────────────────────────────────────────────
    def create_session(self, token, user_id, username):
        with self._conn() as c:
            c.execute("INSERT OR REPLACE INTO sessions VALUES (?,?,?,datetime('now'))",
                      (token, user_id, username))

    def get_session(self, token) -> dict | None:
        with self._conn() as c:
            row = c.execute("SELECT * FROM sessions WHERE token=?", (token,)).fetchone()
            if not row:
                return None
            return {"id": row["user_id"], "username": row["username"], "token": token}

    # ── Scans ─────────────────────────────────────────────────────
    def save_scan(self, user_id, target, ip, port_range, scan_type,
                  open_ports, risk_score, risk_level, vuln_count,
                  duration, results, vulns) -> int:
        with self._conn() as c:
            cur = c.execute("""
                INSERT INTO scans
                (user_id, target, ip, port_range, scan_type, open_ports,
                 risk_score, risk_level, vuln_count, duration, results_json, vulns_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            """, (user_id, target, ip, port_range, scan_type, open_ports,
                  risk_score, risk_level, vuln_count, duration,
                  json.dumps(results), json.dumps(vulns)))
            return cur.lastrowid

    def get_scan(self, scan_id, user_id) -> dict | None:
        with self._conn() as c:
            row = c.execute(
                "SELECT * FROM scans WHERE id=? AND user_id=?",
                (scan_id, user_id)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["results"] = json.loads(d["results_json"] or "[]")
            d["vulns"]   = json.loads(d["vulns_json"] or "[]")
            return d

    def get_scan_history(self, user_id) -> list:
        with self._conn() as c:
            rows = c.execute("""
                SELECT id, target, ip, scan_type, open_ports, risk_score,
                       risk_level, vuln_count, duration, created_at
                FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 50
            """, (user_id,)).fetchall()
            return [dict(r) for r in rows]

    def get_user_stats(self, user_id) -> dict:
        with self._conn() as c:
            total  = c.execute("SELECT COUNT(*) FROM scans WHERE user_id=?",
                               (user_id,)).fetchone()[0]
            crit   = c.execute(
                "SELECT COUNT(*) FROM scans WHERE user_id=? AND risk_level='CRITICAL'",
                (user_id,)).fetchone()[0]
            avg    = c.execute(
                "SELECT AVG(risk_score) FROM scans WHERE user_id=?",
                (user_id,)).fetchone()[0] or 0
            ports  = c.execute(
                "SELECT SUM(open_ports) FROM scans WHERE user_id=?",
                (user_id,)).fetchone()[0] or 0
            recent = c.execute("""
                SELECT risk_score, created_at FROM scans
                WHERE user_id=? ORDER BY id DESC LIMIT 7
            """, (user_id,)).fetchall()
            levels = c.execute("""
                SELECT risk_level, COUNT(*) as cnt FROM scans
                WHERE user_id=? GROUP BY risk_level
            """, (user_id,)).fetchall()
            return {
                "total_scans":    total,
                "critical_count": crit,
                "avg_risk_score": round(avg, 1),
                "total_open_ports": int(ports),
                "recent_scores":  [{"score": r[0], "date": r[1][:10]} for r in recent],
                "level_counts":   {r[0]: r[1] for r in levels},
            }

    # ── Auth Log ─────────────────────────────────────────────────
    def log_auth(self, user_id, success, method):
        with self._conn() as c:
            c.execute(
                "INSERT INTO auth_log (user_id, success, method) VALUES (?,?,?)",
                (user_id, int(success), method)
            )
