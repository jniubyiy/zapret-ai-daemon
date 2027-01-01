use crate::models::{BlockLevel, ListAssignment, SourceKind, TargetType};
use anyhow::Result;
use rusqlite::{params, Connection};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    path: String,
}

impl Database {
    pub fn new(path: &str) -> Result<Self> {
        let conn = Connection::open(path)?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
            path: path.to_string(),
        };
        db.init_schema()?;
        Ok(db)
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "
            PRAGMA busy_timeout = 5000;
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS source_groups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE,
                kind TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS group_members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                group_id INTEGER NOT NULL,
                target TEXT NOT NULL,
                target_type TEXT NOT NULL,
                FOREIGN KEY (group_id) REFERENCES source_groups(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS block_lists (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                level TEXT NOT NULL UNIQUE
            );

            CREATE TABLE IF NOT EXISTS list_members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                list_id INTEGER NOT NULL,
                target TEXT NOT NULL,
                source TEXT NOT NULL,
                reason TEXT NOT NULL,
                assigned_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (list_id) REFERENCES block_lists(id) ON DELETE CASCADE
            );
            ",
        )?;
        Ok(())
    }

    /// Оператор 1: сохранить группу источников и её цели.
    pub fn upsert_source_group(&self, name: &str, kind: SourceKind) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO source_groups (name, kind) VALUES (?1, ?2)
             ON CONFLICT(name) DO UPDATE SET kind = excluded.kind",
            params![name, kind.as_str()],
        )?;
        let id: i64 = conn.query_row(
            "SELECT id FROM source_groups WHERE name = ?1",
            params![name],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    /// Оператор 1: добавить цель в группу источников без дублей.
    pub fn add_target_to_group(
        &self,
        group_id: i64,
        target: &str,
        target_type: TargetType,
    ) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO group_members (group_id, target, target_type)
             SELECT ?1, ?2, ?3
             WHERE NOT EXISTS (SELECT 1 FROM group_members WHERE group_id = ?1 AND target = ?2)",
            params![group_id, target, target_type.as_str()],
        )?;
        Ok(())
    }

    /// Оператор 2: получить или создать списк уровня блокировки.
    fn get_or_create_list(&self, conn: &Connection, level: BlockLevel) -> Result<i64> {
        conn.execute(
            "INSERT OR IGNORE INTO block_lists (level) VALUES (?1)",
            params![level.as_str()],
        )?;
        let id: i64 = conn.query_row(
            "SELECT id FROM block_lists WHERE level = ?1",
            params![level.as_str()],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    /// Оператор 2: назначить цель в списк уровня блокировки (замена предидущего уровня).
    pub fn assign_target(&self, assignment: &ListAssignment) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        let list_id = self.get_or_create_list(&conn, assignment.level.clone())?;
        conn.execute(
            "DELETE FROM list_members WHERE target = ?1",
            params![assignment.target],
        )?;
        conn.execute(
            "INSERT INTO list_members (list_id, target, source, reason) VALUES (?1, ?2, ?3, ?4)",
            params![list_id, assignment.target, assignment.source, assignment.reason],
        )?;
        Ok(())
    }

    /// Оператор 2: все цели одного списка уровня блокировки.
    pub fn get_targets_by_level(&self, level: BlockLevel) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT m.target FROM list_members m
             JOIN block_lists l ON l.id = m.list_id
             WHERE l.level = ?1",
        )?;
        let rows = stmt.query_map(params![level.as_str()], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Наблюдение: сколько списков уровней блокировки уже непустые.
    pub fn list_level_count(&self) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM block_lists l WHERE EXISTS (SELECT 1 FROM list_members m WHERE m.list_id = l.id)",
            [],
            |r| r.get(0),
        )?;
        Ok(count)
    }
}
