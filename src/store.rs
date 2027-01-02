//! Хранилище на SQLite: RAM (in-memory) и HDD (файл).

use anyhow::Result;
use rusqlite::{params, Connection};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct Store {
    conn: Arc<Mutex<Connection>>,
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

impl Store {
    pub fn open_ram() -> Result<Self> {
        let conn = Connection::open(":memory:")?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_hdd(path: &str) -> Result<Self> {
        let conn = Connection::open(path)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        store.init_schema()?;
        Ok(store)
    }

    pub fn open_ram_with_hdd(hdd_path: &str) -> Result<Self> {
        let store = Self::open_ram()?;
        if std::path::Path::new(hdd_path).exists() {
            store.load_from(hdd_path)?;
        }
        Ok(store)
    }
   fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            "
            PRAGMA busy_timeout = 5000;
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

            CREATE TABLE IF NOT EXISTS ip_modifiers (
                key TEXT PRIMARY KEY,
                args TEXT NOT NULL,
                bypass_found INTEGER NOT NULL DEFAULT 0,
                hits INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS domain_modifiers (
                key TEXT PRIMARY KEY,
                args TEXT NOT NULL,
                bypass_found INTEGER NOT NULL DEFAULT 0,
                hits INTEGER NOT NULL DEFAULT 0,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ports (
                proto TEXT NOT NULL,
                port INTEGER NOT NULL,
                role TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (proto, port)
            );

            CREATE INDEX IF NOT EXISTS idx_ip_bypass ON ip_modifiers(bypass_found);
            CREATE INDEX IF NOT EXISTS idx_ip_hits ON ip_modifiers(hits DESC);
            CREATE INDEX IF NOT EXISTS idx_domain_bypass ON domain_modifiers(bypass_found);
            CREATE INDEX IF NOT EXISTS idx_domain_hits ON domain_modifiers(hits DESC);
            ",
        )?;
        Ok(())
    }

    /// Будет в следующем промте.
    pub fn sync_to_hdd(&self, _hdd_path: &str) -> Result<()> {
        Ok(())
    }
   /// Имена всех таблиц в БД (для тестов схемы).
    pub fn table_names(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
        let rows = stmt.query_map(params![], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn load_from(&self, hdd_path: &str) -> Result<()> {
        let src = Connection::open(hdd_path)?;
        let conn = self.conn.lock().unwrap();
        for table in ["ip_modifiers", "domain_modifiers"] {
            let mut stmt = src.prepare(&format!(
                "SELECT key, args, bypass_found, hits, updated_at FROM {0}",
                table
            ))?;
            let rows = stmt.query_map(params![], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)?,
                ))
            })?;
            for row in rows {
                let (key, args, bypass_found, hits, updated_at) = row?;
                conn.execute(
                    &format!(
                        "INSERT OR REPLACE INTO {0} (key, args, bypass_found, hits, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                        table
                    ),
                    params![key, args, bypass_found, hits, updated_at],
                )?;
            }
        }
        let mut stmt = src.prepare("SELECT proto, port, role, updated_at FROM ports")?;
        let rows = stmt.query_map(params![], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        for row in rows {
            let (proto, port, role, updated_at) = row?;
            conn.execute(
                "INSERT OR REPLACE INTO ports (proto, port, role, updated_at) VALUES (?1, ?2, ?3, ?4)",
                params![proto, port, role, updated_at],
            )?;
        }
        Ok(())
    }

    pub fn insert_ip_modifier(&self, key: &str, args_json: &str, bypass_found: bool, hits: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO ip_modifiers (key, args, bypass_found, hits, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![key, args_json, bypass_found as i64, hits, now()],
        )?;
        Ok(())
    }

    pub fn get_ip_modifier(&self, key: &str) -> Result<Option<(String, String, bool, i64, i64)>> {
        let conn = self.conn.lock().unwrap();
        let row = conn.query_row(
            "SELECT args, bypass_found, hits, updated_at FROM ip_modifiers WHERE key = ?1",
            params![key],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?)),
        )?;
        let (args, bypass_found, hits, updated_at) = row;
        Ok(Some((key.to_string(), args, bypass_found != 0, hits, updated_at)))
    }

    pub fn insert_domain_modifier(&self, key: &str, args_json: &str, bypass_found: bool, hits: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO domain_modifiers (key, args, bypass_found, hits, updated_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![key, args_json, bypass_found as i64, hits, now()],
        )?;
        Ok(())
    }

    pub fn get_domain_modifier(&self, key: &str) -> Result<Option<(String, String, bool, i64, i64)>> {
        let conn = self.conn.lock().unwrap();
        let row = conn.query_row(
            "SELECT args, bypass_found, hits, updated_at FROM domain_modifiers WHERE key = ?1",
            params![key],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, i64>(3)?)),
        )?;
        let (args, bypass_found, hits, updated_at) = row;
        Ok(Some((key.to_string(), args, bypass_found != 0, hits, updated_at)))
    }

    pub fn count_domain_modifiers(&self) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let c: i64 = conn.query_row("SELECT COUNT(*) FROM domain_modifiers", [], |r| r.get(0))?;
        Ok(c)
    }

    pub fn insert_port(&self, proto: &str, port: i64, role: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO ports (proto, port, role, updated_at) VALUES (?1, ?2, ?3, ?4)",
            params![proto, port, role, now()],
        )?;
        Ok(())
    }

    pub fn get_port(&self, proto: &str, port: i64) -> Result<Option<(String, i64)>> {
        let conn = self.conn.lock().unwrap();
        let row = conn.query_row(
            "SELECT role, updated_at FROM ports WHERE proto = ?1 AND port = ?2",
            params![proto, port],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
        )?;
        Ok(Some(row))
    }

    pub fn count_ports(&self) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let c: i64 = conn.query_row("SELECT COUNT(*) FROM ports", [], |r| r.get(0))?;
        Ok(c)
    }
   pub fn count_ip_modifiers(&self) -> Result<i64> {
        let conn = self.conn.lock().unwrap();
        let c: i64 = conn.query_row("SELECT COUNT(*) FROM ip_modifiers", [], |r| r.get(0))?;
        Ok(c)
    }
}