use std::sync::Arc;
use std::time::Duration;
use zapret_ai_daemon::store::{Store, SYNC_INTERVAL};

fn temp_path(name: &str) -> String {
    let dir = std::env::temp_dir();
    format!("{0}/{1}.db", dir.to_string_lossy(), name)
}

fn count(hdd_path: &str, table: &str) -> i64 {
    let conn = rusqlite::Connection::open(hdd_path).unwrap();
    conn.query_row(&format!("SELECT COUNT(*) FROM {0}", table), [], |r| r.get(0)).unwrap()
}

#[test]
fn sync_interval_is_300s() {
    assert_eq!(SYNC_INTERVAL.as_secs(), 300);
}

#[test]
fn sync_to_hdd_inserts_new() {
    let path = temp_path("sync_inserts");
    let ram = Store::open_ram().unwrap();
    ram.insert_ip_modifier("1.2.3.4", "[\"drop\"]", true, 7).unwrap();
    ram.insert_domain_modifier("example.com", "[]", false, 3).unwrap();
    ram.insert_port("tcp", 443, "https").unwrap();
    ram.sync_to_hdd(&path).unwrap();
    let hdd = Store::open_hdd(&path).unwrap();
    assert!(hdd.get_ip_modifier("1.2.3.4").unwrap().is_some());
    assert!(hdd.get_domain_modifier("example.com").unwrap().is_some());
    assert!(hdd.get_port("tcp", 443).unwrap().is_some());
    std::fs::remove_file(&path).ok();
}

#[test]
fn sync_to_hdd_updates_existing() {
    let path = temp_path("sync_updates");
    let ram = Store::open_ram().unwrap();
    ram.insert_ip_modifier("5.5.5.5", "[]", false, 1).unwrap();
    ram.sync_to_hdd(&path).unwrap();
    ram.update_ip_modifier("5.5.5.5", true, 9).unwrap();
    ram.sync_to_hdd(&path).unwrap();
    let hdd = Store::open_hdd(&path).unwrap();
    let row = hdd.get_ip_modifier("5.5.5.5").unwrap().unwrap();
    assert!(row.2);
    assert_eq!(row.3, 9);
    std::fs::remove_file(&path).ok();
}

#[test]
fn sync_to_hdd_deletes_missing() {
    let path = temp_path("sync_deletes");
    let ram = Store::open_ram().unwrap();
    ram.insert_ip_modifier("6.6.6.6", "[]", false, 1).unwrap();
    ram.insert_domain_modifier("gone.io", "[]", false, 1).unwrap();
    ram.insert_port("udp", 53, "dns").unwrap();
    ram.sync_to_hdd(&path).unwrap();
    ram.delete_ip_modifier("6.6.6.6").unwrap();
    ram.delete_domain_modifier("gone.io").unwrap();
    ram.delete_port("udp", 53).unwrap();
    ram.sync_to_hdd(&path).unwrap();
    let hdd = Store::open_hdd(&path).unwrap();
    assert!(hdd.get_ip_modifier("6.6.6.6").unwrap().is_none());
    assert!(hdd.get_domain_modifier("gone.io").unwrap().is_none());
    assert!(hdd.get_port("udp", 53).unwrap().is_none());
    std::fs::remove_file(&path).ok();
}

#[test]
fn sync_to_hdd_empty_ram_clears_hdd() {
    let path = temp_path("sync_empty");
    let ram = Store::open_ram().unwrap();
    ram.insert_ip_modifier("7.7.7.7", "[]", false, 1).unwrap();
    ram.insert_port("tcp", 80, "http").unwrap();
    ram.sync_to_hdd(&path).unwrap();
    assert!(count(&path, "ip_modifiers") > 0);
    let empty = Store::open_ram().unwrap();
    empty.sync_to_hdd(&path).unwrap();
    for t in ["ip_modifiers", "domain_modifiers", "ports", "source_groups", "group_members", "block_lists", "list_members"] {
        assert_eq!(count(&path, t), 0, "таблица {} не пуста", t);
    }
    std::fs::remove_file(&path).ok();
}

#[test]
fn sync_to_hdd_idempotent() {
    let path = temp_path("sync_idem");
    let ram = Store::open_ram().unwrap();
    ram.insert_ip_modifier("8.8.8.8", "[]", false, 2).unwrap();
    ram.insert_domain_modifier("a.io", "[]", true, 1).unwrap();
    ram.insert_port("tcp", 443, "https").unwrap();
    ram.sync_to_hdd(&path).unwrap();
    let first = (
        count(&path, "ip_modifiers"),
        count(&path, "domain_modifiers"),
        count(&path, "ports"),
    );
    ram.sync_to_hdd(&path).unwrap();
    let second = (
        count(&path, "ip_modifiers"),
        count(&path, "domain_modifiers"),
        count(&path, "ports"),
    );
    assert_eq!(first.0, second.0);
    assert_eq!(first.1, second.1);
    assert_eq!(first.2, second.2);
    std::fs::remove_file(&path).ok();
}
#[test]
fn sync_to_hdd_analytics_tables() {
    let path = temp_path("sync_analytics");
    let ram = Store::open_ram().unwrap();
    {
        let rc = ram.raw_conn(); let conn = rc.lock().unwrap();
        conn.execute("INSERT INTO source_groups (id, name, kind) VALUES (1, 'g1', 'app')", []).unwrap();
        conn.execute("INSERT INTO group_members (id, group_id, target, target_type) VALUES (10, 1, 'a.discord.com', 'domain')", []).unwrap();
        conn.execute("INSERT INTO block_lists (id, level) VALUES (2, 'hard')", []).unwrap();
        conn.execute("INSERT INTO list_members (id, list_id, target, source, reason) VALUES (20, 2, 'b.io', 's', 'r')", []).unwrap();
    }
    ram.sync_to_hdd(&path).unwrap();
    let hdd = Store::open_hdd(&path).unwrap();
    let hc = hdd.raw_conn(); let conn = hc.lock().unwrap();
    let gid: i64 = conn.query_row("SELECT id FROM source_groups WHERE name = 'g1'", [], |r| r.get(0)).unwrap();
    assert_eq!(gid, 1);
    let gm: i64 = conn.query_row("SELECT COUNT(*) FROM group_members WHERE group_id = 1 AND target = 'a.discord.com'", [], |r| r.get(0)).unwrap();
    assert_eq!(gm, 1);
    let lid: i64 = conn.query_row("SELECT id FROM block_lists WHERE level = 'hard'", [], |r| r.get(0)).unwrap();
    assert_eq!(lid, 2);
    let lm: i64 = conn.query_row("SELECT COUNT(*) FROM list_members WHERE list_id = 2 AND target = 'b.io'", [], |r| r.get(0)).unwrap();
    assert_eq!(lm, 1);
    std::fs::remove_file(&path).ok();
}

#[tokio::test]
async fn sync_loop_every_writes() {
    let path = temp_path("sync_loop");
    let ram = Arc::new(Store::open_ram().unwrap());
    ram.insert_ip_modifier("9.9.9.9", "[]", false, 1).unwrap();
    let h = tokio::spawn(Store::sync_loop_every(ram.clone(), path.clone(), Duration::from_secs(1)));
    let mut waited = 0;
    while !std::path::Path::new(&path).exists() && waited < 100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += 1;
    }
    assert!(std::path::Path::new(&path).exists());
    let hdd = Store::open_hdd(&path).unwrap();
    assert!(hdd.get_ip_modifier("9.9.9.9").unwrap().is_some());
    h.abort();
    std::fs::remove_file(&path).ok();
}

#[test]
fn sync_to_hdd_bad_path_is_err() {
    let ram = Store::open_ram().unwrap();
    let res = ram.sync_to_hdd("/nonexistent/dir/x.db");
    assert!(res.is_err());
}
