//! Тесты слоя БД SQLite.

use serial_test::serial;
use zapret_ai_daemon::db::Database;
use zapret_ai_daemon::models::{BlockLevel, ListAssignment, SourceKind, TargetType};

fn temp_db(name: &str) -> Database {
    let path = std::env::temp_dir().join(format!("traffic_test_{}_{}.db", std::process::id(), name));
    let _ = std::fs::remove_file(&path);
    Database::new(&path.to_str().unwrap()).unwrap()
}

#[test]
#[serial]
fn source_group_persist() {
    let db = temp_db("source_group_persist");
    let gid = db.upsert_source_group("discord-app", SourceKind::App).unwrap();
    db.add_target_to_group(gid, "a.discord.com", TargetType::Domain).unwrap();
    db.add_target_to_group(gid, "a.discord.com", TargetType::Domain).unwrap(); // дубль игнорируется

    let conn = rusqlite::Connection::open(db.path()).unwrap();
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM group_members", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
#[serial]
fn list_assignment_replaces_level() {
    let db = temp_db("list_assignment_replaces_level");
    db.assign_target(&ListAssignment {
        target: "x.com".to_string(),
        source: "example.com".to_string(),
        kind: SourceKind::Unknown,
        level: BlockLevel::Reset,
        reason: "rst".to_string(),
    })
    .unwrap();
    db.assign_target(&ListAssignment {
        target: "x.com".to_string(),
        source: "example.com".to_string(),
        kind: SourceKind::Unknown,
        level: BlockLevel::Throttle,
        reason: "тормоз".to_string(),
    })
    .unwrap();

    assert_eq!(db.get_targets_by_level(BlockLevel::Reset).unwrap().len(), 0);
    assert_eq!(db.get_targets_by_level(BlockLevel::Throttle).unwrap(), vec!["x.com"]);
}
