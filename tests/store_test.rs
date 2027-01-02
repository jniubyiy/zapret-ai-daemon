use zapret_ai_daemon::store::Store;

#[test]
fn open_ram_creates_schema() {
    let store = Store::open_ram().unwrap();
    let names = store.table_names().unwrap();
    for t in ["ip_modifiers", "domain_modifiers", "ports", "source_groups", "group_members", "block_lists", "list_members"] {
        assert!(names.contains(&t.to_string()), "нет таблицы {}", t);
    }
}

#[test]
fn insert_and_get_ip_modifier() {
    let store = Store::open_ram().unwrap();
    store.insert_ip_modifier("1.2.3.4", "[\"drop\"]", true, 7).unwrap();
    let row = store.get_ip_modifier("1.2.3.4").unwrap().unwrap();
    assert_eq!(row.1, "[\"drop\"]");
    assert!(row.2);
    assert_eq!(row.3, 7);
    assert_eq!(store.count_ip_modifiers().unwrap(), 1);
}

#[test]
fn insert_and_get_domain_modifier() {
    let store = Store::open_ram().unwrap();
    store.insert_domain_modifier("example.com", "[\"ip_ttl=55\"]", false, 3).unwrap();
    let row = store.get_domain_modifier("example.com").unwrap().unwrap();
    assert_eq!(row.1, "[\"ip_ttl=55\"]");
    assert!(!row.2);
    assert_eq!(row.3, 3);
    assert_eq!(store.count_domain_modifiers().unwrap(), 1);
}

#[test]
fn insert_and_get_port() {
    let store = Store::open_ram().unwrap();
    store.insert_port("tcp", 443, "https").unwrap();
    let row = store.get_port("tcp", 443).unwrap().unwrap();
    assert_eq!(row.0, "https");
    assert!(row.1 > 0);
    assert_eq!(store.count_ports().unwrap(), 1);
}

#[test]
fn load_from_hdd_loads_data() {
    let dir = std::env::temp_dir();
    let path = format!("{0}/hdd.db", dir.to_string_lossy());
    {
        let hdd = Store::open_hdd(&path).unwrap();
        hdd.insert_ip_modifier("9.9.9.9", "[\"drop\"]", true, 2).unwrap();
        hdd.insert_port("udp", 53, "dns").unwrap();
    }
    let ram = Store::open_ram_with_hdd(&path).unwrap();
    assert_eq!(ram.count_ip_modifiers().unwrap(), 1);
    assert!(ram.get_ip_modifier("9.9.9.9").unwrap().is_some());
    assert_eq!(ram.count_ports().unwrap(), 1);
}

#[test]
fn load_from_missing_hdd_is_empty() {
    let dir = std::env::temp_dir();
    let path = format!("{0}/nope.db", dir.to_string_lossy());
    let ram = Store::open_ram_with_hdd(&path).unwrap();
    assert_eq!(ram.count_ip_modifiers().unwrap(), 0);
    assert_eq!(ram.count_domain_modifiers().unwrap(), 0);
    assert_eq!(ram.count_ports().unwrap(), 0);
}

#[test]
fn args_json_roundtrip() {
    let store = Store::open_ram().unwrap();
    let json = "[\"ip_ttl=55\",\"drop\"]";
    store.insert_ip_modifier("8.8.8.8", json, false, 1).unwrap();
    let row = store.get_ip_modifier("8.8.8.8").unwrap().unwrap();
    assert_eq!(row.1, json);
}

#[test]
fn updated_at_is_set() {
    let store = Store::open_ram().unwrap();
    store.insert_domain_modifier("a.io", "[]", false, 0).unwrap();
    let row = store.get_domain_modifier("a.io").unwrap().unwrap();
    assert!(row.4 > 0);
}