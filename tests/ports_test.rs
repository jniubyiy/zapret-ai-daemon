use std::fs;
use zapret_ai_daemon::ports::{
    PortMonitor, PortProto, PortRegistry, PortRole, SAVE_INTERVAL_SECS,
};

/// Временный файл списков портов для теста.
fn temp_path(name: &str) -> String {
    format!(
        "{}{}zapret-ai-ports-{}-{}.list",
        std::env::temp_dir().display(),
        std::path::MAIN_SEPARATOR,
        name,
        std::process::id()
    )
}

#[test]
fn роли_основной_и_вторичный_порты() {
    let path = temp_path("roles");
    fs::write(
        &path,
        "# тест\n tcp 8080 - main\n tcp 22 - -\n udp 53 - -\n",
    )
    .unwrap();

    let mut reg = PortRegistry::new(&path);
    reg.load().unwrap();

    // Задействованные порты подхвачены из списков.
    let in_use = reg.in_use_ports();
    assert!(in_use.contains(&(PortProto::Tcp, 8080)));
    assert!(in_use.contains(&(PortProto::Tcp, 22)));
    assert!(in_use.contains(&(PortProto::Udp, 53)));

    // Текущий задействованный порт помечен как основной.
    assert_eq!(reg.main_port(), Some((PortProto::Tcp, 8080)));

    // Свободный порт помечается как вторичный и не совпадает с занятыми.
    let free = reg.free_port().unwrap();
    assert!(free >= 1024);
    assert!(!in_use.contains(&(PortProto::Tcp, free)));
    assert!(reg.mark_secondary(free));
    assert_eq!(reg.secondary_port(), Some(free));

    // Автоскан не переставляет уже проставленные роли.
    reg.ensure_roles();
    assert_eq!(reg.main_port(), Some((PortProto::Tcp, 8080)));
    assert_eq!(reg.secondary_port(), Some(free));

    // Роль сериализуется и читается обратно со второго диска.
    reg.save().unwrap();
    let mut reg2 = PortRegistry::new(&path);
    reg2.load().unwrap();
    assert_eq!(reg2.main_port(), Some((PortProto::Tcp, 8080)));
    assert_eq!(reg2.secondary_port(), Some(free));
    assert_eq!(
        reg2.entries_role(PortProto::Tcp, 8080),
        Some(PortRole::Main)
    );

    let _ = fs::remove_file(&path);
}

#[test]
fn основной_порт_не_ставится_на_свободный() {
    let path = temp_path("main-only");
    fs::write(&path, "tcp 443 - -\n").unwrap();
    let mut reg = PortRegistry::new(&path);
    reg.load().unwrap();

    // Свободного порта нет в реестре — пометка основного невозможна.
    assert!(!reg.mark_main(PortProto::Tcp, 9999));
    assert!(reg.mark_main(PortProto::Tcp, 443));
    // Повторная пометка другого порта снимает роль с предыдущего.
    assert_eq!(reg.main_port(), Some((PortProto::Tcp, 443)));

    let _ = fs::remove_file(&path);
}

#[test]
fn ram_хранение_и_автосохранение_на_второй_диск() {
    // Период автосохранения ровно 5 минут.
    assert_eq!(SAVE_INTERVAL_SECS, 300);

    let path = temp_path("autosave");
    let monitor = PortMonitor::new(&path);

    // Списки держатся в RAM и доступны синхронно извне фоновых задач.
    monitor.with(|r| r.mark_secondary(8443));
    assert_eq!(monitor.len(), 1);
    assert_eq!(monitor.path(), path);

    // Сохранение на второй диск и чтение обратно новым реестром.
    monitor.save_now().unwrap();
    let mut reg2 = PortRegistry::new(&path);
    reg2.load().unwrap();
    assert_eq!(reg2.secondary_port(), Some(8443));
    assert_eq!(reg2.entries_role(PortProto::Tcp, 8443), Some(PortRole::Secondary));

    let _ = fs::remove_file(&path);
}