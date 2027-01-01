use std::fs;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;
use zapret_ai_daemon::lists::{
    DomainModifierList, IpModifierList, PacketModifier, TrafficModifier,
};
use zapret_ai_daemon::modification::{ModifierEngine, SAVE_INTERVAL};

/// Временный файл списков воздествия для теста.
fn temp_path(name: &str) -> String {
    format!(
        "{}{}zapret-ai-save-loop-{}-{}.list",
        std::env::temp_dir().display(),
        std::path::MAIN_SEPARATOR,
        name,
        std::process::id()
    )
}

#[tokio::test]
async fn save_loop_сохраняет_списки_воздествия_по_таймеру() {
    // Перыод автосохранения по умолчанию — ровно 5 минут, как у реестра портов.
    assert_eq!(SAVE_INTERVAL.as_secs(), 300);

    let ip_path = temp_path("ip");
    let dom_path = temp_path("dom");

    let mut ips = IpModifierList::new();
    ips.add(
        Ipv4Addr::new(192, 0, 2, 7),
        vec![TrafficModifier::Drop],
        vec![PacketModifier::IpTtl(55)],
    );
    let mut doms = DomainModifierList::new();
    doms.add(
        "example.com",
        vec![],
        vec![PacketModifier::HttpCase { domcase: true, host_spell: None }],
    );

    let engine = Arc::new(ModifierEngine::new(ips, doms));
    let e = engine.clone();
    // Цикл с малым перыодом (не 300 сек), чтобы тест не спал на реальном времени.
    let ip_owned = ip_path.clone();
    let dom_owned = dom_path.clone();
    tokio::spawn(async move {
        e.save_loop_every(Duration::from_secs(1), &ip_owned, &dom_owned).await;
    });

    // До первого тика файлов ещё нет.
    assert!(fs::read_to_string(&ip_path).is_err());
    assert!(fs::read_to_string(&dom_path).is_err());

    // Ждём первого тика таймера (максимум 10 сек, реально — ~1 сек).
    let mut waited = 0;
    while fs::read_to_string(&ip_path).is_err() && waited < 100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        waited += 1;
    }
    assert!(!fs::read_to_string(&ip_path).is_err());

    // Оба файла появились и содержат записи списков.
    let ip_text = fs::read_to_string(&ip_path).unwrap();
    let dom_text = fs::read_to_string(&dom_path).unwrap();
    assert!(ip_text.contains("192.0.2.7"));
    assert!(ip_text.contains("drop"));
    assert!(dom_text.contains("example.com"));
    assert!(dom_text.contains("http_domcase"));

    // Временных файлов после атомарной записи не осталось.
    assert!(fs::read_to_string(&format!("{}.tmp", ip_path)).is_err());
    assert!(fs::read_to_string(&format!("{}.tmp", dom_path)).is_err());

    let _ = fs::remove_file(&ip_path);
    let _ = fs::remove_file(&dom_path);
}