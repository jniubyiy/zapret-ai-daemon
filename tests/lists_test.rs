use std::net::Ipv4Addr;
use zapret_ai_daemon::lists::{
    DomainModifierList, IpIdPolicy, IpModifierList, MODIFICATION_IMPLEMENTED, PacketModifier,
    TrafficDir, TrafficModifier,
};

/// Явная пометка: модификация трафика не реализована — списки декларативны.
#[test]
fn модификация_явно_не_реализована() {
    assert!(!MODIFICATION_IMPLEMENTED);
}

#[test]
fn ip_списк_хранит_цель_и_аргументы() {
    let mut list = IpModifierList::new();
    let ip = Ipv4Addr::from([198, 51, 100, 7]);

    list.add(
        ip,
        vec![TrafficModifier::Dir(TrafficDir::Out), TrafficModifier::Repeats(2)],
        vec![PacketModifier::IpTtl(55), PacketModifier::TcpSeq(10)],
    );

    assert_eq!(list.len(), 1);
    let entry = list.get(&ip).unwrap();
    assert_eq!(entry.traffic.len(), 2);
    assert_eq!(entry.packets.len(), 2);
    assert_eq!(entry.traffic[0].as_str(), "dir=out".to_string());
    assert_eq!(entry.packets[0].as_str(), "ip_ttl=55".to_string());
}

#[test]
fn ip_списк_заменяет_дубль() {
    let mut list = IpModifierList::new();
    let ip = Ipv4Addr::from([10, 0, 0, 1]);

    list.add(ip, vec![TrafficModifier::Drop], vec![]);
    list.add(ip, vec![TrafficModifier::KeepSum, TrafficModifier::BadSum], vec![]);

    // Дубль не добовился, запись заменена.
    assert_eq!(list.len(), 1);
    let entry = list.get(&ip).unwrap();
    assert_eq!(entry.traffic[0].as_str(), "keepsum".to_string());
}

#[test]
fn домен_списк_нормализует_и_хранит() {
    let mut list = DomainModifierList::new();

    assert!(list.add(" VK.Com ", vec![TrafficModifier::Delay(150)], vec![PacketModifier::Wsize { wsie: 64, scale: None }]));
    // Пустой домен игнорируется.
    assert!(!list.add("   ", vec![], vec![]));

    assert_eq!(list.len(), 1);
    let entry = list.get("vk.com").unwrap();
    assert_eq!(entry.domain, "vk.com".to_string());
    assert_eq!(entry.traffic[0].as_str(), "delay=150".to_string());
}

#[test]
fn домен_списк_заменяет_дубль_и_удаляет() {
    let mut list = DomainModifierList::new();

    list.add("example.org", vec![TrafficModifier::Drop], vec![]);
    list.add("EXAMPLE.ORG.", vec![TrafficModifier::Rst { rstack: true }], vec![]);

    // Нормализация схлодила оба имени в одну запись — дубля нет.
    assert_eq!(list.len(), 1);
    assert_eq!(list.get("example.org").unwrap().traffic[0].as_str(), "rst:rstack".to_string());

    assert!(list.remove("Example.Org"));
    assert_eq!(list.len(), 0);
    assert!(!list.remove("example.org"));
}

#[test]
fn аргументы_маппятся_в_строк_zapret2() {
    // Имена аргументов совпадают с реестром методов воздествия zapret2.
    let tm = TrafficModifier::Payload(vec!["tls_client_hello".to_string(), "http_req".to_string()]);
    assert_eq!(tm.as_str(), "payload=tls_client_hello,http_req".to_string());

    let pm = PacketModifier::IpId { policy: IpIdPolicy::Rnd, conn: true };
    assert_eq!(pm.as_str(), "ip_id=rnd:ip_id_conn".to_string());

    let pm = PacketModifier::TlsMod { rnd: true, rnsni: false, sni: Some("example.com".to_string()), dupsid: false, padencap: true };
    assert_eq!(pm.as_str(), "tls_mod=rnd,sni=example.com,padencap".to_string());
}

/// Временный файл снапшота для теста диск-хранения.
fn temp_list_path(name: &str) -> String {
    format!(
        "{}{}zapret-ai-lists-{}-{}.list",
        std::env::temp_dir().display(),
        std::path::MAIN_SEPARATOR,
        name,
        std::process::id()
    )
}

#[test]
fn ip_списк_сохраняется_и_загружается_с_диска() {
    let path = temp_list_path("ip");
    let mut list = IpModifierList::new();
    let ip = Ipv4Addr::from([203, 0, 113, 9]);
    list.add(
        ip,
        vec![TrafficModifier::Dir(TrafficDir::Out), TrafficModifier::Rst { rstack: true }],
        vec![
            PacketModifier::IpTtl(64),
            PacketModifier::TcpFlagsUnset(vec!["syn".to_string()]),
            PacketModifier::FakeBlob { blob: "tls_google".to_string(), optional: true },
        ],
    );
    list.save_to(&path).unwrap();

    let mut back = IpModifierList::new();
    back.load_from(&path).unwrap();
    assert_eq!(back.len(), 1);
    let e = back.get(&ip).unwrap();
    assert_eq!(e.traffic.len(), 2);
    assert_eq!(e.packets.len(), 3);
    assert_eq!(e.traffic[1].as_str(), "rst:rstack".to_string());
    assert_eq!(e.packets[2].as_str(), "fake:blob=tls_google:optional".to_string());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn домен_списк_сохраняется_и_загружается_с_диска() {
    let path = temp_list_path("domain");
    let mut list = DomainModifierList::new();
    list.add(
        "Example.ORG",
        vec![TrafficModifier::Payload(vec!["http_req".to_string()])],
        vec![PacketModifier::Wsize { wsie: 128, scale: Some(4) }],
    );
    list.save_to(&path).unwrap();

    let mut back = DomainModifierList::new();
    back.load_from(&path).unwrap();
    assert_eq!(back.len(), 1);
    let e = back.get("example.org").unwrap();
    assert_eq!(e.traffic[0].as_str(), "payload=http_req".to_string());
    assert_eq!(e.packets[0].as_str(), "wsize=128:scale=4".to_string());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn загрузка_без_файла_даёт_пустой_списк() {
    let mut list = IpModifierList::new();
    // Файла нет — не ошибка, списк остаётся пустым.
    list.load_from(&temp_list_path("missing")).unwrap();
    assert_eq!(list.len(), 0);
}