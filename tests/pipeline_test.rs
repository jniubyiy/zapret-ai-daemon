//! Интеграционный тест полного конвейера анализа трафика:
//! сырой пакет -> диссекция библиотеками zapret2 -> событие ->
//! оператор 1 (группы источников) + оператор 2 (списки уровней блокировки) -> БД.
//! Проверяет, что трафик умно анализируется и собирался по двум спискам.

use zapret_ai_daemon::db::Database;
use zapret_ai_daemon::models::{BlockLevel, TargetType, TrafficEvent};
use zapret_ai_daemon::operators::classifier::Classifier;
use zapret_ai_daemon::operators::collector::Collector;
use zapret_ai_daemon::zapret;

/// Собирание сырого Ethernet+IPv4+L4 пакета из заголовков и пейлоада.
fn raw_pkt(l4_proto: u8, l4: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0xffu8; 6]);
    pkt.extend_from_slice(&[0xaa; 6]);
    pkt.extend_from_slice(&[0x08, 0x00]);
    let total = (20 + l4.len() + payload.len()) as u16;
    let mut l3 = Vec::new();
    l3.push(0x45);
    l3.push(0x00);
    l3.extend_from_slice(&total.to_be_bytes());
    l3.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x40, l4_proto, 0x00, 0x00]);
    l3.extend_from_slice(&[198, 51, 100, 1]);
    l3.extend_from_slice(&[203, 0, 113, 44]);
    pkt.append(&mut l3);
    pkt.extend_from_slice(l4);
    pkt.extend_from_slice(payload);
    pkt
}

fn tcp_l4(dport: u16) -> Vec<u8> {
    let mut l4 = Vec::new();
    l4.extend_from_slice(&[0x12, 0x34]);
    l4.extend_from_slice(&(dport.to_be_bytes()));
    l4.extend_from_slice(&[0x00; 8]);
    l4.push(0x50);
    l4.push(0x18);
    l4.extend_from_slice(&[0xff, 0xff, 0x00, 0x00, 0x00, 0x00]);
    l4
}

fn udp_l4(dport: u16) -> Vec<u8> {
    let mut l4 = Vec::new();
    l4.extend_from_slice(&[0x12, 0x34]);
    l4.extend_from_slice(&(dport.to_be_bytes()));
    let ulen = 8u16;
    l4.extend_from_slice(&ulen.to_be_bytes());
    l4.extend_from_slice(&[0x00, 0x00]);
    l4
}

/// TLS ClientHello с SNI домена.
fn tls_hello(host: &str) -> Vec<u8> {
    let sni = host.as_bytes();
    let mut hs = Vec::new();
    hs.push(0x01);
    hs.extend_from_slice(&[0x00, 0x00, 0x00]);
    hs.extend_from_slice(&[0x03, 0x03]);
    hs.extend_from_slice(&[0x00; 32]);
    hs.push(0x00);
    hs.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
    hs.push(0x01);
    hs.push(0x00);
    let ext_len = 4 + (sni.len() + 5);
    hs.push((ext_len >> 8) as u8);
    hs.push((ext_len & 0xff) as u8);
    hs.extend_from_slice(&[0x00, 0x00]);
    let sni_block = sni.len() + 5;
    hs.push((sni_block >> 8) as u8);
    hs.push((sni_block & 0xff) as u8);
    let nll = (sni.len() + 3) as u16;
    hs.push((nll >> 8) as u8);
    hs.push((nll & 0xff) as u8);
    hs.push(0x00);
    hs.push((sni.len() >> 8) as u8);
    hs.push((sni.len() & 0xff) as u8);
    hs.extend_from_slice(sni);
    let body = hs.len() - 4;
    hs[1] = (body >> 16) as u8;
    hs[2] = (body >> 8) as u8;
    hs[3] = (body & 0xff) as u8;
    let mut rec = Vec::new();
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.push((hs.len() >> 8) as u8);
    rec.push((hs.len() & 0xff) as u8);
    rec.append(&mut hs);
    rec
}

/// Простой DNS-запрос к домену.
fn dns_query(host: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in host.split('.') {
        p.push(label.len() as u8);
        p.extend_from_slice(label.as_bytes());
    }
    p.push(0x00);
    p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    p
}

/// Простой HTTP-запрос с заголовком Host.
fn http_req(host: &str) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice("GET / HTTP/1.1\r\n".as_bytes());
    p.extend_from_slice("Host: ".as_bytes());
    p.extend_from_slice(host.as_bytes());
    p.extend_from_slice("\r\nConnection: close\r\n\r\n".as_bytes());
    p
}

/// Конвертация диссекта либы в событие так же, как это делает сниффер.
fn event_from(d: &zapret::ZapretDissect) -> TrafficEvent {
    TrafficEvent {
        target: d
            .host
            .clone()
            .unwrap_or_else(|| {
                d.dst_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "неопознанная-цель".to_string())
            }),
        target_type: if d.host.is_some() {
            TargetType::Domain
        } else {
            TargetType::Ip
        },
        dst_port: d.dst_port.unwrap_or(0),
        protocol: d.proto_name.clone(),
        l7proto: d.l7proto.clone(),
        l7payload: d.l7payload.clone(),
        is_anomaly: false,
        anomaly_reason: None,
        dpi_redirect: d.dpi_redirect,
    }
}

#[test]
fn pipeline_fills_both_lists() {
    zapret::init();

    let db_path = std::env::temp_dir().join(format!("pipeline_test_{}_{}.db", std::process::id(), "pipeline_fills_both_lists"));
    let _ = std::fs::remove_file(&db_path);
    let db = Database::new(&db_path.to_str().unwrap()).expect("БД должна открыватся");
    let mut collector = Collector::new();
    let classifier = Classifier::new();

    // Три реальных по сифмой структуре пакета, диссектированных либой:
    // TLS ClientHello к discord.com, DNS-запрос к vk.com, HTTP-запрос к example.com.
    let pkts = vec![
        raw_pkt(6, &tcp_l4(443), &tls_hello("discord.com")),
        raw_pkt(17, &udp_l4(53), &dns_query("vk.com")),
        raw_pkt(6, &tcp_l4(80), &http_req("example.com")),
    ];

    for pkt in &pkts {
        let d = zapret::dissect_packet(pkt).expect("пакет должен диссектироватся либой");
        let event = event_from(&d);
        // Умный анализ: либа должна распознать L7; домен извлекается для TLS/HTTP
        assert!(!event.l7proto.is_empty(), "L7 должен быть опознан либой");
        if event.l7proto == "tls" || event.l7proto == "http" {
            assert!(event.target_type == TargetType::Domain, "домен должен быть извлечён либой");
        }

        // Оператор 1 + персистентизация групп
        collector.observe(&event);
        let (source, kind) =
            zapret_ai_daemon::operators::collector::SourceResolver::resolve(&event.target, &event.target_type);
        if let Ok(group_id) = db.upsert_source_group(&source, kind) {
            let _ = db.add_target_to_group(group_id, &event.target, event.target_type.clone());
        }

        // Оператор 2 + персистентизация списков уровней
        if let Some(assignment) = classifier.classify(&event) {
            let _ = db.assign_target(&assignment);
        }
    }

    // Списк 1: группы источников с целями
    assert!(collector.group_count() >= 2, "оператор 1 должен собрать группы источников");
    let groups = collector.groups();
    let discord = groups
        .into_iter()
        .find(|g| g.source == "discord-app")
        .expect("группа discord-app должна быть");
    assert!(discord.members.contains(&"discord.com".to_string()));

    // Списк 2: списки уровней блокировки в БД с целями
    let clean = db.get_targets_by_level(BlockLevel::Clean).expect("списк clean");
    assert!(clean.contains(&"discord.com".to_string()), "цель должна быть в списке clean");
    assert!(clean.contains(&"example.com".to_string()), "HTTP-цель должна быть в списке clean");
    assert!(db.list_level_count().unwrap() >= 1, "хотя бы один списк уровней непустой");
}