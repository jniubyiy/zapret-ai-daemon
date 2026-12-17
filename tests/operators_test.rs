//! Тесты операторов анализа трафика.

use zapret_ai_daemon::models::{BlockLevel, TargetType, TrafficEvent};
use zapret_ai_daemon::operators::classifier::Classifier;
use zapret_ai_daemon::operators::collector::{Collector, SourceResolver};

fn event(target: &str, ttype: TargetType, anomaly: bool, reason: Option<&str>) -> TrafficEvent {
    TrafficEvent {
        target: target.to_string(),
        target_type: ttype,
        dst_port: 443,
        protocol: "tcp".to_string(),
        is_anomaly: anomaly,
        anomaly_reason: reason.map(|r| r.to_string()),
    }
}

#[test]
fn resolver_groups_by_source() {
    let (src, kind) = SourceResolver::resolve("www.discord.com", &TargetType::Domain);
    assert_eq!(src, "discord-app");
    assert_eq!(kind.as_str(), "app");

    let (src, _) = SourceResolver::resolve("cdn.cloudflare.net", &TargetType::Domain);
    assert_eq!(src, "cloudflare-net");

    let (src, kind) = SourceResolver::resolve("198.51.100.7", &TargetType::Ip);
    assert_eq!(src, "net-198.51.100");
    assert_eq!(kind.as_str(), "asn");

    let (_, kind) = SourceResolver::resolve("gосуслуга.рф", &TargetType::Domain);
    assert_eq!(kind.as_str(), "national");
}

#[test]
fn collector_aggregates_groups() {
    let mut c = Collector::new();
    c.observe(&event("a.discord.com", TargetType::Domain, false, None));
    c.observe(&event("b.discord.com", TargetType::Domain, true, Some("таймаут")));
    c.observe(&event("1.2.3.4", TargetType::Ip, true, Some("rst")));

    assert_eq!(c.total_events(), 3);
    assert_eq!(c.group_count(), 2);

    let groups = c.groups();
    // Группа с аномалией первая
    assert_eq!(groups[0].anomaly_count, 1);
    assert_eq!(groups[0].stats.timeouts, 1);
}

#[test]
fn classifier_maps_anomalies_to_levels() {
    let clf = Classifier::new();

    assert_eq!(
        clf.classify(&event("ok.com", TargetType::Domain, false, None)).unwrap().level,
        BlockLevel::Clean
    );
    assert_eq!(
        clf.classify(&event("x.com", TargetType::Domain, true, Some("RST от ТСПУ"))).unwrap().level,
        BlockLevel::Reset
    );
    assert_eq!(
        clf.classify(&event("x.com", TargetType::Domain, true, Some("тормоз канала"))).unwrap().level,
        BlockLevel::Throttle
    );
    assert_eq!(
        clf.classify(&event("x.com", TargetType::Domain, true, Some("таймаут"))).unwrap().level,
        BlockLevel::Blackhole
    );
    assert_eq!(
        clf.classify(&event("x.com", TargetType::Domain, true, Some("ретрансмиссия"))).unwrap().level,
        BlockLevel::PayloadDpi
    );
}
