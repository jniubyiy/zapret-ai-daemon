//! Оператор 1 — сбор и группирование целей по источнику происхождения.
//!
//! Читает все домены и IP из потока трафиковых событий, сводит их в списки
//! и сопоставляет с источником происхождения. Цели с одинаковым источником
//! и происхождением собираются в одну группу.

use crate::models::{SourceGroupInfo, SourceKind, SourceStats, TargetType, TrafficEvent};
use std::collections::HashMap;
use tracing::debug;

/// Известные приложенческие сервисы и их канонический источник.
const APP_SOURCES: &[(&str, &str)] = &[
    ("discord", "discord-app"),
    ("discord.gg", "discord-app"),
    ("telegram", "telegram-app"),
    ("t.me", "telegram-app"),
    ("steam", "steam-app"),
    ("steampowered", "steam-app"),
    ("youtube", "youtube-app"),
    ("googlevideo", "youtube-app"),
    ("ytimg", "youtube-app"),
    ("roblox", "roblox-app"),
    ("chatgpt", "chatgpt-app"),
    ("openai", "chatgpt-app"),
    ("vk.com", "vk-app"),
    ("vkontakte", "vk-app"),
    ("ok.ru", "ok-app"),
    ("rutube", "rutube-app"),
];

/// Известные CDN / edge-сети.
const CDN_SOURCES: &[(&str, &str)] = &[
    ("cloudflare", "cloudflare-net"),
    ("cf-net", "cloudflare-net"),
    ("fastly", "fastly-net"),
    ("akamai", "akamai-net"),
    ("edgekey", "akamai-net"),
    ("1e100", "google-edge"),
    ("googleapis", "google-edge"),
    ("googleusercontent", "google-edge"),
    ("gstatic", "google-edge"),
    ("amazonaws", "aws-net"),
    ("awsdns", "aws-net"),
    ("azure", "azure-net"),
];

/// Хостинг-провайдеры и датацентры.
const HOSTING_SOURCES: &[(&str, &str)] = &[
    ("selrst", "ru-hosting"),
    ("timeweb", "ru-hosting"),
    ("reg.ru", "ru-hosting"),
    ("beget", "ru-hosting"),
    ("hetzner", "eu-hosting"),
    ("ovh", "eu-hosting"),
    ("digitalocean", "eu-hosting"),
    ("vultr", "eu-hosting"),
];

/// Национальные TLD и госсектор.
const NATIONAL_TLDS: &[&str] = &["ru", "рф", "су", "by", "кз", "москва", "госуслуга"];

/// Разбирает цель на источник происхождения.
pub struct SourceResolver;

impl SourceResolver {
    /// Опозняет источник и тип происхождения для одной цели.
    pub fn resolve(target: &str, target_type: &TargetType) -> (String, SourceKind) {
        let low = target.to_lowercase();

        // 1. Приложенческий сервис — самый точный сигнал
        for (needle, source) in APP_SOURCES {
            if low.contains(needle) {
                return (source.to_string(), SourceKind::App);
            }
        }

        // 2. CDN / edge-сеть
        for (needle, source) in CDN_SOURCES {
            if low.contains(needle) {
                return (source.to_string(), SourceKind::Cdn);
            }
        }

        // 3. Хостинг провайдер
        for (needle, source) in HOSTING_SOURCES {
            if low.contains(needle) {
                return (source.to_string(), SourceKind::Hosting);
            }
        }

        // 4. IP-цель — источник по сети верхнего урвня как прокси к ASN
        if *target_type == TargetType::Ip {
            return (Self::ip_source(&low), SourceKind::Asn);
        }

        // 5. Национальный TLD или госсектор
        for tld in NATIONAL_TLDS {
            if low.ends_with(&format!(".{}", tld)) || low.ends_with(tld) {
                return ("national-tld".to_string(), SourceKind::National);
            }
        }

        // 6. Иначе — отдельная группа по регистраторскому урвню домена
        (Self::registrable_key(&low), SourceKind::Unknown)
    }

    /// Источник для IP: /24-подсеть верхнего урвня как прокси к ASN.
    fn ip_source(ip: &str) -> String {
        match ip.rfind('.') {
            Some(pos) => format!("net-{}", &ip[..pos]),
            None => format!("net-{}", ip),
        }
    }

    /// Ключ группирования для неизвестных доменов: два правых метки домена
    /// (напримет "www.example.com" -> "example.com").
    fn registrable_key(domain: &str) -> String {
        let parts: Vec<&str> = domain.split('.').collect();
        if parts.len() >= 2 {
            let n = parts.len();
            return format!("{}.{}", parts[n - 2], parts[n - 1]);
        }
        domain.to_string()
    }
}

/// Оператор 1: собирает цели, сводит в списки и группирует по источнику.
pub struct Collector {
    /// source -> агрегат группы
    groups: HashMap<String, SourceGroupInfo>,
    /// Быстрый индехц цель -> источник, чтобы не резолвить одно и тоже дважды
    resolved: HashMap<String, String>,
    total_events: u64,
}

impl Collector {
    pub fn new() -> Self {
        Self {
            groups: HashMap::new(),
            resolved: HashMap::new(),
            total_events: 0,
        }
    }

    /// Приём одного трафикового события в сбор.
    pub fn observe(&mut self, event: &TrafficEvent) {
        self.total_events += 1;

        // Резолвим источник один раз на цель
        let (source, kind) = match self.resolved.get(&event.target) {
            Some(s) => (s.clone(), SourceResolver::resolve(&event.target, &event.target_type).1),
            None => {
                let (src, knd) = SourceResolver::resolve(&event.target, &event.target_type);
                debug!("Оператор 1: цель {} -> источник {}", event.target, src);
                self.resolved.insert(event.target.clone(), src.clone());
                (src, knd)
            }
        };

        // Лазим группу при первом упоминании источника
        let group = self.groups.entry(source.clone()).or_insert_with(|| SourceGroupInfo {
            source: source.clone(),
            kind,
            members: Vec::new(),
            anomaly_count: 0,
            stats: SourceStats::default(),
        });

        // Собираем цели в списк группы без дублей
        if !group.members.contains(&event.target) {
            group.members.push(event.target.clone());
        }

        // Ведём статистику трафика для последующего оператора классификации
        let s = &mut group.stats;
        s.total_events += 1;
        if event.protocol == "udp" {
            s.udp_events += 1;
        } else {
            s.tcp_events += 1;
        }
        if event.is_anomaly {
            s.anomaly_events += 1;
            group.anomaly_count += 1;
            Self::note_anomaly(s, event.anomaly_reason.as_deref().unwrap_or(""));
        }
    }

    /// Класифицирует причину аномалии и инкрементит соотвествующий счётчик.
    fn note_anomaly(stats: &mut SourceStats, reason: &str) {
        let r = reason.to_lowercase();
        if r.contains("таймаут") || r.contains("timeout") || r.contains("time-out") {
            stats.timeouts += 1;
        }
        if r.contains("ретранс") || r.contains("retrans") {
            stats.retransmissions += 1;
        }
        if r.contains("rst") || r.contains("сброс") || r.contains("reset") {
            stats.resets += 1;
        }
        if r.contains("тормоз") || r.contains("throttl") || r.contains("замедл") {
            stats.throttl_hits += 1;
        }
    }

    /// Результат оператора 1: все группы источников, отсортированные
    /// по числу аномалий (жёстче в начало).
    pub fn groups(&self) -> Vec<SourceGroupInfo> {
        let mut list: Vec<SourceGroupInfo> = self.groups.values().cloned().collect();
        list.sort_by(|a, b| b.anomaly_count.cmp(&a.anomaly_count));
        list
    }

    /// Плоский списк всех собранных целей.
    pub fn all_targets(&self) -> Vec<String> {
        let mut out = Vec::new();
        for g in self.groups.values() {
            for m in &g.members {
                if !out.contains(m) {
                    out.push(m.clone());
                }
            }
        }
        out
    }

    pub fn total_events(&self) -> u64 {
        self.total_events
    }

    pub fn group_count(&self) -> usize {
        self.groups.len()
    }
}
