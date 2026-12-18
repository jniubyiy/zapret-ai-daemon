use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum TargetType {
    Domain,
    Ip,
}

impl TargetType {
    pub fn as_str(&self) -> &'static str {
        match self {
            TargetType::Domain => "domain",
            TargetType::Ip => "ip",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "ip" => TargetType::Ip,
            _ => TargetType::Domain,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TrafficEvent {
    pub target: String,
    pub target_type: TargetType,
    pub dst_port: u16,
    pub protocol: String, // "tcp", "udp" или "icmp"
    /// Имя L7-протокола из опознания либы zapret2 ("tls", "http", "quic", "dns", ...)
    pub l7proto: String,
    /// Имя типа L7-пейлоада из либы zapret2 ("tls_client_hello", "http_req", ...)
    pub l7payload: String,
    pub is_anomaly: bool, // true = таймаут, ретрансмиссия или RST от ТСПУ
    pub anomaly_reason: Option<String>,
    /// HTTP-ответ выгладит как DPI-редирект блокировки (сигнал из либы zapret2)
    pub dpi_redirect: bool,
}

// ---------------------------------------------------------------------------
// Оператор 1 — сбор источников и происхождения
// ---------------------------------------------------------------------------

/// Тип источника происхождения цели. Используется как ключ группирования:
/// цели с одинаковым источником и происхождением сводятся в одну группу.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum SourceKind {
    /// Публичный CDN / edge-сеть (Cloudflare, Fastly, Akamai, Google)
    Cdn,
    /// Хостинг провайдера или датацентр
    Hosting,
    /// Национальный TLD или госсектор
    National,
    /// Конкрентный приложенческий сервис (Discord, Telegram, Steam)
    App,
    /// ASN или сеть для IP-целей
    Asn,
    /// Источник не опознан — отдельная группа по полному имени цели
    Unknown,
}

impl SourceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SourceKind::Cdn => "cdn",
            SourceKind::Hosting => "hosting",
            SourceKind::National => "national",
            SourceKind::App => "app",
            SourceKind::Asn => "asn",
            SourceKind::Unknown => "unknown",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "cdn" => SourceKind::Cdn,
            "hosting" => SourceKind::Hosting,
            "national" => SourceKind::National,
            "app" => SourceKind::App,
            "asn" => SourceKind::Asn,
            _ => SourceKind::Unknown,
        }
    }
}

/// Группированная выборка целей по источнику происхождения (результат оператора 1).
#[derive(Debug, Clone)]
pub struct SourceGroupInfo {
    /// Ключ группирования: имя источника (напримет "cloudflare-net", "vk-app")
    pub source: String,
    pub kind: SourceKind,
    /// Все цели (домены и IP), отнесённые к этому источнику
    pub members: Vec<String>,
    /// Сколько из них показали аномалии трафика
    pub anomaly_count: usize,
    /// Суммарная статистика по трафику группы
    pub stats: SourceStats,
}

/// Агрегированная статистика трафика по группе источников.
#[derive(Debug, Clone, Default)]
pub struct SourceStats {
    pub total_events: u64,
    pub anomaly_events: u64,
    pub timeouts: u64,
    pub retransmissions: u64,
    pub resets: u64,
    pub throttl_hits: u64,
    pub tcp_events: u64,
    pub udp_events: u64,
}

// ---------------------------------------------------------------------------
// Оператор 2 — уровни и типы блокировки
// ---------------------------------------------------------------------------

/// Урвень (тип) блокировки. Каждый урвень = отдельный списк в БД.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum BlockLevel {
    /// Блокировки не зафиксированы — пустить чисто
    Clean,
    /// Блокировка по SNI в TLS ClientHello
    SniDpi,
    /// Блокировка по сигнатуре в пейлоаде
    PayloadDpi,
    /// Замедление без полных потерь
    Throttle,
    /// Инъекция RST от ТСПУ
    Reset,
    /// Полная блокировка цели
    Blackhole,
}

impl BlockLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            BlockLevel::Clean => "clean",
            BlockLevel::SniDpi => "sni_dpi",
            BlockLevel::PayloadDpi => "payload_dpi",
            BlockLevel::Throttle => "throttle",
            BlockLevel::Reset => "reset",
            BlockLevel::Blackhole => "blackhole",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "sni_dpi" => BlockLevel::SniDpi,
            "payload_dpi" => BlockLevel::PayloadDpi,
            "throttle" => BlockLevel::Throttle,
            "reset" => BlockLevel::Reset,
            "blackhole" => BlockLevel::Blackhole,
            _ => BlockLevel::Clean,
        }
    }
}

/// Присвоенный цели урвень блокировки (решение оператора 2 по одной цели).
#[derive(Debug, Clone)]
pub struct ListAssignment {
    pub target: String,
    pub source: String,
    pub kind: SourceKind,
    pub level: BlockLevel,
    pub reason: String,
}