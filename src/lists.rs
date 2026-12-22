//! Два жёстко структурированных списка воздествия: по IP и по доменам.
//!
//! Каждый запись списка — это цель (IP-адрес или домен) + полныый набор
//! аргументов, которые к неи применяются. Аргументы разделены на два класса:
//!
//! - `TrafficModifier` — модификаторы трафика (уровень сессии/потока:
//!   направление, фильтры пейлоада, повторы, задержки, отброс/RST, суммы);
//! - `PacketModifier` — модификаторы пактов (уровень отдельного пакета:
//!   L3/L4-поля, флаги, окно, фрагментация, TLS/HTTP-манипуляции).
//!
//! Имена и парамметры аргументов совпадают с реестром методов воздествия
//! zapret2 (см. `.clinerules/база знаний zapret2/05-методы-модификации-трафика.md`,
//! разделы 2 и 5), чтобы будущая реализация маппилась один-к-один без перевода.
//!
//! ВАЖНО: модифицирование трафика реализовано в `modification.rs`. Списки
//! здесь остаются декларативным хранением (цель + аргументы), а воздествие
//! делается на двух уровнях: рантайм (`modification::apply` / `ModifierEngine`,
//! правка L3/L4 полей, RST, фрагментация, пересчёт сумм и отправка через
//! либинговый `rawsend`) и конфиг (`modification::render_profile` — те же
//! аргументы как `--lua-desync` стратегий nfqws2).

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::Ipv4Addr;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::info;

/// Путь по умолчанию на втором диске сервера (md0 -> /mnt/storage/disk1)
/// для IP-списка воздествия. Не системный диск — туда пишутся снапшоты.
pub const DEFAULT_IP_LIST_PATH: &str = "/mnt/storage/disk1/zapret-ai/ip-modifiers.list";

/// Путь по умолчанию на втором диске сервера для домен-списка воздествия.
pub const DEFAULT_DOMAIN_LIST_PATH: &str = "/mnt/storage/disk1/zapret-ai/domain-modifiers.list";

/// Явная пометка: модификация трафика реализована (см. `modification.rs`).
/// Аргументы списков применяются к пакетам в рантайме и маппятся в
/// `--lua-desync` стратегий nfqws2 при генерации профиля движка.
pub const MODIFICATION_IMPLEMENTED: bool = true;

// ---------------------------------------------------------------------------
// Модификаторы трафика (уровень сессии/потока)
// ---------------------------------------------------------------------------

/// Направление, на которых действуют аргументы (`dir=in|out|any`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum TrafficDir {
    In,
    Out,
    Any,
}

impl TrafficDir {
    pub fn as_str(&self) -> &'static str {
        match self {
            TrafficDir::In => "in",
            TrafficDir::Out => "out",
            TrafficDir::Any => "any",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "in" => TrafficDir::In,
            "out" => TrafficDir::Out,
            _ => TrafficDir::Any,
        }
    }
}

/// Модификаторы трафика: что делать с потоком целиком, не разбирая пакеты.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum TrafficModifier {
    /// Действовать только на выбранных направлениях (`dir=`).
    Dir(TrafficDir),
    /// Действовать только на выбранных типах L7-пейлоадов (`payload=`;
    /// пустить списк = все непустые известные).
    Payload(Vec<String>),
    /// Отправить пакеты N раз (`repeats=N`).
    Repeats(u32),
    /// Отложить отправку на N миллисекунд (`send:delay=N`).
    Delay(u64),
    /// Отбросить пакеты цели (`drop`).
    Drop,
    /// Отдать TCP RST вместо пакетов цели (`rst`; `rstack` = RST,ACK).
    Rst { rstack: bool },
    /// Сделать L4 контрольную сумму невалидной (`badsum`; требует вердикта
    /// NOCSUM на урвне реализациии).
    BadSum,
    /// Сохраниить L4 сумму как есть (`keepsum`).
    KeepSum,
    /// Перередиделить исхдящий интерфейс (`ifout=<iface>`).
    IfOut(String),
    /// Перередиделить fwmark защиты от петли (`fwmark=<маркер>`).
    FwMark(u32),
}

impl TrafficModifier {
    pub fn as_str(&self) -> String {
        match self {
            TrafficModifier::Dir(d) => format!("dir={}", d.as_str()),
            TrafficModifier::Payload(list) => format!("payload={}", list.join(",")),
            TrafficModifier::Repeats(n) => format!("repeats={}", n),
            TrafficModifier::Delay(ms) => format!("delay={}", ms),
            TrafficModifier::Drop => "drop".to_string(),
            TrafficModifier::Rst { rstack } => {
                if *rstack { "rst:rstack".to_string() } else { "rst".to_string() }
            }
            TrafficModifier::BadSum => "badsum".to_string(),
            TrafficModifier::KeepSum => "keepsum".to_string(),
            TrafficModifier::IfOut(iface) => format!("ifout={}", iface),
            TrafficModifier::FwMark(m) => format!("fwmark=0x{:x}", m),
        }
    }
}

// ---------------------------------------------------------------------------
// Модификаторы пактов (уровень отдельного пакета)
// ---------------------------------------------------------------------------

/// Политика поля IP identification (`ip_id=seq|rnd|zero|none`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub enum IpIdPolicy {
    Seq,
    Rnd,
    Zero,
    None,
}

impl IpIdPolicy {
    pub fn as_str(&self) -> &'static str {
        match self {
            IpIdPolicy::Seq => "seq",
            IpIdPolicy::Rnd => "rnd",
            IpIdPolicy::Zero => "zero",
            IpIdPolicy::None => "none",
        }
    }
}

/// Модификаторы пактов: какие поля отдельного пакета изменять.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum PacketModifier {
    /// IPv4 TTL (`ip_ttl=N`).
    IpTtl(u8),
    /// IPv6 HL (`ip6_ttl=N`).
    Ip6Ttl(u8),
    /// Политика IP identification (`ip_id=`), опционально пер-сессинво
    /// (`ip_id_conn`).
    IpId { policy: IpIdPolicy, conn: bool },
    /// IP-фрагментация (`ipfrag[=func]`), опционально в обратном порядке
    /// (`ipfrag_disorder`) и с позицией для TCP (`ipfrag_pos_tcp=N`).
    IpFrag { func: Option<String>, disorder: bool, pos_tcp: Option<u16> },
    /// Прибавить N к `tcp.th_seq` (`tcp_seq=N`).
    TcpSeq(i32),
    /// Прибавить N к `tcp.th_ack` (`tcp_ack=N`).
    TcpAck(i32),
    /// Прибавить N к значению timestamp опции (`tcp_ts=N`).
    TcpTs(i32),
    /// Выставить флаги TCP (`tcp_flags_set=<список>`).
    TcpFlagsSet(Vec<String>),
    /// Снять флаги TCP (`tcp_flags_unset=<список>`).
    TcpFlagsUnset(Vec<String>),
    /// TCP window size и scale (`wsize=N`, `scale=N`; scale только уменьшение).
    Wsize { wsie: u16, scale: Option<u8> },
    /// Изменить длину UDP пейлоада (`udplen:increment=N`, опционально
    /// `min`/`max`).
    UdpLen { increment: i32, min: Option<u16>, max: Option<u16> },
    /// TLS-моды к пейлоаду (`tls_mod=`: рандомизация, подмена SNI, дубли
    /// session id, padding экстеншен).
    TlsMod { rnd: bool, rnsni: bool, sni: Option<String>, dupsid: bool, padencap: bool },
    /// Подставить блоб вместо/к пейлоаду (`fake:blob=<блоб>`; `optional` =
    /// пропустить стратегию, если блоб отсутствует).
    FakeBlob { blob: String, optional: bool },
    /// Скрыть SYN от DPI (`synhide`; `magic` — способ магии, `ghost` —
    /// «призрачный» SYN через другой TTL).
    SynHide { magic: Option<String>, ghost: Option<u8> },
    /// HTTP-тамперинг: регистр домена в URL / написание заголовка Host
    /// (`http_domcase`, `http_hostcase:spell=`).
    HttpCase { domcase: bool, host_spell: Option<String> },
}

impl PacketModifier {
    pub fn as_str(&self) -> String {
        match self {
            PacketModifier::IpTtl(n) => format!("ip_ttl={}", n),
            PacketModifier::Ip6Ttl(n) => format!("ip6_ttl={}", n),
            PacketModifier::IpId { policy, conn } => {
                if *conn { format!("ip_id={}:ip_id_conn", policy.as_str()) }
                else { format!("ip_id={}", policy.as_str()) }
            }
            PacketModifier::IpFrag { func, disorder, pos_tcp } => {
                let mut s = match func {
                    Some(f) => format!("ipfrag={}", f),
                    None => "ipfrag".to_string(),
                };
                if *disorder { s.push_str(":ipfrag_disorder"); }
                if let Some(p) = pos_tcp { s.push_str(&format!(":ipfrag_pos_tcp={}", p)); }
                s
            }
            PacketModifier::TcpSeq(n) => format!("tcp_seq={}", n),
            PacketModifier::TcpAck(n) => format!("tcp_ack={}", n),
            PacketModifier::TcpTs(n) => format!("tcp_ts={}", n),
            PacketModifier::TcpFlagsSet(list) => format!("tcp_flags_set={}", list.join(",")),
            PacketModifier::TcpFlagsUnset(list) => format!("tcp_flags_unset={}", list.join(",")),
            PacketModifier::Wsize { wsie, scale } => match scale {
                Some(sc) => format!("wsize={}:scale={}", wsie, sc),
                None => format!("wsize={}", wsie),
            },
            PacketModifier::UdpLen { increment, min, max } => {
                let mut s = format!("udplen:increment={}", increment);
                if let Some(v) = min { s.push_str(&format!(":min={}", v)); }
                if let Some(v) = max { s.push_str(&format!(":max={}", v)); }
                s
            }
            PacketModifier::TlsMod { rnd, rnsni, sni, dupsid, padencap } => {
                let mut parts = Vec::new();
                if *rnd { parts.push("rnd".to_string()); }
                if *rnsni { parts.push("randsni".to_string()); }
                if let Some(s) = sni { parts.push(format!("sni={}", s)); }
                if *dupsid { parts.push("dupsid".to_string()); }
                if *padencap { parts.push("padencap".to_string()); }
                format!("tls_mod={}", parts.join(","))
            }
            PacketModifier::FakeBlob { blob, optional } => {
                if *optional { format!("fake:blob={}:optional", blob) }
                else { format!("fake:blob={}", blob) }
            }
            PacketModifier::SynHide { magic, ghost } => {
                let mut s = "synhide".to_string();
                if let Some(m) = magic { s.push_str(&format!(":magic={}", m)); }
                if let Some(t) = ghost { s.push_str(&format!(":ghost={}", t)); }
                s
            }
            PacketModifier::HttpCase { domcase, host_spell } => {
                let mut parts = Vec::new();
                if *domcase { parts.push("http_domcase".to_string()); }
                if let Some(sp) = host_spell { parts.push(format!("http_hostcase:spell={}", sp)); }
                parts.join(":")
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Жёстко структурированных списков: IP и домены
// ---------------------------------------------------------------------------

/// Запись IP-списка: один IPv4-адрес + аргументы, привязанные к нему.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IpListEntry {
    pub ip: Ipv4Addr,
    /// Модификаторы трафика (уровень сессии/потока).
    pub traffic: Vec<TrafficModifier>,
    /// Модификаторы пактов (уровень отдельного пакета).
    pub packets: Vec<PacketModifier>,
}

/// Запись домен-списка: один домен + аргументы, привязанные к нему.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DomainListEntry {
    /// Домен в нижнем регистре, без точки на конце (нормализуется `new`).
    pub domain: String,
    pub traffic: Vec<TrafficModifier>,
    pub packets: Vec<PacketModifier>,
}

impl DomainListEntry {
    /// Создать запись с нормализацией домена: трим пробелов, нижний регистр,
    /// убрание точки на конце. Пустой домен — ошибка (возвращает None).
    pub fn new(domain: &str, traffic: Vec<TrafficModifier>, packets: Vec<PacketModifier>) -> Option<Self> {
        let d = domain.trim().to_lowercase();
        let d = d.strip_suffix(".").unwrap_or(&d).to_string();
        if d.is_empty() {
            return None;
        }
        Some(Self { domain: d, traffic, packets })
    }
}

/// IP-списк воздествия: жёстко структурированные записи «IP + аргументы».
/// Дубль одного IP не допустим — повторный `add` заменяет предидущую запись.
#[derive(Debug, Clone, Default)]
pub struct IpModifierList {
    entries: Vec<IpListEntry>,
}

impl IpModifierList {
    pub fn new() -> Self {
        Self { entries: Vec::new() }
    }

    /// Добавити или заменити запись для IP.
    pub fn add(&mut self, ip: Ipv4Addr, traffic: Vec<TrafficModifier>, packets: Vec<PacketModifier>) {
        self.entries.retain(|e| e.ip != ip);
        self.entries.push(IpListEntry { ip, traffic, packets });
    }

    pub fn remove(&mut self, ip: &Ipv4Addr) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| &e.ip != ip);
        self.entries.len() != before
    }

    pub fn get(&self, ip: &Ipv4Addr) -> Option<&IpListEntry> {
        self.entries.iter().find(|e| &e.ip == ip)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, IpListEntry> {
        self.entries.iter()
    }

    /// Сохранить списк на диск (текстовый построчный формат, атомарная
    /// запись: сперва `<путь>.tmp`, потом подмена имени).
    pub fn save_to(&self, path: &str) -> Result<()> {
        let mut out = String::from("# zapret-ai ip-modifiers snapshot\n");
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        out.push_str(&format!("# saved_at={}\n", now));
        for e in self.entries.iter() {
            out.push_str(&format!(
                "{} | {} | {}\n",
                e.ip,
                join_args(e.traffic.iter().map(|m| m.as_str())),
                join_args(e.packets.iter().map(|m| m.as_str()))
            ));
        }
        write_atomic(path, out)
    }

    /// Загрузить списк с диска при старте. Если файла нет — пустой списк
    /// (не ошибка). Битые строк пропускаются.
    pub fn load_from(&mut self, path: &str) -> Result<()> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => return Ok(()),
        };
        self.entries.clear();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("#") {
                continue;
            }
            let mut cols = line.split('|');
            let (Some(ip_s), Some(t_s), Some(p_s)) = (cols.next(), cols.next(), cols.next())
            else { continue };
            let Ok(ip) = ip_s.trim().parse::<Ipv4Addr>() else { continue };
            let traffic = parse_args(t_s, TrafficModifier::parse_arg);
            let packets = parse_args(p_s, PacketModifier::parse_arg);
            self.entries.push(IpListEntry { ip, traffic, packets });
        }
        info!("Загружено {} записей IP-списка из {}", self.entries.len(), path);
        Ok(())
    }
}

/// Домен-списк воздествия: жёстко структурированные записи «домен + аргументы».
/// Дубль домена (после нормализации) не допустим — повторный `add` заменяет
/// предидущую запись.
#[derive(Debug, Clone, Default)]
pub struct DomainModifierList {
    entries: Vec<DomainListEntry>,
}

impl DomainModifierList {
    pub fn new() -> Self {
        Self { entries: Vec::new() }
    }

    /// Добавити или заменити запись для домена. Пустой/невалидный домен
    /// игнорируется (возвращает false).
    pub fn add(&mut self, domain: &str, traffic: Vec<TrafficModifier>, packets: Vec<PacketModifier>) -> bool {
        let Some(entry) = DomainListEntry::new(domain, traffic, packets) else {
            return false;
        };
        self.entries.retain(|e| e.domain != entry.domain);
        self.entries.push(entry);
        true
    }

    pub fn remove(&mut self, domain: &str) -> bool {
        let d = domain.trim().to_lowercase();
        let before = self.entries.len();
        self.entries.retain(|e| e.domain != d);
        self.entries.len() != before
    }

    pub fn get(&self, domain: &str) -> Option<&DomainListEntry> {
        let d = domain.trim().to_lowercase();
        self.entries.iter().find(|e| e.domain == d)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, DomainListEntry> {
        self.entries.iter()
    }

    /// Сохранить списк на диск (текстовый построчный формат, атомарная
    /// запись: сперва `<путь>.tmp`, потом подмена имени).
    pub fn save_to(&self, path: &str) -> Result<()> {
        let mut out = String::from("# zapret-ai domain-modifiers snapshot\n");
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        out.push_str(&format!("# saved_at={}\n", now));
        for e in self.entries.iter() {
            out.push_str(&format!(
                "{} | {} | {}\n",
                e.domain,
                join_args(e.traffic.iter().map(|m| m.as_str())),
                join_args(e.packets.iter().map(|m| m.as_str()))
            ));
        }
        write_atomic(path, out)
    }

    /// Загрузить списк с диска при старте. Если файла нет — пустой списк
    /// (не ошибка). Битые строк пропускаются.
    pub fn load_from(&mut self, path: &str) -> Result<()> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(_) => return Ok(()),
        };
        self.entries.clear();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("#") {
                continue;
            }
            let mut cols = line.split('|');
            let (Some(d_s), Some(t_s), Some(p_s)) = (cols.next(), cols.next(), cols.next())
            else { continue };
            let Some(entry) = DomainListEntry::new(
                d_s,
                parse_args(t_s, TrafficModifier::parse_arg),
                parse_args(p_s, PacketModifier::parse_arg),
            ) else { continue };
            self.entries.push(entry);
        }
        info!("Загружено {} записей домен-списка из {}", self.entries.len(), path);
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Диск-хранение: хелперы
// ---------------------------------------------------------------------------

/// Склеить аргументы в одну колонку снапшота (`;`-разделённые, `-` если пусте).
fn join_args<I>(args: I) -> String
where
    I: Iterator<Item = String>,
{
    let mut s = args.collect::<Vec<_>>().join(";");
    if s.is_empty() {
        s = "-".to_string();
    }
    s
}

/// Разобрать колонку аргументов снапшота через парсер одного аргумента.
fn parse_args<T>(col: &str, parse: fn(&str) -> Option<T>) -> Vec<T> {
    let mut out = Vec::new();
    if col.trim() == "-" {
        return out;
    }
    for part in col.split(';') {
        if let Some(m) = parse(part.trim()) {
            out.push(m);
        }
    }
    out
}

/// Атомарная запись снапшота: сперва `<путь>.tmp`, потом `fs::rename`;
/// при упавшей подмене — прямая запись и удаление временного файла
/// (тот же паттерн, что и у реестра портов).
fn write_atomic(path: &str, out: String) -> Result<()> {
    if let Some(parent) = std::path::Path::new(path).parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = format!("{}.tmp", path);
    fs::write(&tmp, out.clone()).context("запись списков воздествия во временный файл")?;
    if let Err(e) = fs::rename(&tmp, path) {
        tracing::warn!(
            "Подмена {} -> {} не удалась ({}), списки оставлены во временном файле",
            tmp,
            path,
            e
        );
        fs::write(path, out).context("запись списков воздествия на диск")?;
        let _ = fs::remove_file(&tmp);
    }
    Ok(())
}

impl TrafficModifier {
    /// Разобрать одну аргумент-строку снапшота обратно в модификатор.
    /// Матчинг по точечному префиксу (не по `=`), чтобы значения с
    /// дополнительными `=` и `:` не терялись.
    pub fn parse_arg(s: &str) -> Option<Self> {
        Some(if s == "drop" {
            TrafficModifier::Drop
        } else if s == "badsum" {
            TrafficModifier::BadSum
        } else if s == "keepsum" {
            TrafficModifier::KeepSum
        } else if s == "rst" || s == "rst:rstack" {
            TrafficModifier::Rst { rstack: s == "rst:rstack" }
        } else if let Some(v) = s.strip_prefix("dir=") {
            TrafficModifier::Dir(TrafficDir::from_str(v))
        } else if let Some(v) = s.strip_prefix("payload=") {
            TrafficModifier::Payload(v.split(',').map(|x| x.to_string()).collect())
        } else if let Some(v) = s.strip_prefix("repeats=") {
            TrafficModifier::Repeats(v.parse::<u32>().ok()?)
        } else if let Some(v) = s.strip_prefix("delay=") {
            TrafficModifier::Delay(v.parse::<u64>().ok()?)
        } else if let Some(v) = s.strip_prefix("ifout=") {
            TrafficModifier::IfOut(v.to_string())
        } else if let Some(v) = s.strip_prefix("fwmark=") {
            TrafficModifier::FwMark(u32::from_str_radix(v.strip_prefix("0x").unwrap_or(v), 16).ok()?)
        } else {
            return None;
        })
    }
}

impl PacketModifier {
    /// Разобрать одну аргумент-строку снапшота обратно в модификатор.
    /// Матчинг по точечному префиксу (не по `=`), чтобы значения с
    /// дополнительными `=` и `:` не терялись.
    pub fn parse_arg(s: &str) -> Option<Self> {
        if let Some(v) = s.strip_prefix("ip_ttl=") {
            return Some(PacketModifier::IpTtl(v.parse::<u8>().ok()?));
        }
        if let Some(v) = s.strip_prefix("ip6_ttl=") {
            return Some(PacketModifier::Ip6Ttl(v.parse::<u8>().ok()?));
        }
        if let Some(v) = s.strip_prefix("ip_id=") {
            let mut parts = v.split(':');
            let policy = match parts.next()? {
                "seq" => IpIdPolicy::Seq,
                "rnd" => IpIdPolicy::Rnd,
                "zero" => IpIdPolicy::Zero,
                "none" => IpIdPolicy::None,
                _ => return None,
            };
            return Some(PacketModifier::IpId { policy, conn: parts.next().is_some() });
        }
        if s.starts_with("ipfrag") {
            // формат: ipfrag[=func][:ipfrag_disorder][:ipfrag_pos_tcp=N]
            let rest = s.strip_prefix("ipfrag").unwrap_or("");
            let func = if let Some(r) = rest.strip_prefix("=") {
                r.split(':').next().filter(|f| !f.is_empty()).map(|f| f.to_string())
            } else {
                None
            };
            let disorder = s.contains("ipfrag_disorder");
            let mut pos_tcp = None;
            if let Some(p) = s.split("ipfrag_pos_tcp=").nth(1) {
                pos_tcp = p.split(':').next().and_then(|x| x.parse::<u16>().ok());
            }
            return Some(PacketModifier::IpFrag { func, disorder, pos_tcp });
        }
        if let Some(v) = s.strip_prefix("tcp_seq=") {
            return Some(PacketModifier::TcpSeq(v.parse::<i32>().ok()?));
        }
        if let Some(v) = s.strip_prefix("tcp_ack=") {
            return Some(PacketModifier::TcpAck(v.parse::<i32>().ok()?));
        }
        if let Some(v) = s.strip_prefix("tcp_ts=") {
            return Some(PacketModifier::TcpTs(v.parse::<i32>().ok()?));
        }
        if let Some(v) = s.strip_prefix("tcp_flags_set=") {
            return Some(PacketModifier::TcpFlagsSet(v.split(',').map(|x| x.to_string()).collect()));
        }
        if let Some(v) = s.strip_prefix("tcp_flags_unset=") {
            return Some(PacketModifier::TcpFlagsUnset(v.split(',').map(|x| x.to_string()).collect()));
        }
        if let Some(v) = s.strip_prefix("wsize=") {
            // формат: wsize=N[:scale=M]
            let mut parts = v.split(':');
            let wsie = parts.next()?.parse::<u16>().ok()?;
            let scale = parts
                .next()
                .and_then(|x| x.strip_prefix("scale="))
                .and_then(|x| x.parse::<u8>().ok());
            return Some(PacketModifier::Wsize { wsie, scale });
        }
        if let Some(v) = s.strip_prefix("udplen:increment=") {
            // формат: udplen:increment=N[:min=A][:max=B]
            let mut parts = v.split(':');
            let increment = parts.next()?.parse::<i32>().ok()?;
            let mut min = None;
            let mut max = None;
            for x in parts {
                if let Some(a) = x.strip_prefix("min=") { min = a.parse::<u16>().ok(); }
                if let Some(b) = x.strip_prefix("max=") { max = b.parse::<u16>().ok(); }
            }
            return Some(PacketModifier::UdpLen { increment, min, max });
        }
        if let Some(v) = s.strip_prefix("tls_mod=") {
            let mut rnd = false;
            let mut rnsni = false;
            let mut sni = None;
            let mut dupsid = false;
            let mut padencap = false;
            for x in v.split(',') {
                match x {
                    "rnd" => rnd = true,
                    "randsni" => rnsni = true,
                    "dupsid" => dupsid = true,
                    "padencap" => padencap = true,
                    _ => if let Some(sv) = x.strip_prefix("sni=") { sni = Some(sv.to_string()); },
                }
            }
            return Some(PacketModifier::TlsMod { rnd, rnsni, sni, dupsid, padencap });
        }
        if let Some(v) = s.strip_prefix("fake:blob=") {
            // формат: fake:blob=<блоб>[:optional]
            let mut parts = v.split(':');
            let blob = parts.next()?.to_string();
            let optional = parts.next().is_some();
            return Some(PacketModifier::FakeBlob { blob, optional });
        }
        if s.starts_with("synhide") {
            let mut magic = None;
            let mut ghost = None;
            for x in s.split(':') {
                if let Some(m) = x.strip_prefix("magic=") { magic = Some(m.to_string()); }
                if let Some(g) = x.strip_prefix("ghost=") { ghost = g.parse::<u8>().ok(); }
            }
            return Some(PacketModifier::SynHide { magic, ghost });
        }
        if s == "http_domcase" {
            return Some(PacketModifier::HttpCase { domcase: true, host_spell: None });
        }
        if let Some(v) = s.strip_prefix("http_hostcase:spell=") {
            return Some(PacketModifier::HttpCase { domcase: false, host_spell: Some(v.to_string()) });
        }
        None
    }
}