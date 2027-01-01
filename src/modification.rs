//! Реализация модификации трафика и пакетов через библиотеки zapret2.
//!
//! Списки из `lists.rs` декларативны (цель + аргументы). Этот модуль делает
//! из них воздествие на двух уровнях:
//!
//! 1. **Рантайм-урвень:** `apply()` применяет аргументы к конкретному
//!    Ethernet-пакету — правит L3/L4 поля в байтах, генерирет RST и
//!    IP-фрагменты, пересчитывает контрольные суммы функциями либы, а
//!    `ModifierEngine::process()` отправляет результат через либинговый
//!    `rawsend`. Вердикты повторяют `VERDICT_PASS/MODIFY/DROP` из
//!    `nfq2/darkmagic.h`.
//! 2. **Конфиг-урвень:** `desync_args()` / `lua_desync()` / `render_profile()`
//!    маппят те же аргументы в строки стратегий `--lua-desync=func:args` и в
//!    профиль nfqws2, чтобы тот же набор воздествия можно было отдати самому
//!    движку (когда списки ведёт он, а не демон).
//!
//! Смещения полей беруться из `ZapretDissect` (их либа сама вычислила из
//! своих указателей), ручных смещений от начала пакета нет.

use crate::lists::{
    DomainModifierList, IpIdPolicy, IpModifierList, PacketModifier, TrafficDir, TrafficModifier,
};
use crate::zapret::{
    self as zapret, FakeTlsMod, ZapretDissect, DESYNC_MARK, IP4_HDR_LEN, TCP_HDR_LEN, UDP_HDR_LEN,
};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tracing::{debug, warn};

// ---------------------------------------------------------------------------
// Смещения полей внутри заголовков (от начала L3 / от начала L4)
// ---------------------------------------------------------------------------

/// IPv4: общая длина
const IP_LEN_OFF: usize = 2;
/// IPv4: поле identification
const IP_ID_OFF: usize = 4;
/// IPv4: TTL
const IP_TTL_OFF: usize = 8;
/// TCP: sequence number
const TCP_SEQ_OFF: usize = 4;
/// TCP: acknowledgment number
const TCP_ACK_OFF: usize = 8;
/// TCP: флаги
const TCP_FLAGS_OFF: usize = 13;
/// TCP: window size
const TCP_WIN_OFF: usize = 14;
/// UDP: длина датиграммы
const UDP_LEN_OFF: usize = 4;

/// Кинды TCP-опций из `nfq2/protocol.h`
const TCP_KIND_NOOP: u8 = 1;
const TCP_KIND_SCALE: u8 = 3;
const TCP_KIND_TS: u8 = 8;

/// Флаги TCP (совпадают с константами либы `TH_*`)
const TH_FIN: u8 = 0x01;
const TH_SYN: u8 = 0x02;
const TH_RST: u8 = 0x04;
const TH_PUSH: u8 = 0x08;
const TH_ACK: u8 = 0x10;
const TH_URG: u8 = 0x20;
const TH_ECE: u8 = 0x40;
const TH_CWR: u8 = 0x80;

/// Каталог блобов-слепков пакетов zapret2 (имя блоба -> файл там).
pub const DEFAULT_BLOB_DIR: &str = "/opt/zapret2/files/fake";

/// Запас буфера под результат `TLSMod` (либа может добовлять экстеншены).
const TLS_MOD_BUF: usize = 4096;

/// Период автосохранения списков воздествия на второй диск: 5 минут (300 сек).
/// Тот же перыод, что у реестра портов (`ports::SAVE_INTERVAL_SECS`).
pub const SAVE_INTERVAL: Duration = Duration::from_secs(300);

// ---------------------------------------------------------------------------
// Вердикт и результат воздествия
// ---------------------------------------------------------------------------

/// Вердикт воздествия на пакет — аналог вердиктов Lua-стратегий zapret2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Пропустить как есть (`VERDICT_PASS`)
    Pass,
    /// Отправить изменённые пакеты (`VERDICT_MODIFY`)
    Modify,
    /// Отбросить, не отправляя (`VERDICT_DROP`)
    Drop,
}

impl Verdict {
    pub fn as_str(&self) -> &'static str {
        match self {
            Verdict::Pass => "pass",
            Verdict::Modify => "modify",
            Verdict::Drop => "drop",
        }
    }
}

/// Результат применения аргументов списков к одному пакету.
#[derive(Debug, Clone)]
pub struct ModificationResult {
    /// Что делать с оригиналом
    pub verdict: Verdict,
    /// Пакеты (L3, без Ethernet-заголовка) к отправке; пусте для `Pass`
    pub packets: Vec<Vec<u8>>,
    /// Сколько раз отправлять каждый пакет (`repeats=N`)
    pub repeats: u32,
    /// Задержка перед отправкой в миллисекундах (`send:delay=N`)
    pub delay_ms: u64,
    /// Перередиделенный исхдящий интерфейс (`ifout=`)
    pub ifout: Option<String>,
    /// FW-маркер сгенерированного (защита от петли)
    pub fwmark: u32,
    /// Какие аргументы были применены (для лога и тестов)
    pub applied: Vec<String>,
}

impl ModificationResult {
    /// Пустой результат — пакет идёт как есть.
    pub fn pass() -> Self {
        Self {
            verdict: Verdict::Pass,
            packets: Vec::new(),
            repeats: 1,
            delay_ms: 0,
            ifout: None,
            fwmark: DESYNC_MARK,
            applied: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Рантайм-урвень: применение аргументов к пакету
// ---------------------------------------------------------------------------

/// Применить аргументы списков к сырому Ethernet-пакету и возратить вердикт.
///
/// `eth` — пакет как его дал либpcap (с Ethernet-заголовком); `dis` — диссект
/// того же пакета от либы zapret2 (даёт смещения L3/L4 и протокол).
pub fn apply(
    eth: &[u8],
    dis: &ZapretDissect,
    traffic: &[TrafficModifier],
    packets: &[PacketModifier],
) -> ModificationResult {
    let mut res = ModificationResult::pass();
    if traffic.is_empty() && packets.is_empty() {
        return res;
    }

    // Фильтры урвне сессии: направление и тип пейлоада.
    if !payload_matches(traffic, dis) {
        return res;
    }

    // Копия пакета: правки длины (udplen, fake, фрагментация) делаются над ней.
    let mut buf: Vec<u8> = eth.to_vec();
    let mut changed = false;
    let mut drop_original = false;

    for m in traffic.iter() {
        match m {
            TrafficModifier::Drop => {
                drop_original = true;
                res.applied.push(m.as_str());
            }
            TrafficModifier::Rst { rstack } => {
                // Аналог стратегий `rst`/`rst:rstack`: вместо пакета цели
                // отдаётся RST (или RST,ACK) с инвертированными адресами.
                if let Some(rst) = build_rst(&buf, dis, *rstack) {
                    res.packets.push(rst);
                    drop_original = true;
                    res.applied.push(m.as_str());
                }
            }
            TrafficModifier::Repeats(n) => {
                res.repeats = *n;
                res.applied.push(m.as_str());
            }
            TrafficModifier::Delay(ms) => {
                res.delay_ms = *ms;
                res.applied.push(m.as_str());
            }
            TrafficModifier::IfOut(iface) => {
                res.ifout = Some(iface.clone());
                res.applied.push(m.as_str());
            }
            TrafficModifier::FwMark(mark) => {
                res.fwmark = *mark;
                res.applied.push(m.as_str());
            }
            // Dir/Payload — фильтры, они уже проверены выше.
            TrafficModifier::Dir(_) | TrafficModifier::Payload(_) => {}
            // BadSum/KeepSum влияют на пересчёт сумм ниже.
            TrafficModifier::BadSum | TrafficModifier::KeepSum => {
                res.applied.push(m.as_str());
            }
        }
    }

    for m in packets.iter() {
        // Фрагментация добовляет пакеты — обрабатывается отдельно от правок
        // полей, она замещает оригинал своими фрагментами.
        if let PacketModifier::IpFrag { pos_tcp, disorder, .. } = m {
            let frags = apply_ipfrag(&buf, dis, *pos_tcp, *disorder);
            if !frags.is_empty() {
                for f in frags.iter() {
                    res.packets.push(f.clone());
                }
                changed = true;
                drop_original = true;
                res.applied.push(m.as_str());
                continue;
            }
        }
        if let Some(s) = apply_packet(&mut buf, dis, m) {
            changed = true;
            res.applied.push(s);
        }
    }

    if drop_original && res.packets.is_empty() {
        // Отброс без генерации — оригинал не идёт и ничего не отправляется.
        res.verdict = Verdict::Drop;
        return res;
    }

    if !changed {
        // Были только трафик-вердикты (drop/rst/repeats/delay/ifout/fwmark) —
        // пакет не правился, но воздествие всё равно есть.
        res.verdict = if drop_original { Verdict::Drop } else { Verdict::Modify };
        if res.packets.is_empty() {
            res.packets.push(strip_eth(&buf, dis.l3_off));
        }
        return res;
    }

    // Суммы устарели после правки полей — пересчитываем функциями либы.
    if !traffic.contains(&TrafficModifier::KeepSum) {
        zapret::fix_checksums(&mut buf, dis.proto, dis.l3_off, dis.l4_off, dis.transport_len);
    }

    res.verdict = if drop_original { Verdict::Drop } else { Verdict::Modify };
    if res.packets.is_empty() {
        res.packets.push(strip_eth(&buf, dis.l3_off));
    }
    res
}

/// Срезать Ethernet-заголовок: либинговый `rawsend` ждёт чистый L3-пакет.
fn strip_eth(buf: &[u8], l3_off: usize) -> Vec<u8> {
    if l3_off >= buf.len() {
        return buf.to_vec();
    }
    buf[l3_off..].to_vec()
}

/// Совпадает ли тип L7-пейлоада пакета с аргументами `payload=`.
///
/// Направление (`dir=`) на урвне демона не режется: сниффер видит обе стороны
/// интерфейса, а направление в nfqws2 задаётся опциями `--in-range/--out-range`
/// в сгенерированном профиле.
fn payload_matches(traffic: &[TrafficModifier], dis: &ZapretDissect) -> bool {
    for m in traffic.iter() {
        if let TrafficModifier::Payload(list) = m {
            if list.is_empty() {
                continue;
            }
            return list.contains(&dis.l7payload);
        }
    }
    true
}

// ---------------------------------------------------------------------------
// Правки отдельного пакета (уровень PacketModifier)
// ---------------------------------------------------------------------------

/// Применить один пакет-модификатор к буферу. Возвращает строку применённого
/// аргумента, если правка действительно сделана (иначе None).
fn apply_packet(buf: &mut Vec<u8>, dis: &ZapretDissect, m: &PacketModifier) -> Option<String> {
    let l3 = dis.l3_off;
    let l4 = dis.l4_off;
    if l3 + IP4_HDR_LEN > buf.len() {
        return None;
    }

    match m {
        PacketModifier::IpTtl(n) => {
            buf[l3 + IP_TTL_OFF] = *n;
            Some(m.as_str())
        }
        // IPv6 в перехвате сниффера нет (BPF-фильтр `ip`), править нечего.
        PacketModifier::Ip6Ttl(_) => None,
        PacketModifier::IpId { policy, .. } => {
            let cur = read_be16(buf, l3 + IP_ID_OFF);
            let next = match policy {
                IpIdPolicy::Seq => cur.wrapping_add(1),
                IpIdPolicy::Rnd => rand_u16(),
                IpIdPolicy::Zero => 0,
                IpIdPolicy::None => return None,
            };
            write2(buf, l3 + IP_ID_OFF, next);
            Some(m.as_str())
        }
        // Фрагментация добовляет пакеты — обрабатывается в `apply()` отдельно.
        PacketModifier::IpFrag { .. } => None,
        PacketModifier::TcpSeq(n) => add_tcp_u32(buf, l4, TCP_SEQ_OFF, *n, "seq"),
        PacketModifier::TcpAck(n) => add_tcp_u32(buf, l4, TCP_ACK_OFF, *n, "ack"),
        PacketModifier::TcpTs(n) => shift_tcp_ts(buf, l4, *n),
        PacketModifier::TcpFlagsSet(list) => set_flags(buf, l4, list, true),
        PacketModifier::TcpFlagsUnset(list) => set_flags(buf, l4, list, false),
        PacketModifier::Wsize { wsie, scale } => {
            write2(buf, l4 + TCP_WIN_OFF, *wsie);
            if let Some(sc) = scale {
                // Scale-опция: либа разрешает только уменьшение фактора.
                if let Some(off) = find_tcp_option(buf, l4, TCP_KIND_SCALE) {
                    if *sc < buf[off + 2] {
                        buf[off + 2] = *sc;
                    }
                }
            }
            Some(m.as_str())
        }
        PacketModifier::UdpLen { increment, min, max } => apply_udplen(buf, dis, *increment, min.as_ref(), max.as_ref()),
        PacketModifier::FakeBlob { blob, optional } => apply_fake_blob(buf, dis, blob, *optional),
        PacketModifier::TlsMod { .. } => apply_tls_mod(buf, dis, m),
        PacketModifier::SynHide { magic, ghost } => apply_synhide(buf, l3, l4, magic.as_ref(), ghost.as_ref()),
        PacketModifier::HttpCase { domcase, host_spell } => apply_http_case(buf, dis, *domcase, host_spell.as_ref()),
    }
}

/// Записать два байта в буфер в сетевом порядке.
fn write2(buf: &mut Vec<u8>, off: usize, v: u16) {
    let b = v.to_be_bytes();
    buf[off] = b[0];
    buf[off + 1] = b[1];
}

/// Прочитать два байта из буфера как u16 в сетевом порядке.
fn read_be16(buf: &[u8], off: usize) -> u16 {
    ((buf[off] as u16) << 8) | buf[off + 1] as u16
}

/// Прибавить `delta` к 32-битному полю TCP (seq/ack) в сетевом порядке.
fn add_tcp_u32(buf: &mut Vec<u8>, l4: usize, off: usize, delta: i32, name: &str) -> Option<String> {
    if l4 + off + 4 > buf.len() {
        return None;
    }
    let mut cur = 0u32;
    for i in 0..4 {
        cur = (cur << 8) | buf[l4 + off + i] as u32;
    }
    let next = (cur as i64).wrapping_add(delta as i64) as u32;
    for i in 0..4 {
        buf[l4 + off + i] = ((next >> (24 - i * 8)) & 0xff) as u8;
    }
    Some(format!("tcp_{}={}", name, delta))
}

/// Сдвинуть значение TCP timestamp опции на `delta`.
fn shift_tcp_ts(buf: &mut Vec<u8>, l4: usize, delta: i32) -> Option<String> {
    let off = find_tcp_option(buf, l4, TCP_KIND_TS)?;
    if off + 6 > buf.len() {
        return None;
    }
    let mut cur = 0u32;
    for i in 0..4 {
        cur = (cur << 8) | buf[off + 2 + i] as u32;
    }
    let next = (cur as i64).wrapping_add(delta as i64) as u32;
    for i in 0..4 {
        buf[off + 2 + i] = ((next >> (24 - i * 8)) & 0xff) as u8;
    }
    Some("tcp_ts".to_string())
}

/// Найти смещение TCP-опции по кинду (данные опций идут сразу после 20 байт
/// базового заголовка).
fn find_tcp_option(buf: &[u8], l4: usize, kind: u8) -> Option<usize> {
    let mut off = l4 + TCP_HDR_LEN;
    while off + 1 < buf.len() {
        let k = buf[off];
        if k == TCP_KIND_NOOP {
            off += 1;
            continue;
        }
        if k == 0 {
            return None; // EOL — дальше опций нет
        }
        let len = buf[off + 1] as usize;
        if len < 2 || off + len > buf.len() {
            return None;
        }
        if k == kind {
            return Some(off);
        }
        off += len;
    }
    None
}

/// Выставить или снять флаги TCP по списку их имён.
fn set_flags(buf: &mut Vec<u8>, l4: usize, list: &[String], set: bool) -> Option<String> {
    let mut mask = 0u8;
    for f in list.iter() {
        mask |= match f.to_lowercase().as_str() {
            "fin" => TH_FIN,
            "syn" => TH_SYN,
            "rst" => TH_RST,
            "psh" | "push" => TH_PUSH,
            "ack" => TH_ACK,
            "urg" => TH_URG,
            "ece" => TH_ECE,
            "cwr" => TH_CWR,
            _ => 0,
        };
    }
    if mask == 0 || l4 + TCP_FLAGS_OFF >= buf.len() {
        return None;
    }
    if set {
        buf[l4 + TCP_FLAGS_OFF] |= mask;
    } else {
        buf[l4 + TCP_FLAGS_OFF] &= !mask;
    }
    Some(if set { "tcp_flags_set" } else { "tcp_flags_unset" }.to_string())
}

/// Случайный u16 для политики `ip_id=rnd`.
fn rand_u16() -> u16 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as u32;
    let mut seed = secs ^ 0x9e37_79b9;
    seed ^= seed << 13;
    seed ^= seed >> 17;
    seed ^= seed << 5;
    (seed & 0xffff) as u16
}

/// Изменить длину UDP пейлоада (`udplen:increment=N[:min=A][:max=B]`).
fn apply_udplen(buf: &mut Vec<u8>, dis: &ZapretDissect, increment: i32, min: Option<&u16>, max: Option<&u16>) -> Option<String> {
    if dis.proto != 17 || dis.l4_off + UDP_LEN_OFF + 2 > buf.len() {
        return None;
    }
    let l4 = dis.l4_off;
    let ulen = read_be16(buf, l4 + UDP_LEN_OFF);
    let mut delta = increment as i64;
    // min/max ограничивают итоговую длину L4-части.
    if let Some(mn) = min {
        let floor = *mn as i64;
        if (ulen as i64) + delta < floor {
            delta = floor - ulen as i64;
        }
    }
    if let Some(mx) = max {
        let ceil = *mx as i64;
        if (ulen as i64) + delta > ceil {
            delta = ceil - ulen as i64;
        }
    }
    if delta == 0 {
        return None;
    }

    if delta > 0 {
        let add = delta as usize;
        for _ in 0..add {
            buf.push(0);
        }
        write2(buf, l4 + UDP_LEN_OFF, ulen.wrapping_add(add as u16));
    } else {
        let sub = (-delta) as usize;
        if dis.payload_off + sub > buf.len() {
            return None;
        }
        buf.drain(dis.payload_off..dis.payload_off + sub);
        write2(buf, l4 + UDP_LEN_OFF, ulen.wrapping_sub(sub as u16));
    }
    set_ip_len(buf, dis.l3_off, (buf.len() - dis.l3_off) as u16);
    Some("udplen:increment".to_string())
}

/// Подставить блоб вместо пейлоада (`fake:blob=<блоб>[:optional]`).
fn apply_fake_blob(buf: &mut Vec<u8>, dis: &ZapretDissect, blob: &str, optional: bool) -> Option<String> {
    // `optional` — пропустить стратегию, если блоб отсутствует.
    let data = resolve_blob(blob)?;
    if dis.payload_off > buf.len() {
        return None;
    }
    buf.drain(dis.payload_off..buf.len());
    buf.extend_from_slice(&data);
    resync_lengths(buf, dis);
    Some("fake:blob".to_string())
}

/// Резолвнуть блоб-слепк пакета: `0xHEX` прямо в аргументе или файл из
/// каталога блобов zapret2 (`DEFAULT_BLOB_DIR`).
pub fn resolve_blob(blob: &str) -> Option<Vec<u8>> {
    let b = blob.trim();
    if let Some(hex) = b.strip_prefix("0x") {
        return parse_hex(hex);
    }
    let path = format!("{}/{}.bin", DEFAULT_BLOB_DIR, b);
    match std::fs::read(&path) {
        Ok(d) => Some(d.to_vec()),
        Err(_) => None,
    }
}

/// Разобрать строку шестнадцатеричных цифр в байты.
fn parse_hex(hex: &str) -> Option<Vec<u8>> {
    let h: Vec<u8> = hex.bytes().filter(|c| c.is_ascii_hexdigit()).collect();
    if h.is_empty() || h.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < h.len() {
        let hi = (h[i] as char).to_digit(16)?;
        let lo = (h[i + 1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
        i += 2;
    }
    Some(out)
}

/// Пересинхронизировать длины IPv4 и UDP после правки размера пейлоада.
fn resync_lengths(buf: &mut Vec<u8>, dis: &ZapretDissect) {
    if dis.proto == 17 && dis.l4_off + UDP_LEN_OFF <= buf.len() {
        write2(buf, dis.l4_off + UDP_LEN_OFF, (buf.len() - dis.l4_off) as u16);
    }
    set_ip_len(buf, dis.l3_off, (buf.len() - dis.l3_off) as u16);
}

/// Записать общую длину IPv4 в сетевом порядке.
fn set_ip_len(buf: &mut Vec<u8>, l3: usize, v: u16) {
    if l3 + IP_LEN_OFF + 2 <= buf.len() {
        write2(buf, l3 + IP_LEN_OFF, v);
    }
}

/// TLS-моды к пейлоаду — через функции либы `TLSMod_parse_list`/`TLSMod`.
fn apply_tls_mod(buf: &mut Vec<u8>, dis: &ZapretDissect, m: &PacketModifier) -> Option<String> {
    let mut rnd = false;
    let mut rnsni = false;
    let mut sni: Option<&String> = None;
    let mut dupsid = false;
    let mut padencap = false;
    if let PacketModifier::TlsMod { rnd: r, rnsni: rs, sni: s, dupsid: d, padencap: p } = m {
        rnd = *r;
        rnsni = *rs;
        sni = s.as_ref();
        dupsid = *d;
        padencap = *p;
    }
    let mut modlist = String::new();
    if rnd {
        modlist.push_str("rnd");
    }
    if rnsni {
        modlist.push_str("rndsni");
    }
    if let Some(s) = sni {
        modlist.push_str(&format!("sni={}", s));
    }
    if dupsid {
        modlist.push_str("dupsid");
    }
    if padencap {
        modlist.push_str("padencap");
    }
    if modlist.is_empty() {
        return None;
    }
    if dis.payload_off >= buf.len() || buf[dis.payload_off..].is_empty() {
        return None;
    }

    let mut st = unsafe { std::mem::zeroed::<FakeTlsMod>() };
    if !unsafe { zapret::TLSMod_parse_list(modlist.as_ptr().cast(), &mut st) } {
        return None;
    }
    let src = &buf[dis.payload_off..];
    let mut out: Vec<u8> = vec![0u8; TLS_MOD_BUF];
    let mut out_len: usize = 0;
    let ok = unsafe {
        zapret::TLSMod(&st, src.as_ptr().cast(), src.len(), out.as_mut_ptr().cast(), &mut out_len, TLS_MOD_BUF)
    };
    if !ok || out_len == 0 {
        return None;
    }
    buf.drain(dis.payload_off..buf.len());
    buf.extend_from_slice(&out[..out_len]);
    resync_lengths(buf, dis);
    Some(m.as_str())
}

/// Скрыть SYN от DPI (`synhide`): снятие флага SYN, magic в заголовок и
/// опциональный «призрачный» TTL.
fn apply_synhide(buf: &mut Vec<u8>, l3: usize, l4: usize, magic: Option<&String>, ghost: Option<&u8>) -> Option<String> {
    if l4 + TCP_FLAGS_OFF >= buf.len() {
        return None;
    }
    let had_syn = (buf[l4 + TCP_FLAGS_OFF] & TH_SYN) != 0;
    buf[l4 + TCP_FLAGS_OFF] &= !TH_SYN;
    if let Some(ttl) = ghost {
        if l3 + IP_TTL_OFF < buf.len() {
            buf[l3 + IP_TTL_OFF] = *ttl;
        }
    }
    if let Some(m) = magic {
        // Magic пишем в байт сразу за базовым TCP-заголовком — место, которое
        // DPI обычно не смотрит (аналог `synhide:magic=` из zapret-obfs.lua).
        let code = match m.to_lowercase().as_str() {
            "x2" => 1u8,
            "urp" => 2,
            "opt" => 3,
            "tsecr" => 4,
            _ => 0,
        };
        if code != 0 && l4 + TCP_HDR_LEN < buf.len() {
            buf[l4 + TCP_HDR_LEN] = code;
        }
    }
    if had_syn {
        Some("synhide".to_string())
    } else {
        None
    }
}

/// HTTP-тамперинг: регистр домена в URL и написание заголовка Host.
fn apply_http_case(buf: &mut Vec<u8>, dis: &ZapretDissect, domcase: bool, host_spell: Option<&String>) -> Option<String> {
    if dis.payload_off >= buf.len() {
        return None;
    }
    let text = String::from_utf8_lossy(&buf[dis.payload_off..]).to_string();
    let mut new = text.clone();

    if let Some(spell) = host_spell {
        // `http_hostcase:spell=` — замена написание заголовка Host.
        if let Some(pos) = new.find("Host:") {
            let tail = new.split_at(pos + 5).1.trim();
            let word: String = tail.chars().take_while(|c| !c.is_whitespace()).collect();
            if !word.is_empty() {
                new = new.replace(&word, spell).to_string();
            }
        }
    }
    if domcase {
        // `http_domcase` — верхний регистр домена в URL.
        if let Some(pos) = new.find("://") {
            let rest = new.split_at(pos + 3).1;
            let end = rest.find("/").unwrap_or(rest.len());
            let host = rest.split_at(end).0.to_string();
            if !host.is_empty() {
                new = new.replace(&host, &host.to_uppercase()).to_string();
            }
        }
    }

    if new == text {
        return None;
    }
    buf.drain(dis.payload_off..buf.len());
    buf.extend_from_slice(new.as_bytes());
    resync_lengths(buf, dis);
    Some("http_case".to_string())
}

// ---------------------------------------------------------------------------
// Генерация пакетов: RST и IP-фрагменты
// ---------------------------------------------------------------------------

/// Сгенерировать RST (или RST,ACK) вместо пакета цели — аналог стратегий
/// `rst` / `rst:rstack`. Адреса и порты инвертируются, seq/ack меняются
/// местами, флаги ставятся RST (+ACK).
fn build_rst(eth: &[u8], dis: &ZapretDissect, rstack: bool) -> Option<Vec<u8>> {
    let l3 = dis.l3_off;
    let l4 = dis.l4_off;
    if l3 + IP4_HDR_LEN > eth.len() || dis.proto != 6 || l4 + TCP_HDR_LEN > eth.len() {
        return None;
    }
    let mut out = strip_eth(eth, l3);
    // Внутри срезанного L3-пакета TCP начинается не на `l4`, а на `l4 - l3`.
    let t = l4 - l3;

    // Инвертируем адреса (12..16 src, 16..20 dst в IPv4).
    for i in 0..4 {
        let x = out[12 + i];
        out[12 + i] = out[16 + i];
        out[16 + i] = x;
    }
    // Инвертируем порты TCP.
    for i in 0..2 {
        let x = out[t + i];
        out[t + i] = out[t + 2 + i];
        out[t + 2 + i] = x;
    }

    // seq <-> ack: RST от сервера несёт seq = старый ack.
    for i in 0..4 {
        let x = out[t + 4 + i];
        out[t + 4 + i] = out[t + 8 + i];
        out[t + 8 + i] = x;
    }

    // Флаги: RST, опционально ACK. Окно обнуляется.
    out[t + TCP_FLAGS_OFF] = TH_RST | if rstack { TH_ACK } else { 0 };
    write2(&mut out, t + TCP_WIN_OFF, 0);
    let len = out.len() as u16;
    set_ip_len(&mut out, 0, len);
    zapret::fix_checksums(&mut out, dis.proto, 0, t, dis.transport_len);
    Some(out)
}

/// IP-фрагментация IPv4 (`ipfrag[=func][:ipfrag_disorder][:ipfrag_pos_tcp=N]`).
///
/// Пакет разбивается на два фрагмента по позиции `pos` (дефолт 32, кратна 8):
/// первый несёт заголовок и первые байты данных с флагом MF, второй — остальное
/// со смещением. При `ipfrag_disorder` фрагменты идут в обратном порядке.
fn apply_ipfrag(buf: &[u8], dis: &ZapretDissect, pos: Option<u16>, disorder: bool) -> Vec<Vec<u8>> {
    let l3 = dis.l3_off;
    if dis.proto != 6 || l3 + IP4_HDR_LEN > buf.len() {
        return Vec::new();
    }
    // Позиция фрага для TCP — дефолт 32, должна быть кратна 8.
    let mut pos = pos.unwrap_or(32u16) as usize;
    if pos % 8 != 0 {
        pos = (pos / 8) * 8;
    }
    if pos == 0 {
        pos = 8;
    }
    let ip_len = ((buf[l3 + 2] as usize) << 8) | buf[l3 + 3] as usize;
    if l3 + ip_len > buf.len() || ip_len <= pos + IP4_HDR_LEN {
        return Vec::new();
    }

    let mut first = strip_eth(buf, l3);
    let mut second: Vec<u8> = Vec::new();

    // Второй фрагмент: тот же заголовок, смещение в 8-байтных словах, MF снят.
    second.extend_from_slice(&first[..IP4_HDR_LEN]);
    write2(&mut second, 2, (ip_len - pos) as u16);
    write2(&mut second, 6, ((pos / 8) as u16) << 3);
    second.extend_from_slice(&first[IP4_HDR_LEN + pos..]);
    zapret::fix_checksums(&mut second, dis.proto, 0, dis.l4_off - l3, ip_len - pos);

    // Первый фрагмент: данные до позиции; флаг MF живёт в поле flags/offset
    // (байты 6-7), а не в поле длины.
    first.drain(IP4_HDR_LEN + pos..);
    write2(&mut first, 2, ip_len as u16);
    write2(&mut first, 6, 0x2000);
    zapret::fix_checksums(&mut first, dis.proto, 0, dis.l4_off - l3, pos + IP4_HDR_LEN);

    if disorder {
        vec![second, first]
    } else {
        vec![first, second]
    }
}

// ---------------------------------------------------------------------------
// Конфиг-урвень: маппинг аргументов в стратегий `--lua-desync`
// ---------------------------------------------------------------------------

/// Маппинг аргументов списков в аргументы Lua-стратегий zapret2.
///
/// Возвращает список аргументов вида `drop`, `rst:rstack`, `send:delay=150`,
/// `ip_ttl=55`, `tcp_seq=10`, ... — тот же формат, что ждёт `--lua-desync`.
/// Фильтры `dir=`/`payload=` и сырые воздествия (`repeats`, `ifout`, `fwmark`,
/// `badsum`, `keepsum`) идут общими аргументами инстанса.
pub fn desync_args(traffic: &[TrafficModifier], packets: &[PacketModifier]) -> Vec<String> {
    let mut out = Vec::new();

    // Аргументы урвне сессии/потока.
    for m in traffic.iter() {
        match m {
            TrafficModifier::Dir(_) | TrafficModifier::Payload(_) => out.push(m.as_str()),
            TrafficModifier::Repeats(n) => out.push(format!("repeats={}", n)),
            TrafficModifier::Delay(ms) => out.push(format!("send:delay={}", ms)),
            TrafficModifier::Drop => out.push("drop".to_string()),
            TrafficModifier::Rst { rstack } => {
                out.push(if *rstack { "rst:rstack".to_string() } else { "rst".to_string() })
            }
            TrafficModifier::BadSum => out.push("badsum".to_string()),
            TrafficModifier::KeepSum => out.push("keepsum".to_string()),
            TrafficModifier::IfOut(i) => out.push(format!("ifout={}", i)),
            TrafficModifier::FwMark(mk) => out.push(format!("fwmark=0x{:x}", mk)),
        }
    }

    // Пакет-модификаторы — это стандартные аргументы модификации заголовка
    // (раздел 5 реестра методов воздествия), их либа ест сам.
    for m in packets.iter() {
        out.push(m.as_str());
    }
    out
}

/// Собрать одну строку `--lua-desync=func:args` из аргументов списков.
///
/// Функция берётся по первому воздествующему аргументу (drop/rst/send), иначе
/// — `pktmod` (применить модификации к текущему пакету без генерации новых).
pub fn lua_desync(traffic: &[TrafficModifier], packets: &[PacketModifier]) -> String {
    let args = desync_args(traffic, packets);
    if args.is_empty() {
        return String::new();
    }
    let func = if traffic.contains(&TrafficModifier::Drop) {
        "drop"
    } else if traffic.iter().any(|m| matches!(m, TrafficModifier::Rst { .. })) {
        "rst"
    } else if traffic.iter().any(|m| matches!(m, TrafficModifier::Delay(_))) {
        "send"
    } else {
        "pktmod"
    };
    // Для drop/rst/send имя функции уже вошло в первый аргумент — не дублируем.
    let mut rest = args;
    if func != "pktmod" {
        rest.drain(0..1);
    }
    if rest.is_empty() {
        return format!("--lua-desync={}", func);
    }
    format!("--lua-desync={}:{}", func, rest.join(":"))
}

/// Сгенерировать профиль nfqws2 из обоих списков воздествия.
///
/// На каждый уникльный набор аргументов — свой инстанс `--lua-desync`; цели
/// списков уходят в хостлисты (`--ipset-ip` / `--hostlist-domains`), которые
/// nfqws2 перезагружает по SIGHUP без разрыва сессий.
pub fn render_profile(ip: &IpModifierList, domains: &DomainModifierList) -> String {
    let mut out = String::from("-- Профиль nfqws2, сгенерирован из списков воздествия zapret-ai\n");
    out.push_str("-- lua-библиотеки и вердикты — из либы zapret2\n");
    out.push_str("--lua-init=@/opt/zapret2/lua/zapret-lib.lua\n");

    // Уникльный набор аргументов -> инстанс десинхронизации с его целями.
    let mut seen: Vec<String> = Vec::new();
    for e in ip.iter() {
        let args = desync_args(e.traffic.as_slice(), e.packets.as_slice());
        if args.is_empty() {
            continue;
        }
        let key = args.join(":");
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push_str(&format!("{}:targets={}\n", lua_desync(e.traffic.as_slice(), e.packets.as_slice()), e.ip));
    }
    for e in domains.iter() {
        let args = desync_args(e.traffic.as_slice(), e.packets.as_slice());
        if args.is_empty() {
            continue;
        }
        let key = args.join(":");
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        out.push_str(&format!("{}:targets={}\n", lua_desync(e.traffic.as_slice(), e.packets.as_slice()), e.domain));
    }

    // Цели списков — в хостлисты движка.
    if ip.len() > 0 {
        let ips: Vec<String> = ip.iter().map(|e| e.ip.to_string()).collect();
        out.push_str(&format!("--ipset-ip={}\n", ips.join(",")));
    }
    if domains.len() > 0 {
        let ds: Vec<String> = domains.iter().map(|e| e.domain.clone()).collect();
        out.push_str(&format!("--hostlist-domains={}\n", ds.join(",")));
    }
    out
}

// ---------------------------------------------------------------------------
// Рантайм-движок: списки + применение к пакетам + отправка через либу
// ---------------------------------------------------------------------------

/// Счётчики воздествия движка (для лога наблюдения).
#[derive(Debug, Clone, Default)]
pub struct ModifyStats {
    pub applied: u64,
    pub dropped: u64,
    pub sent_packets: u64,
    pub send_fails: u64,
}

/// Движок модификации: держит оба списка воздествия и применяет их к каждому
/// пакету, который даёт сниффер. Изменения списков видны сразу (тот же паттерн
/// `Arc<Mutex<..>>`, что у реестра портов и БД), перезапуск не надобен.
pub struct ModifierEngine {
    ips: Arc<Mutex<IpModifierList>>,
    domains: Arc<Mutex<DomainModifierList>>,
    stats: Arc<Mutex<ModifyStats>>,
}

impl ModifierEngine {
    /// Создать движок с уже загруженными списками.
    pub fn new(ips: IpModifierList, domains: DomainModifierList) -> Self {
        Self {
            ips: Arc::new(Mutex::new(ips)),
            domains: Arc::new(Mutex::new(domains)),
            stats: Arc::new(Mutex::new(ModifyStats::default())),
        }
    }

    /// Добавити или заменити запись IP-списка.
    pub fn add_ip(&self, ip: Ipv4Addr, traffic: Vec<TrafficModifier>, packets: Vec<PacketModifier>) {
        self.ips.lock().unwrap().add(ip, traffic, packets);
    }

    /// Добавити или заменити запись домен-списка.
    pub fn add_domain(&self, domain: &str, traffic: Vec<TrafficModifier>, packets: Vec<PacketModifier>) -> bool {
        self.domains.lock().unwrap().add(domain, traffic, packets)
    }

    /// Удалити запись IP-списка.
    pub fn remove_ip(&self, ip: &Ipv4Addr) -> bool {
        self.ips.lock().unwrap().remove(ip)
    }

    /// Удалити запись домен-списка.
    pub fn remove_domain(&self, domain: &str) -> bool {
        self.domains.lock().unwrap().remove(domain)
    }

    /// Сколько записей в обоих списках.
    pub fn entries(&self) -> usize {
        self.ips.lock().unwrap().len() + self.domains.lock().unwrap().len()
    }

    /// Снаток IP-списка (для генерации профиля движка).
    pub fn ips_list(&self) -> IpModifierList {
        self.ips.lock().unwrap().clone()
    }

    /// Снаток домен-списка (для генерации профиля движка).
    pub fn domains_list(&self) -> DomainModifierList {
        self.domains.lock().unwrap().clone()
    }

    /// Сохранить оба списка на диск (атомарная запись, как в `lists.rs`).
    pub fn save_lists(&self, ip_path: &str, domain_path: &str) -> anyhow::Result<()> {
        self.ips.lock().unwrap().save_to(ip_path)?;
        self.domains.lock().unwrap().save_to(domain_path)
    }

    /// Фоновая задача автосохранения: писать оба списка воздествия на второй
    /// диск каждые `SAVE_INTERVAL` секунд (аналогия `PortMonitor::save_loop`).
    pub async fn save_loop(&self, ip_path: &str, domain_path: &str) {
        self.save_loop_every(SAVE_INTERVAL, ip_path, domain_path).await
    }

    /// Тот же цикл автосохранения с явным перыодом. Интервал вынесен в
    /// параметр, чтобы тест мог прогнать цикл без реального ожидания 300 сек
    /// (фичя `test-util` у токдио для `time::pause` в этом проекте не включена).
    ///
    /// Ошибка записи не роняет цикл — демон не должен падать из-за недоступного
    /// диска; каждая итерация пишется в лог как `warn!`.
    pub async fn save_loop_every(&self, interval: Duration, ip_path: &str, domain_path: &str) {
        loop {
            tokio::time::sleep(interval).await;
            match self.save_lists(ip_path, domain_path) {
                Ok(()) => debug!(
                    "Списки воздествия автосохранены: {} и {}",
                    ip_path,
                    domain_path
                ),
                Err(e) => warn!("Сохранение списков воздествия: {}", e),
            }
        }
    }

    /// Снатоки воздествия.
    pub fn stats(&self) -> ModifyStats {
        self.stats.lock().unwrap().clone()
    }

    /// Найти аргументы для цели пакета: сперва точный IP, потом домен из TLS
    /// SNI / HTTP Host.
    fn modifiers_for(&self, ip: Option<&Ipv4Addr>, host: Option<&String>) -> Option<(Vec<TrafficModifier>, Vec<PacketModifier>)> {
        if let Some(addr) = ip {
            if let Some(e) = self.ips.lock().unwrap().get(addr) {
                return Some((e.traffic.clone(), e.packets.clone()));
            }
        }
        if let Some(h) = host {
            if let Some(e) = self.domains.lock().unwrap().get(h) {
                return Some((e.traffic.clone(), e.packets.clone()));
            }
        }
        None
    }

    /// Применить аргументы списков к пакету и, если вердикт не `Pass`,
    /// отправити изменённые пакеты через либинговый `rawsend`.
    ///
    /// При пустых списках — `Pass` без всяких вызовов либы.
    pub fn process(&self, eth: &[u8], dis: &ZapretDissect) -> Verdict {
        let args = match self.modifiers_for(dis.dst_ip.as_ref(), dis.host.as_ref()) {
            Some(a) => a,
            None => return Verdict::Pass,
        };

        let res = apply(eth, dis, args.0.as_slice(), args.1.as_slice());
        match res.verdict {
            Verdict::Pass => Verdict::Pass,
            Verdict::Drop => {
                self.stats.lock().unwrap().dropped += 1;
                debug!("Воздествие: отброс пакета цели ({} аргументов)", res.applied.len());
                Verdict::Drop
            }
            Verdict::Modify => {
                self.stats.lock().unwrap().applied += 1;
                self.send_all(&res);
                Verdict::Modify
            }
        }
    }

    /// Отправить все пакеты результата через либу, с учётом повторов и
    /// перередиделенного интерфейса.
    fn send_all(&self, res: &ModificationResult) {
        let times = if res.repeats == 0 { 1 } else { res.repeats as usize };
        for p in res.packets.iter() {
            for _ in 0..times {
                if zapret::raw_send_l3(p, res.fwmark, res.ifout.as_ref()) {
                    self.stats.lock().unwrap().sent_packets += 1;
                } else {
                    self.stats.lock().unwrap().send_fails += 1;
                    warn!("Либа zapret2 не отправла модифицированный пакет ({} байт)", p.len());
                }
            }
        }
    }
}