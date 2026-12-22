//! Интеграция с библиотеками zapret2 (nfq2): диссекция пакетов, резолвинг
//! домена из TLS SNI / HTTP Host, опознание L7-протокола и типа пейлоада,
//! разбор L3/L4 заголовков (адреса, порты, TCP-флаги).
//!
//! Либа собиралась из исходников /opt/zapret2/nfq2 в libzapret2a.a
//! (см. build.rs). Сырые прототипы повторяют реальные заголовки либы:
//! `struct dissect` из nfq2/darkmagic.h, `struct ip` из netinet/ip.h,
//! `struct tcphdr` из netinet/tcp.h, `struct udphdr` из netinet/udp.h.

use std::os::raw::{c_char, c_int, c_uchar};
use std::sync::OnceLock;

type COsSizeT = usize;
type CUInt16T = u16;
type CUInt32T = u32;
use std::os::raw::c_void;

// ---------------------------------------------------------------------------
// Сырые прототипы и реплики структур zapret2
// ---------------------------------------------------------------------------

/// Реплика `struct in_addr` (netinet/in.h): один IPv4-адрес в сетевом порядке.
#[repr(C)]
pub struct InAddr {
    pub s_addr: CUInt32T,
}

/// Реплика `struct ip` (netinet/ip.h).
#[repr(C)]
pub struct Ip4Hdr {
    /// Младший байт: `ip_hl:4 | ip_v:4` на литл-эндане
    pub v_hl: c_uchar,
    pub ip_tos: c_uchar,
    pub ip_len: CUInt16T,
    pub ip_id: CUInt16T,
    pub ip_off: CUInt16T,
    pub ip_ttl: c_uchar,
    pub ip_p: c_uchar,
    pub ip_sum: CUInt16T,
    pub ip_src: InAddr,
    pub ip_dst: InAddr,
}

/// Реплика `struct tcphdr` (netinet/tcp.h).
#[repr(C)]
pub struct TcpHdr {
    pub th_sport: CUInt16T,
    pub th_dport: CUInt16T,
    pub th_seq: CUInt32T,
    pub th_ack: CUInt32T,
    /// Младший нибл — data offset, старший — неиспользуемый
    pub x_off: c_uchar,
    pub th_flags: c_uchar,
    pub th_win: CUInt16T,
    pub th_sum: CUInt16T,
    pub th_urp: CUInt16T,
}

/// Реплика `struct udphdr` (netinet/udp.h).
#[repr(C)]
pub struct UdpHdr {
    pub uh_sport: CUInt16T,
    pub uh_dport: CUInt16T,
    pub uh_ulen: CUInt16T,
    pub uh_sum: CUInt16T,
}

/// Реплика `struct dissect` из nfq2/darkmagic.h.
#[repr(C)]
pub struct Dissect {
    pub data_pkt: *const c_uchar,
    pub len_pkt: COsSizeT,
    pub ip: *const Ip4Hdr,
    pub ip6: *const c_void,
    pub len_l3: COsSizeT,
    pub proto: c_uchar,
    pub tcp: *const TcpHdr,
    pub udp: *const UdpHdr,
    pub icmp: *const c_void,
    pub len_l4: COsSizeT,
    pub transport_len: COsSizeT,
    pub data_payload: *const c_uchar,
    pub len_payload: COsSizeT,
    pub frag: bool,
    pub frag_off: CUInt16T,
}

/// TCP-флаги из netinet/tcp.h.
pub const TH_FIN: u8 = 0x01;
pub const TH_SYN: u8 = 0x02;
pub const TH_RST: u8 = 0x04;
pub const TH_PUSH: u8 = 0x08;
pub const TH_ACK: u8 = 0x10;
pub const TH_URG: u8 = 0x20;

/// Реплика `struct fake_tls_mod` из nfq2/protocol.h — для функций `TLSMod*`.
#[repr(C)]
pub struct FakeTlsMod {
    pub sni: [c_char; 256],
    pub mod_: u32,
}

extern "C" {
    /// Диссекция L3/L4 пакета из сырых байтов (без Ethernet-заголовка).
    pub fn proto_dissect_l3l4(
        data: *const c_uchar,
        len: COsSizeT,
        dis: *mut Dissect,
        no_payload_check: bool,
    );

    /// Диссекция пакета с Ethernet-заголовком (либа срежет его сама).
    pub fn zapret_dissect_eth(
        data: *const c_uchar,
        len: COsSizeT,
        dis: *mut Dissect,
        no_payload_check: bool,
    );

    /// Извлечение домена из пейлоада (TLS SNI или HTTP Host). Возвращает длину.
    pub fn zapret_extract_host(
        payload: *const c_uchar,
        len: COsSizeT,
        out: *mut c_char,
        out_cap: COsSizeT,
    ) -> c_int;

    /// Имя L7-протокола по его коду (`t_l7proto`).
    pub fn l7proto_str(l7: c_int) -> *const c_char;

    /// Имя типа L7-пейлоада по его коду (`t_l7payload`).
    pub fn l7payload_str(l7p: c_int) -> *const c_char;

    /// Извлечение домена из TLS ClientHello (SNI).
    pub fn TLSHelloExtractHost(
        data: *const c_uchar,
        len: COsSizeT,
        host: *mut c_char,
        len_host: COsSizeT,
        b_partial_is_ok: bool,
    ) -> bool;

    /// Извлечение домена из HTTP-запроса (заголок Host).
    pub fn HttpExtractHost(data: *const c_uchar, len: COsSizeT, host: *mut c_char, len_host: COsSizeT) -> bool;

    /// Является ли пейлоад DNS-запросом.
    pub fn IsDNSQuery(data: *const c_uchar, len: COsSizeT) -> bool;

    /// Является ли пейлоад TLS ClientHello.
    pub fn IsTLSClientHello(data: *const c_uchar, len: COsSizeT, b_partial_is_ok: bool) -> bool;

    /// Является ли пейлоад HTTP-запросом.
    pub fn IsHttp(data: *const c_uchar, len: COsSizeT) -> bool;

    /// Является ли пейлоад QUIC Initial.
    pub fn IsQUICInitial(data: *const c_uchar, len: COsSizeT) -> bool;

    /// Является ли пейлоад DNS-ответом.
    pub fn IsDNSResponse(data: *const c_uchar, len: COsSizeT) -> bool;

    /// Является ли пейлоад TLS ServerHello.
    pub fn IsTLSServerHello(data: *const c_uchar, len: COsSizeT, b_partial_is_ok: bool) -> bool;

    /// Является ли пейлоад HTTP-ответом.
    pub fn IsHttpReply(data: *const c_uchar, len: COsSizeT) -> bool;

    /// HTTP-код ответа (0, если не HTTP-ответ).
    ///
    /// Сигнатура либы (`nfq2/protocol.h:107`): `int HttpReplyCode(const
    /// uint8_t *data)` — ОДИН аргумент, длины у неё нет.
    pub fn HttpReplyCode(data: *const c_uchar) -> c_int;

    /// Выглядит ли HTTP-ответ как DPI-редирект блокировки (сигнал ТСПУ).
    ///
    /// Сигнатура либы (`nfq2/protocol.h:109`):
    /// `bool HttpReplyLooksLikeDPIRedirect(const uint8_t *data, size_t len,
    /// const char *host, bool host_is_ip)`. Хост обязателен как аргумент:
    /// внутри либа делает `if (!host || !*host || !IsHttpReply(...)) return
    /// false;` и разименует его по указателю, так что вызов с пропущенным
    /// третьим аргументом читает мусорный указатель и падает сегфолтом.
    pub fn HttpReplyLooksLikeDPIRedirect(
        data: *const c_uchar,
        len: COsSizeT,
        host: *const c_char,
        host_is_ip: bool,
    ) -> bool;

    /// Имя L4-протокола из кода либы (`proto_name`).
    pub fn proto_name(proto: c_uchar) -> *const c_char;

    /// Инициализация глобальных парамов nfqws2.
    pub fn init_params(params: *mut c_void);
}

// ---------------------------------------------------------------------------
// Обёртки для демона
// ---------------------------------------------------------------------------

/// Результат диссекции пакета библиотеками zapret2.
#[derive(Debug, Clone)]
pub struct ZapretDissect {
    /// L4-протокол из `dissect.proto` (6 = TCP, 17 = UDP, 1 = ICMP)
    pub proto: u8,
    /// Имя L4-протокола ("tcp", "udp", "icmp")
    pub proto_name: String,
    /// IPv4-адрес назначения в точечном порядке
    pub dst_ip: Option<std::net::Ipv4Addr>,
    /// Порт назначения (из `tcphdr.th_dport` / `udphdr.uh_dport`, сетевой порядок)
    pub dst_port: Option<u16>,
    /// TCP-флаги сегмента, если это TCP
    pub tcp_flags: Option<u8>,
    /// Имя опознанного L7-протокола ("tls", "http", "quic", "dns", ...)
    pub l7proto: String,
    /// Имя типа L7-пейлоада ("tls_client_hello", "http_req", "dns_query", ...)
    pub l7payload: String,
    /// Домен из SNI / HTTP Host, если найден
    pub host: Option<String>,
    /// Есть ли в пейлоаде данные
    pub has_payload: bool,
    /// HTTP-код ответа, если это HTTP-ответ
    pub http_code: Option<u16>,
    /// Выглядит ли HTTP-ответ как DPI-редирект блокировки (сигнал ТСПУ)
    pub dpi_redirect: bool,
    /// Смещение IPv4-заголовка от начала переданного буфера (0, если буфер
    /// уже начинается с L3). Вычисляется из указателя `dis.ip` либы
    /// относительно `dis.data_pkt` — ручных смещений нет.
    pub l3_off: usize,
    /// Смещение L4-заголовка (TCP/UDP/ICMP) от начала переданного буфера
    pub l4_off: usize,
    /// Смещение пейлоада от начала переданного буфера
    pub payload_off: usize,
    /// Длина L4 (заголовок + пейлоад) — как `dis.transport_len` либы
    pub transport_len: usize,
}

/// Инициализация глобальных парамов либы. Вызывается один раз перед первым
/// использованием диссекции (иначе глобальные таблицы либы не заполнены).
pub fn init() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        // init_params делает memset(params, 0, sizeof(*params)) — null нельзя.
        // Даём завышенно большой выровненый буфер под struct params_s либы.
        let mut buf = [0usize; 16 * 1024];
        unsafe { init_params(buf.as_mut_ptr().cast::<c_void>()) };
    });
}

/// Диссектирует сырой Ethernet-пакет библиотеками zapret2 и опозляет
/// L3/L4, L7-протокол, тип пейлоада и домен.
pub fn dissect_packet(data: &[u8]) -> Option<ZapretDissect> {
    init();

    let mut dis = unsafe { std::mem::zeroed::<Dissect>() };
    unsafe {
        zapret_dissect_eth(data.as_ptr().cast(), data.len(), &mut dis, false);
    }

    // Без валидного L4 либа ничего не разобрали
    if dis.len_l4 == 0 || dis.proto == 0 {
        return None;
    }

    let payload = if dis.data_payload.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(dis.data_payload, dis.len_payload) }
    };

    // Адрес и порт назначения — из заголовков, которые заполнила либа.
    // Указатели либы смотрят в середину пакета (смещение 14 байт после
    // Ethernet), поэтому читаем через read_unaligned.
    let dst_ip = if dis.ip.is_null() {
        None
    } else {
        let ip = unsafe { dis.ip.read_unaligned() };
        Some(std::net::Ipv4Addr::from(ip.ip_dst.s_addr.to_be_bytes()))
    };

    let dst_port = if !dis.tcp.is_null() {
        Some(u16::from_be(unsafe { dis.tcp.read_unaligned() }.th_dport))
    } else if !dis.udp.is_null() {
        Some(u16::from_be(unsafe { dis.udp.read_unaligned() }.uh_dport))
    } else {
        None
    };

    let tcp_flags = if !dis.tcp.is_null() {
        Some(unsafe { dis.tcp.read_unaligned() }.th_flags)
    } else {
        None
    };

    // L7-протокол и тип пейлоада — по функциям опознания либы
    let (l7proto, l7payload) = recognize_l7(payload);

    // Домен из пейлоада (TLS SNI или HTTP Host). Вычисляется ДО проверки
    // DPI-редиректа, потому что либа-функция HttpReplyLooksLikeDPIRedirect
    // принимает хост своим третьим аргументом и разименует его по указателю.
    // Буфер держится отдельно от String, чтобы указатель оставался валидным
    // на время вызова либы.
    let mut host_buf = [0 as c_char; 256];
    let host = if payload.is_empty() {
        None
    } else {
        let got = unsafe { zapret_extract_host(payload.as_ptr().cast(), payload.len(), host_buf.as_mut_ptr(), 256) };
        if got > 0 {
            let s = unsafe { std::ffi::CStr::from_ptr(host_buf.as_ptr()).to_string_lossy() };
            if !s.is_empty() {
                Some(s.to_string())
            } else {
                None
            }
        } else {
            None
        }
    };

    // HTTP-ответ: код и признак DPI-редиректа блокировки — тоже из либы
    let mut http_code = None;
    let mut dpi_redirect = false;
    if !payload.is_empty() && unsafe { IsHttpReply(payload.as_ptr().cast(), payload.len()) } {
        let code = unsafe { HttpReplyCode(payload.as_ptr().cast()) };
        if code > 0 {
            http_code = Some(code as u16);
        }
        // Все четыре аргумента сигнатуры либы обязательны. Хост передаётся
        // тем же буфером, что и для извлечения домена; если домена нет,
        // указатель смотрит на буфер с нулевым байтом и либа вернёт false.
        let host_is_ip = match &host {
            Some(h) => h.chars().all(|c| {
                c.is_ascii_digit()
                    || c == '.'
                    || c == ':'
                    || c == 'x'
                    || c == 'X'
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F')
            }),
            None => false,
        };
        dpi_redirect = unsafe {
            HttpReplyLooksLikeDPIRedirect(
                payload.as_ptr().cast(),
                payload.len(),
                host_buf.as_ptr().cast(),
                host_is_ip,
            )
        };
    }

    // Смещения берём из указателей либы относительно начала буфера — ручных
    // смещений по байтам нет. Если указатель меньше начала буфера (либа дала
    // свой внутренний буфер), смещение считается нулевым.
    let base = dis.data_pkt;
    let off_of = |p: *const c_uchar| -> usize {
        if p.is_null() || base.is_null() || (p as usize) < (base as usize) {
            0
        } else {
            (p as usize) - (base as usize)
        }
    };
    let l3_off = off_of(dis.ip.cast());
    let l4_off = if !dis.tcp.is_null() {
        off_of(dis.tcp.cast())
    } else if !dis.udp.is_null() {
        off_of(dis.udp.cast())
    } else {
        off_of(dis.icmp.cast())
    };
    let payload_off = off_of(dis.data_payload);

    Some(ZapretDissect {
        proto: dis.proto,
        proto_name: lib_proto_name(dis.proto),
        dst_ip,
        dst_port,
        tcp_flags,
        l7proto,
        l7payload,
        host,
        has_payload: !payload.is_empty(),
        http_code,
        dpi_redirect,
        l3_off,
        l4_off,
        payload_off,
        transport_len: dis.transport_len,
    })
}

/// Опознание L7-протокола и типа пейлоада по пейлоаду — через функциии либы.
fn recognize_l7(payload: &[u8]) -> (String, String) {
    if payload.is_empty() {
        return (String::new(), String::new());
    }
    let p = payload.as_ptr().cast();
    let n = payload.len();

    if unsafe { IsTLSClientHello(p, n, true) } {
        return (cstr_to_string(unsafe { l7proto_str(4) }), cstr_to_string(unsafe { l7payload_str(9) }));
    }
    if unsafe { IsHttp(p, n) } {
        return (cstr_to_string(unsafe { l7proto_str(3) }), cstr_to_string(unsafe { l7payload_str(7) }));
    }
    if unsafe { IsQUICInitial(p, n) } {
        // L7_QUIC = 6, L7P_QUIC_INITIAL = 13 (энумы из nfq2/protocol.h)
        return (cstr_to_string(unsafe { l7proto_str(6) }), cstr_to_string(unsafe { l7payload_str(13) }));
    }
    if unsafe { IsDNSQuery(p, n) } {
        // L7_DNS = 12, L7P_DNS_QUERY = 26 (энумы из nfq2/protocol.h)
        return (cstr_to_string(unsafe { l7proto_str(12) }), cstr_to_string(unsafe { l7payload_str(26) }));
    }

    (String::new(), String::new())
}

/// Конвертация C-строки либы в Rust-строку (пустая, если либа вернула null).
fn cstr_to_string(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { std::ffi::CStr::from_ptr(p) }.to_string_lossy().to_string()
}

/// Публичный обёртка имени L4-протокола либы для тестов.
pub fn proto_name_of(proto: u8) -> String {
    lib_proto_name(proto)
}

/// Имя L4-протокола по коду из `dissect.proto` — через либу `proto_name`,
/// с локальным фолбэком, если либа вернула null или пустую строку.
fn lib_proto_name(proto: u8) -> String {
    let s = cstr_to_string(unsafe { proto_name(proto) });
    if !s.is_empty() {
        return s;
    }
    match proto {
        1 => "icmp".to_string(),
        6 => "tcp".to_string(),
        17 => "udp".to_string(),
        n => format!("proto-{}", n),
    }
}

// ---------------------------------------------------------------------------
// FFI к функциям воздествия либы: отправка пакетов и пересчёт контрольных сумм
// ---------------------------------------------------------------------------

/// Маркер защиты от петли (в zapret2 это `DESYNC_MARK` по умолчанию).
/// Пакеты, сгенерированные или модифицированные нами, нести его, чтобы
/// фаервол не возвратил их обратно в движок.
pub const DESYNC_MARK: u32 = 0x4000_0000;

extern "C" {
    /// Инциализация подсистемы отправки (создаёт внутренный raw-сокет).
    /// Вызывается один раз; на не-linux платформах её нет в либе.
    pub fn rawsend_preinit(bind_fix4: bool, bind_fix6: bool) -> bool;

    /// Отправка L3-пакета (БЕЗ Ethernet-заголовка) в указанный адрес.
    /// `dst` — формат `struct sockaddr` либы (заполняется `extract_dst`).
    pub fn rawsend(
        dst: *const c_void,
        fwmark: u32,
        ifout: *const c_char,
        data: *const c_void,
        len: usize,
    ) -> bool;

    /// Извлечение адреса назначения из L3-пакета в формат `struct sockaddr`
    /// либы. Делает это само, поэтому наш реплика структуры не надобна.
    pub fn extract_dst(data: *const c_uchar, len: usize, dst: *mut c_void) -> bool;

    /// Пересчёт TCP контрольной суммы (IPv4 или IPv6 — по непустому `ip6hdr`).
    pub fn tcp_fix_checksum(
        tcp: *mut TcpHdr,
        len: usize,
        ip: *const Ip4Hdr,
        ip6hdr: *const c_void,
    );

    /// Пересчёт UDP контрольной суммы.
    pub fn udp_fix_checksum(
        udp: *mut UdpHdr,
        len: usize,
        ip: *const Ip4Hdr,
        ip6hdr: *const c_void,
    );

    /// Пересчёт IPv4 заголовокной суммы.
    pub fn ip4_fix_checksum(ip: *mut Ip4Hdr);

    /// Разобрать списк TLS-модов (`rnd,rndsni,sni=,dupsid,padencap`) в
    /// структуру `fake_tls_mod`.
    pub fn TLSMod_parse_list(modlist: *const c_char, tls_mod: *mut FakeTlsMod) -> bool;

    /// Применить TLS-моды к пейлоаду, записав результат в буфер `fake_tls`.
    pub fn TLSMod(
        tls_mod: *const FakeTlsMod,
        payload: *const c_uchar,
        payload_len: usize,
        fake_tls: *mut c_uchar,
        fake_tls_size: *mut usize,
        fake_tls_buf_size: usize,
    ) -> bool;
}

/// Тест-хелпер: синтетический диссект для проверок модификации без либы.
/// Даёт только то, что испозует `modification::apply` — протокол и смещения.
pub fn synth_dissect(proto: u8, l3_off: usize, l4_off: usize, payload_off: usize) -> ZapretDissect {
    ZapretDissect {
        proto,
        proto_name: lib_proto_name(proto),
        dst_ip: None,
        dst_port: None,
        tcp_flags: None,
        l7proto: String::new(),
        l7payload: String::new(),
        host: None,
        has_payload: false,
        http_code: None,
        dpi_redirect: false,
        l3_off,
        l4_off,
        payload_off,
        transport_len: 0,
    }
}

/// Максимальный размер буфера под `struct sockaddr` либы. Либа сама кастит
/// свой указатель на структуру, поэтому буфер с большим запасом безопасен.
const SOCKADDR_BUF: usize = 64;

/// Длины заголовков для проверок границ буфера перед правкой полей.
pub const IP4_HDR_LEN: usize = 20;
pub const TCP_HDR_LEN: usize = 20;
pub const UDP_HDR_LEN: usize = 8;

/// Инциализация подсистемы отправки либы (одноразово).
pub fn init_rawsend() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| unsafe {
        let _ = rawsend_preinit(false, false);
    });
}

/// Отправить изменённый L3-пакет (без Ethernet-заголовка) через либу zapret2.
/// Адрес назначения либа вытаскивает сама из этого же пакета (`extract_dst`).
/// Возвращает true, если либа приняла пакет к отправке.
pub fn raw_send_l3(l3: &[u8], fwmark: u32, ifout: Option<&String>) -> bool {
    if l3.is_empty() {
        return false;
    }
    init_rawsend();
    let mut sa = unsafe { std::mem::zeroed::<[c_void; SOCKADDR_BUF]>() };
    let ok = unsafe { extract_dst(l3.as_ptr().cast(), l3.len(), sa.as_mut_ptr().cast()) };
    if !ok {
        return false;
    }
    // Нулевой указатель интерфейса = «не переределять», как в C.
    let mut ifc = unsafe { std::mem::zeroed::<*const c_char>() };
    let mut ifbuf: Vec<c_char> = Vec::new();
    if let Some(name) = ifout {
        ifbuf = name.bytes().map(|b| b as c_char).collect();
        ifbuf.push(0);
        ifc = ifbuf.as_ptr().cast();
    }
    unsafe { rawsend(sa.as_ptr().cast(), fwmark, ifc, l3.as_ptr().cast(), l3.len()) }
}

/// Пересчитать контрольные суммы L4 (и IPv4 заголовка) для изменённого пакета.
/// Вызывается после правки полей, когда суммы уже устарели. `l3_off`/`l4_off` —
/// смещения из `ZapretDissect`, `transport_len` — длина L4.
///
/// Либа для TCP/UDP суммы читает адреса из IPv4-заголовка, поэтому даётся
/// копия этих 20 байт: так нет конфликта мутабл-борроу на L4 и иммутабл на L3.
pub fn fix_checksums(buf: &mut [u8], proto: u8, l3_off: usize, l4_off: usize, transport_len: usize) {
    if l3_off + IP4_HDR_LEN > buf.len() {
        return;
    }
    // Нулевой указатель IPv6-заголовка = «это IPv4», как ждёт либа.
    let no_ip6 = unsafe { std::mem::zeroed::<*const c_void>() };

    let ip_copy: Vec<u8> = buf[l3_off..l3_off + IP4_HDR_LEN].to_vec();

    match proto {
        6 => {
            if l4_off + TCP_HDR_LEN <= buf.len() {
                let tcp = &mut buf[l4_off..l4_off + TCP_HDR_LEN];
                unsafe {
                    tcp_fix_checksum(tcp.as_mut_ptr().cast(), transport_len, ip_copy.as_ptr().cast(), no_ip6)
                };
            }
        }
        17 => {
            if l4_off + UDP_HDR_LEN <= buf.len() {
                let udp = &mut buf[l4_off..l4_off + UDP_HDR_LEN];
                unsafe {
                    udp_fix_checksum(udp.as_mut_ptr().cast(), transport_len, ip_copy.as_ptr().cast(), no_ip6)
                };
            }
        }
        _ => {}
    }

    // IPv4 заголовокная сумма всегда устаревает после правки TTL/id/длин
    let ip = &mut buf[l3_off..l3_off + IP4_HDR_LEN];
    unsafe { ip4_fix_checksum(ip.as_mut_ptr().cast()) };
}