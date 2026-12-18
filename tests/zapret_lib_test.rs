//! Тесты интеграции с библиотеками zapret2: резолвинг всех FFI-символов
//! либы и диссекция синтетических пакетов через реальные функции либы.
//! Работает только на unix-целях, где линкуется libzapret2a.a.

use zapret_ai_daemon::zapret;

/// Синтетический Ethernet+IPv4+TCP пакет с TLS ClientHello и SNI домена.
fn tls_client_hello_pkt(host: &str) -> Vec<u8> {
    let mut pkt = Vec::new();
    // Ethernet: dst(6) + src(6) + ethertype 0x0800
    pkt.extend_from_slice(&[0xffu8; 6]);
    pkt.extend_from_slice(&[0xaa; 6]);
    pkt.extend_from_slice(&[0x08, 0x00]);
    // IPv4 заголок (20 байт) + payload
    let sni = host.as_bytes();
    let mut l3 = Vec::new();
    l3.push(0x45); // v4, hl=5
    l3.push(0x00); // tos
    // ip_len заполним после построения handshake: ip(20) + tls-record(5+hs) + tcp(20)
    l3.extend_from_slice(&[0x00, 0x00]);
    l3.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x40, 0x06, 0x00, 0x00]);
    l3.extend_from_slice(&[198, 51, 100, 1]); // src
    l3.extend_from_slice(&[203, 0, 113, 44]); // dst
    // TCP заголок (минимум 20 байт), dport 443
    let mut l4 = Vec::new();
    l4.extend_from_slice(&[0x12, 0x34]); // sport
    l4.extend_from_slice(&[0x01, 0xbb]); // dport 443
    l4.extend_from_slice(&[0x00; 8]); // seq+ack
    l4.push(0x50); // data offset 5
    l4.push(0x18); // PSH+ACK
    l4.extend_from_slice(&[0xff, 0xff, 0x00, 0x00, 0x00, 0x00]);
    pkt.append(&mut l3);
    pkt.append(&mut l4);
    // TLS Record: ContentType handshake(0x16), версия 0x0301, длина = размер hs
    // Handshake: тип 1 (ClientHello), 3-байт длина, версия, random(32),
    // session id len 0, cipher suites, compression, SNI ext
    let mut hs = Vec::new();
    hs.push(0x01);
    hs.extend_from_slice(&[0x00, 0x00, 0x00]); // длина заполним потом
    hs.extend_from_slice(&[0x03, 0x03]);
    hs.extend_from_slice(&[0x00; 32]); // random
    hs.push(0x00); // session id
    hs.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // ciphers
    hs.push(0x01);
    hs.push(0x00); // compression
    // ExtensionsLength: тип(2) + длина данных экстеншна(2) + данные экстеншна
    let ext_len = 4 + (sni.len() + 5); // ext-hdr + sni-ext данные
    hs.push((ext_len >> 8) as u8);
    hs.push((ext_len & 0xff) as u8);
    // SNI extension (тип 0): ext-hdr(4) + name-list-len(2) + type(1) + len(2) + host
    hs.extend_from_slice(&[0x00, 0x00]);
    let sni_block = sni.len() + 5; // ext data len: name-list-len(2)+type(1)+len(2)+host
    hs.push((sni_block >> 8) as u8);
    hs.push((sni_block & 0xff) as u8);
    let name_list_len = (sni.len() + 3) as u16; // type(1)+len(2)+host
    hs.push((name_list_len >> 8) as u8);
    hs.push((name_list_len & 0xff) as u8);
    hs.push(0x00); // server name type: host_name
    hs.push((sni.len() >> 8) as u8);
    hs.push((sni.len() & 0xff) as u8);
    hs.extend_from_slice(sni);
    // Заполняем 3-байт длину handshake (всё после поля длины)
    let body = hs.len() - 4;
    hs[1] = (body >> 16) as u8;
    hs[2] = (body >> 8) as u8;
    hs[3] = (body & 0xff) as u8;
    // TLS record заголок + длина (длинну сохраняем до append: append опустошает вектор)
    let hs_len = hs.len();
    pkt.push(0x16);
    pkt.extend_from_slice(&[0x03, 0x01]);
    pkt.push((hs_len >> 8) as u8);
    pkt.push((hs_len & 0xff) as u8);
    pkt.append(&mut hs);
    // Заполняем ip_len реального пакета: ip(20) + tcp(20) + record(5+hs)
    let ip_total = (20 + 20 + 5 + hs_len) as u16;
    pkt[16] = (ip_total >> 8) as u8;
    pkt[17] = (ip_total & 0xff) as u8;
    pkt
}

#[test]
fn lib_init_and_dissect_tls() {
    zapret::init();
    let pkt = tls_client_hello_pkt("example.com");
    let d = zapret::dissect_packet(&pkt).expect("пакет должен диссектироватся либой");
    assert_eq!(d.proto, 6);
    assert_eq!(d.proto_name, "tcp");
    assert_eq!(d.dst_port.unwrap(), 443);
    assert_eq!(d.l7proto, "tls");
    assert_eq!(d.l7payload, "tls_client_hello");
    assert_eq!(d.host.as_deref().unwrap_or(""), "example.com");
    assert!(d.dst_ip.is_some());
}

#[test]
fn lib_proto_names_resolve() {
    // Имена L4 через либу proto_name (публичный обёртка в zapret)
    assert!(!zapret::proto_name_of(6).is_empty());
    assert!(!zapret::proto_name_of(17).is_empty());
}
