use std::net::Ipv4Addr;
use zapret_ai_daemon::lists::{
    DomainModifierList, IpModifierList, PacketModifier, TrafficDir, TrafficModifier,
};
use zapret_ai_daemon::modification::{apply, desync_args, lua_desync, render_profile, ModifierEngine, Verdict};
use zapret_ai_daemon::zapret::synth_dissect;

/// Смещения синтетического пакета: Ethernet 14, IPv4 20, TCP 20.
const L3: usize = 14;
const L4: usize = 34;
const PAYLOAD: usize = 54;

/// Синтетический TCP SYN-пакет: 192.0.2.1:8080 -> 93.184.216.34:80.
fn tcp_packet() -> Vec<u8> {
    let mut v: Vec<u8> = Vec::new();
    // Ethernet (14 байт, тип не смотрим)
    for _ in 0..14 {
        v.push(0);
    }
    // IPv4: ver/ihl, tos, len=40, id=0x1234, off=0, ttl=64, proto=6, csum=0
    v.push(0x45); v.push(0x00); v.push(0x00); v.push(0x28);
    v.push(0x12); v.push(0x34); v.push(0x00); v.push(0x00);
    v.push(64); v.push(6); v.push(0x00); v.push(0x00);
    v.push(192); v.push(0); v.push(2); v.push(1);
    v.push(93); v.push(184); v.push(216); v.push(34);
    // TCP: sport 8080, dport 80, seq 1, ack 0, off 5, flags SYN, win 8192
    v.push(0x1F); v.push(0x90); v.push(0x00); v.push(0x50);
    v.push(0x00); v.push(0x00); v.push(0x00); v.push(0x01);
    v.push(0x00); v.push(0x00); v.push(0x00); v.push(0x00);
    v.push(0x50); v.push(0x02); v.push(0x20); v.push(0x00);
    v.push(0x00); v.push(0x00); v.push(0x00); v.push(0x00);
    v
}

#[test]
fn правка_ttl_меняет_байт_и_даёт_вердикт_modify() {
    let dis = synth_dissect(6, L3, L4, PAYLOAD);
    let res = apply(&tcp_packet(), &dis, &vec![], &vec![PacketModifier::IpTtl(55)]);

    assert_eq!(res.verdict, Verdict::Modify);
    assert_eq!(res.packets.len(), 1);
    // Пакет к отправке — чистый L3 (без Ethernet), значит TTL на смещении 8.
    assert_eq!(res.packets[0][8], 55);
    assert_eq!(res.applied, vec!["ip_ttl=55".to_string()]);
}

#[test]
fn tcp_seq_инкрементит_поле_в_сетевом_порядке() {
    let dis = synth_dissect(6, L3, L4, PAYLOAD);
    let res = apply(&tcp_packet(), &dis, &vec![], &vec![PacketModifier::TcpSeq(10)]);

    // seq был 1, стал 11; байты в сетевом порядке
    assert_eq!(res.packets[0][L4 - L3 + 4], 0);
    assert_eq!(res.packets[0][L4 - L3 + 7], 11);
}

#[test]
fn флаги_tcp_ставятся_и_снимаются() {
    let dis = synth_dissect(6, L3, L4, PAYLOAD);
    let res = apply(&tcp_packet(), &dis, &vec![], &vec![PacketModifier::TcpFlagsUnset(vec!["syn".to_string()])]);
    // SYN снят
    assert_eq!(res.packets[0][L4 - L3 + 13], 0);

    let res = apply(&tcp_packet(), &dis, &vec![], &vec![PacketModifier::TcpFlagsSet(vec!["ack".to_string(), "psh".to_string()])]);
    // ACK|PSH ставятся поверх SYNA
    assert_eq!(res.packets[0][L4 - L3 + 13], 0x02 | 0x10 | 0x08);
}

#[test]
fn drop_даёт_вердикт_drop_без_пакетов() {
    let dis = synth_dissect(6, L3, L4, PAYLOAD);
    let res = apply(&tcp_packet(), &dis, &vec![TrafficModifier::Drop], &vec![]);
    assert_eq!(res.verdict, Verdict::Drop);
    assert_eq!(res.packets.len(), 0);
}
#[test]
fn rst_генерит_инвертированный_пакет_с_флагом_rst() {
    let dis = synth_dissect(6, L3, L4, PAYLOAD);
    let res = apply(&tcp_packet(), &dis, &vec![TrafficModifier::Rst { rstack: true }], &vec![]);

    assert_eq!(res.verdict, Verdict::Drop);
    assert_eq!(res.packets.len(), 1);
    let p = &res.packets[0];
    // Адреса инвертированы: теперь источник — 93.184.216.34
    assert_eq!(p[12], 93);
    assert_eq!(p[15], 34);
    // Флаги RST|ACK
    assert_eq!(p[L4 - L3 + 13], 0x04 | 0x10);
}

#[test]
fn ipfrag_разбивает_пакет_на_два_фрагмента() {
    let dis = synth_dissect(6, L3, L4, PAYLOAD);
    let res = apply(&tcp_packet(), &dis, &vec![], &vec![PacketModifier::IpFrag { func: None, disorder: false, pos_tcp: Some(8) }]);

    assert_eq!(res.packets.len(), 2);
    // Первый фрагмент несёт флаг MF (бит 0x2000 в поле off)
    assert!(res.packets[0][6] & 0x20 != 0);
    // У второго смещение не нулевое и MF снят
    assert!(res.packets[1][6] != 0 || res.packets[1][7] != 0);
    assert!(res.packets[1][6] & 0x20 == 0);
}

#[test]
fn udplen_удлиняет_датиграмму_и_пересчитывает_длины() {
    let mut pkt = tcp_packet();
    // Превращаем в UDP-пакет: протокол 17 и корректная UDP-длина 40.
    pkt[L3 + 9] = 17;
    pkt[L4 + 4] = 0x00;
    pkt[L4 + 5] = 40;
    let dis = synth_dissect(17, L3, L4, PAYLOAD);
    let res = apply(&pkt, &dis, &vec![], &vec![PacketModifier::UdpLen { increment: 8, min: None, max: None }]);

    assert_eq!(res.verdict, Verdict::Modify);
    // UDP-длина увеличилась на 8 (было 40)
    let ulen = ((res.packets[0][L4 - L3 + 4] as usize) << 8) | res.packets[0][L4 - L3 + 5] as usize;
    assert_eq!(ulen, 48);
}

#[test]
fn аргументы_маппятся_в_инстансы_lua_desync() {
    let traffic = vec![
        TrafficModifier::Dir(TrafficDir::Out),
        TrafficModifier::Delay(150),
    ];
    let packets = vec![PacketModifier::IpTtl(55), PacketModifier::TcpSeq(10)];

    let args = desync_args(traffic.as_slice(), packets.as_slice());
    assert!(args.contains(&"dir=out".to_string()));
    assert!(args.contains(&"send:delay=150".to_string()));
    assert!(args.contains(&"ip_ttl=55".to_string()));

    // Функция берётся по воздествующему аргументу — здесь `send`
    let s = lua_desync(traffic.as_slice(), packets.as_slice());
    assert!(s.starts_with("--lua-desync=send:"));
}

#[test]
fn профиль_nfqws2_содержит_цели_и_десинхронизацию() {
    let mut ips = IpModifierList::new();
    ips.add(Ipv4Addr::from([198, 51, 100, 7]), vec![TrafficModifier::Drop], vec![]);
    let mut doms = DomainModifierList::new();
    doms.add("Example.COM", vec![TrafficModifier::Rst { rstack: false }], vec![]);

    let p = render_profile(&ips, &doms);
    assert!(p.contains("--lua-desync=drop"));
    assert!(p.contains("--lua-desync=rst"));
    assert!(p.contains("--ipset-ip=198.51.100.7"));
    assert!(p.contains("--hostlist-domains=example.com"));
}

#[test]
fn движок_с_пустым_списком_пропускает_пакет() {
    let engine = ModifierEngine::new(IpModifierList::new(), DomainModifierList::new());
    let dis = synth_dissect(6, L3, L4, PAYLOAD);
    assert_eq!(engine.process(&tcp_packet(), &dis), Verdict::Pass);
    assert_eq!(engine.entries(), 0);
}