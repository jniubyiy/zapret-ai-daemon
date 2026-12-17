//! Чтение трафика напрямую из библиотек Linux (libpcap), без шелл-скриптов.

use crate::models::{TargetType, TrafficEvent};
use pcap::{Capture, Device};
use tokio::sync::mpsc;
use tracing::{debug, error, info};

/// Запуск перехвата трафика на интерфейсе и отправка целей в канал ядра.
pub async fn start_traffic_monitor(iface: &str, tx: mpsc::Sender<TrafficEvent>) -> anyhow::Result<()> {
    let device = Device::list()?
        .into_iter()
        .find(|d| d.name == iface)
        .ok_or_else(|| anyhow::anyhow!("Интерфейс {} не найден", iface))?;

    let mut cap = Capture::from_device(device)?
        .promisc(true)
        .snaplen(65535)
        .open()?;

    info!("Перехват трафика запущен на {} через libpcap", iface);

    loop {
        match cap.next_packet() {
            Ok(packet) => {
                if let Some(event) = decode_packet(&packet[..]) {
                    debug!("Цель трафика: {}", event.target);
                    if tx.send(event).await.is_err() {
                        break;
                    }
                }
            }
            Err(e) => error!("Ошибка чтения пакета: {}", e),
        }
    }

    Ok(())
}

/// Разбирает пакет в цель и тип аномалии по TCP-флагам.
fn decode_packet(data: &[u8]) -> Option<TrafficEvent> {
    if data.len() < 34 {
        return None;
    }

    // Ethernet (14) + Ipv4 (20) + TCP/UDP
    let proto = data[23];
    if proto != 6 && proto != 17 {
        return None;
    }

    let dst_ip = std::net::Ipv4Addr::from([data[30], data[31], data[32], data[33]]);
    let dst_port = u16::from_be_bytes([data[36], data[37]]);

    let mut is_anomaly = false;
    let mut reason = None;
    if proto == 6 && data.len() >= 47 {
        let flags = data[47];
        if flags & 0x04 != 0 {
            is_anomaly = true;
            reason = Some("RST от ТСПУ".to_string());
        }
    }

    Some(TrafficEvent {
        target: dst_ip.to_string(),
        target_type: TargetType::Ip,
        dst_port,
        protocol: if proto == 6 { "tcp" } else { "udp" }.to_string(),
        is_anomaly,
        anomaly_reason: reason,
    })
}
