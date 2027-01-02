//! Чтение трафика напрямую из библиотек Linux (libpcap), без шелл-скриптов.
//! Разбор пакета делаётся библиотеками zapret2 (nfq2): диссекция L3/L4,
//! опознание L7-протокола и типа пейлоада, извлечение домена из TLS SNI /
//! HTTP Host. Ручные смещения по байтам не испозуются — всё берётся из
//! заголовков, которые заполнила либа.

use crate::models::{TargetType, TrafficEvent};
use crate::modification::ModifierEngine;
use crate::zapret;
use pcap::{Capture, Device};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, error, info};

/// Запуск перехвата трафика на интерфейсе и отправка целей в канал ядра.
///
/// `engine` — движок модификации: до отправки события в канал каждый пакет
/// прогоняется через списки воздествия (IP и домены), и если вердикт не
/// `Pass`, изменённые пакеты уходят в сеть через либинговый `rawsend`.
///
/// `cancel` — флаг отмены: при `true` сниффер завершается не позднее одного
/// pcap-таймаута (500 мс), чтобы шатдаун не висел на блокирующем `next_packet`.
pub async fn start_traffic_monitor(
    iface: &str,
    tx: mpsc::Sender<TrafficEvent>,
    engine: &ModifierEngine,
    cancel: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let device = Device::list()?
        .into_iter()
        .find(|d| d.name == iface)
        .ok_or_else(|| anyhow::anyhow!("Интерфейс {} не найден", iface))?;

    let mut cap = Capture::from_device(device)?
        .promisc(true)
        .snaplen(65535)
        .timeout(500)
        .open()?;

    // Операторы слушают ВСЕ пакеты от пользователей в интернет:
    // весь IP-трафик (tcp/udp/icmp), без сужения по портам или протоколам.
    cap.filter("ip and (tcp or udp or icmp)", true)?;

    info!(
        "Перехват трафика запущен на {} через libpcap; операторы слушают все пакеты от пользователей в интернет",
        iface
    );

    // Инициализация глобальных парамов либы один раз перед первым пакетом
    zapret::init();
    info!("Библиотеки zapret2 инициализированы (диссекция, опознание L7, резолвинг домена)");

    let mut seen = 0usize;
    let mut nones = 0usize;
    loop {
        if cancel.load(Ordering::Relaxed) {
            info!("Сниффер {}: получена отмена, завершаемся", iface);
            break;
        }
        match cap.next_packet() {
            Ok(packet) => {
                seen += 1;
                if seen <= 20 {
                    debug!("Пакет #{} len={}", seen, packet.len());
                }
                // Весь анализ пакета — через библиотеки zapret2
                if let Some(d) = zapret::dissect_packet(&packet[..]) {
                    // Воздествие на трафик: списки воздествия прогоняются по
                    // этому же пакету до отправки события в канал ядра.
                    engine.process(&packet[..], &d);

                    let event = TrafficEvent {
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
                    };

                    debug!(
                        "Цель трафика: {} | L4 {} | L7 {} | пейлоад {}",
                        event.target,
                        d.proto_name,
                        if d.l7proto.is_empty() { "-" } else { &d.l7proto },
                        if d.has_payload { "есть" } else { "нет" }
                    );

                    if tx.send(event).await.is_err() {
                        break;
                    }
                } else {
                    nones += 1;
                    if nones <= 20 {
                        debug!("Диссекция вернула None, пакет #{}", nones);
                    }
                }
            }
            Err(pcap::Error::TimeoutExpired) => continue,
            Err(e) => error!("Ошибка чтения пакета: {}", e),
        }
    }

    Ok(())
}