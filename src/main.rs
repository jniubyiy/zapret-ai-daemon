use zapret_ai_daemon::db::Database;
use zapret_ai_daemon::models::TrafficEvent;
use zapret_ai_daemon::operators::classifier::Classifier;
use zapret_ai_daemon::operators::collector::{Collector, SourceResolver};
use zapret_ai_daemon::sniffer;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    info!("Запуск трафикового аналитика...");

    let db = Database::new("/var/lib/zapret-ai/traffic.db")?;

    // Канал событий реального времени от сниффера к ядру принятия решений
    let (tx, mut rx) = mpsc::channel::<TrafficEvent>(1024);

    // Запускаем фоновый перехват трафика на LAN-интерфейсе (eno1)
    tokio::spawn(sniffer::start_traffic_monitor("eno1", tx));

    info!("Система перешла в режим реального времени. Ожидание трафика...");

    // Оператор 1 — сбор и группирование по источнику происхождения
    let mut collector = Collector::new();
    // Оператор 2 — распределение по спискам уровней блокировки
    let classifier = Classifier::new();

    // Консольное наблюдение: каждые 5 секунд печатаем сводку работы
    loop {
        tokio::select! {
            event = rx.recv() => {
                let Some(event) = event else { break };
                process_event(&db, &mut collector, &classifier, &event);
            }
            _ = tokio::time::sleep(Duration::from_secs(5)) => {
                warn!(
                    "Наблюдение: событий {} | групп источников {} | непустых списков {}",
                    collector.total_events(),
                    collector.group_count(),
                    db.list_level_count()?
                );
            }
        }
    }

    Ok(())
}

fn process_event(
    db: &Database,
    collector: &mut Collector,
    classifier: &Classifier,
    event: &TrafficEvent,
) {
    // Оператор 1
    collector.observe(event);

    // Персистентизация групп источников в БД
    let (source, kind) = SourceResolver::resolve(&event.target, &event.target_type);
    if let Ok(group_id) = db.upsert_source_group(&source, kind) {
        let _ = db.add_target_to_group(group_id, &event.target, event.target_type.clone());
    }

    // Оператор 2
    if let Some(assignment) = classifier.classify(event) {
        info!(
            "Событие: {} ({}) -> источник {} | списк {}",
            event.target,
            event.target_type.as_str(),
            source,
            assignment.level.as_str()
        );
        let _ = db.assign_target(&assignment);
    }
}
