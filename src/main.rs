use zapret_ai_daemon::db::Database;
use zapret_ai_daemon::lists::{
    DomainModifierList, IpModifierList, DEFAULT_DOMAIN_LIST_PATH, DEFAULT_IP_LIST_PATH,
};
use zapret_ai_daemon::modification::{render_profile, ModifierEngine, SAVE_INTERVAL};
use zapret_ai_daemon::models::TrafficEvent;
use zapret_ai_daemon::operators::classifier::Classifier;
use zapret_ai_daemon::operators::collector::{Collector, SourceResolver};
use zapret_ai_daemon::ports::{PortMonitor, DEFAULT_SAVE_PATH, SAVE_INTERVAL_SECS};
use zapret_ai_daemon::sniffer;
use std::sync::atomic::AtomicBool;
// Ordering нужен только там, где ставится флаг отмены (сигнальные ветки).
#[cfg(unix)]
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
// Сигналы есть только на юниксах; на винде ветки с сигналов просто нет.
#[cfg(unix)]
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::mpsc;
use tracing::{info, warn};

/// Путь на второй диск для сгенерированного профиля nfqws2 из списков
/// воздествия (конфиг-урвень того же воздествия).
const PROFILE_PATH: &str = "/mnt/storage/disk1/zapret-ai/nfqws2-modifiers.conf";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    info!("Запуск трафикового аналитика...");

    let db = Database::new("/run/zapret-ai/traffic.db")?;

    // Списки воздествия (IP и домены): авто-подтягивание актуальных снапшотов
    // со второго диска при запуске. Если файлов нет — списки стартуют пустыми.
    let mut ip_lists = IpModifierList::new();
    if let Err(e) = ip_lists.load_from(DEFAULT_IP_LIST_PATH) {
        warn!("Загрузка IP-списка воздествия из {}: {}", DEFAULT_IP_LIST_PATH, e);
    }
    let mut domain_lists = DomainModifierList::new();
    if let Err(e) = domain_lists.load_from(DEFAULT_DOMAIN_LIST_PATH) {
        warn!("Загрузка домен-списка воздествия из {}: {}", DEFAULT_DOMAIN_LIST_PATH, e);
    }
    info!(
        "Списки воздествия загружены: IP {} записей ({}), домены {} записей ({})",
        ip_lists.len(),
        DEFAULT_IP_LIST_PATH,
        domain_lists.len(),
        DEFAULT_DOMAIN_LIST_PATH
    );

    // Реестр интернет-портов: хранение списков в RAM, скан /proc/net каждые 30 сек
    // и автосохранение на второй диск (/mnt/storage/disk1) каждые 5 минут.
    let ports = PortMonitor::new(DEFAULT_SAVE_PATH);
    let p_scan = <PortMonitor as std::clone::Clone>::clone(&ports);
    tokio::spawn(async move { p_scan.scan_loop().await; });
    let p_save = <PortMonitor as std::clone::Clone>::clone(&ports);
    tokio::spawn(async move { p_save.save_loop().await; });
    info!(
        "Реестр портов запущен в RAM. Автосохранение на второй диск каждые {} сек: {}",
        SAVE_INTERVAL_SECS,
        DEFAULT_SAVE_PATH
    );

    // Движок модификации трафика: те же списки, что загружены выше, но теперь
    // они воздествуют на пакеты (правка полей, RST, фрагменты, отправка через
    // либинговый `rawsend`). Изменения списков видны движку сразу.
    let engine = Arc::new(ModifierEngine::new(ip_lists, domain_lists));

    // Автосохранение списков воздествия на второй диск каждые 5 минут — по
    // аналогии с реестром портов. Финальный сейв при шатдауне остаётся ниже
    // как дополнительный шанс не потеряеть данные за последние 5 минут.
    {
        let e_save = engine.clone();
        tokio::spawn(async move {
            e_save.save_loop(DEFAULT_IP_LIST_PATH, DEFAULT_DOMAIN_LIST_PATH).await;
        });
        info!(
            "Автосохранение списков воздествия запущено (интервал {} с): {} и {}",
            SAVE_INTERVAL.as_secs(),
            DEFAULT_IP_LIST_PATH,
            DEFAULT_DOMAIN_LIST_PATH
        );
    }

    // Конфиг-урвень того же воздествия: профиль nfqws2 с `--lua-desync`
    // инстансами и хостлистами из списков. Пишем его на второй диск, чтобы
    // движок можно было перевести на ведение списков сам без перезапуска.
    let profile = render_profile(&engine.ips_list(), &engine.domains_list());
    if let Err(e) = std::fs::write(PROFILE_PATH, profile.clone()) {
        warn!("Сохранение профиля nfqws2 в {}: {}", PROFILE_PATH, e);
    } else {
        info!("Профиль nfqws2 из списков воздествия сохранин: {} ({} байт)", PROFILE_PATH, profile.len());
    }

    // Канал событий реального времени от сниффера к ядру принятия решений
    let (tx, mut rx) = mpsc::channel::<TrafficEvent>(1024);

    // Запускаем фоновый перехват трафика на LAN-интерфейсе (eno1).
    // Сниффер прогоняет каждый пакет через движок модификации.
    let eng = engine.clone();
    let eng_b = engine.clone();
    let tx2 = tx.clone();
    // Флаг отмены снифферов: ставится в сигнальных ветках, чтобы те не висели
    // на блокирующем `next_packet()` и вышли не позднее одного pcap-таймаута.
    let cancel = Arc::new(AtomicBool::new(false));
    // Ошибку спавна не глотаем: если либа/интерфейс не дался, демон иначе
    // молчно выходиз цикл (канал закрывается) и это не видно в лог.
    // JoinHandle сохраниаем — их ждём при шатдауне с таймаутом.
    let cancel2 = cancel.clone();
    let sniff2 = tokio::spawn(async move {
        if let Err(e) = sniffer::start_traffic_monitor("eno2", tx2, &eng_b, cancel2).await {
            warn!("Сниффер eno2 не запущен или упал: {}", e);
        }
    });
    let cancel1 = cancel.clone();
    let sniff1 = tokio::spawn(async move {
        if let Err(e) = sniffer::start_traffic_monitor("eno1", tx, &eng, cancel1).await {
            warn!("Сниффер eno1 не запущен или упал: {}", e);
        }
    });

    info!("Система перешла в режим реального времени. Ожидание трафика...");

    // Оператор 1 — сбор и группирование по источнику происхождения
    let mut collector = Collector::new();
    // Оператор 2 — распределение по спискам уровней блокировки
    let classifier = Classifier::new();

    // Консольное наблюдение: каждые 60 секунд печатаем сводку работы.
    // На юниксах к этому добавлены ветки SIGTERM/SIGINT — по ним выходим
    // из цикла и падаем в шатдаун-блок ниже (сохранение списков и портов).
    #[cfg(unix)]
    {
        let mut sigterm = signal(SignalKind::terminate())?;
        let mut sigint = signal(SignalKind::interrupt())?;
        loop {
            tokio::select! {
                event = rx.recv() => {
                    let Some(event) = event else { break };
                    process_event(&db, &mut collector, &classifier, &event);
                }
                _ = sigterm.recv() => {
                    info!("Получен SIGTERM, завершаем работу...");
                    cancel.store(true, Ordering::Relaxed);
                    break;
                }
                _ = sigint.recv() => {
                    info!("Получен SIGINT, завершаем работу...");
                    cancel.store(true, Ordering::Relaxed);
                    break;
                }
                _ = tokio::time::sleep(Duration::from_secs(60)) => {
                    warn!(
                        "Наблюдение: событий {} | групп источников {} | непустых списков {}",
                        collector.total_events(),
                        collector.group_count(),
                        db.list_level_count()?
                    );
                }
            }
        }
    }
    #[cfg(not(unix))]
    loop {
        tokio::select! {
            event = rx.recv() => {
                let Some(event) = event else { break };
                process_event(&db, &mut collector, &classifier, &event);
            }
            _ = tokio::time::sleep(Duration::from_secs(60)) => {
                warn!(
                    "Наблюдение: событий {} | групп источников {} | непустых списков {}",
                    collector.total_events(),
                    collector.group_count(),
                    db.list_level_count()?
                );
            }
        }
    }

    // Graceful drain: события, уже лежащие в буфере канала, обрабатываем,
    // чтобы не потеряеть их при остановке. Таймаут 5 с — страховка от висения.
    let drain = async {
        while let Some(event) = rx.recv().await {
            process_event(&db, &mut collector, &classifier, &event);
        }
    };
    if tokio::time::timeout(Duration::from_secs(5), drain).await.is_err() {
        warn!("Шатдаун: таймаут дренажа событий — часть событий могла быть потеряна");
    }

    // Ждём снифферы с таймаутом (страховка; к этому моменту они уже вышли по
    // флагу отмены или по закрытию канала).
    for (name, h) in [("eno2", sniff2), ("eno1", sniff1)] {
        match tokio::time::timeout(Duration::from_secs(2), h).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!("Шатдаун: сниффер {} завершился с ошибкой: {}", name, e),
            Err(_) => warn!("Шатдаун: сниффер {} не завершился вовремя", name),
        }
    }

    // Списки воздествия сохраняются на диск при остановке (они живут внутри
    // движка модификации).
    if let Err(e) = engine.save_lists(DEFAULT_IP_LIST_PATH, DEFAULT_DOMAIN_LIST_PATH) {
        warn!("Сохранение списков воздествия при остановке: {}", e);
    }

    // Грацефул шатдаун: не теряем списки, накопленные в RAM за последние 5 минут.
    if let Err(e) = ports.save_now() {
        warn!("Сохранение списков портов при остановке: {}", e);
    } else {
        info!(
            "Списки портов сохранены на второй диск при остановке: {}",
            DEFAULT_SAVE_PATH
        );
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
        // Печатать только НЕчистые списки. Чистых событий на аплинке миллионы
        // и они топят лог, неся полезной инфы — сводка уже есть в Наблюдении.
        if assignment.level.as_str() != "clean" {
            info!(
                "Событие: {} ({}) -> источник {} | списк {}",
                event.target,
                event.target_type.as_str(),
                source,
                assignment.level.as_str()
            );
        }
        let _ = db.assign_target(&assignment);
    }
}
