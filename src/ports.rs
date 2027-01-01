//! Реестр интернет-портов сервера.
//!
//! Определяет какие порты задействованы (слушают/заявлены), хранит списки
//! в RAM и пускат соединение с занятого порта на свободный. Списки
//! сериализуются на второй диск каждые 5 минут (таймер в `main.rs`).

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};

/// Путь по умолчанию на втором диске сервера (md0 -> /mnt/storage/disk1).
/// Это не системный диск — именно туда списки пишутся каждые `SAVE_INTERVAL_SECS`.
pub const DEFAULT_SAVE_PATH: &str = "/mnt/storage/disk1/zapret-ai/ports.list";

/// Период автосохранения RAM-списков на второй диск: 5 минут (300 сек).
pub const SAVE_INTERVAL_SECS: u64 = 300;

/// L4-протокол порта.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortProto {
    Tcp,
    Udp,
}

impl PortProto {
    pub fn as_str(&self) -> &'static str {
        match self {
            PortProto::Tcp => "tcp",
            PortProto::Udp => "udp",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "udp" => PortProto::Udp,
            _ => PortProto::Tcp,
        }
    }
}

/// Роль интернет-порта сервера.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortRole {
    /// Осиновной порт — текущий задействованный порт сервера; к нему в
    /// будущем будет подведён интернет извне.
    Main,
    /// Вторичный порт — свободный порт; через него пользователи будут
    /// выходить в интернет.
    Secondary,
}

impl PortRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            PortRole::Main => "main",
            PortRole::Secondary => "secondary",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "secondary" => PortRole::Secondary,
            _ => PortRole::Main,
        }
    }
}

/// Запись одного порта в реестре.
#[derive(Debug, Clone)]
pub struct PortEntry {
    pub port: u16,
    pub proto: PortProto,
    /// Свободный порт, на который пускатся соединение при занятом порту.
    pub redirect_to: Option<u16>,
    /// Роль порта: основной (интернет извне) или вторичный (выход пользователей).
    pub role: Option<PortRole>,
}

/// RAM-хранилище списков портов.
#[derive(Default)]
pub struct PortRegistry {
    entries: HashMap<(PortProto, u16), PortEntry>,
    path: String,
}

impl PortRegistry {
    pub fn new(path: &str) -> Self {
        Self {
            entries: HashMap::new(),
            path: path.to_string(),
        }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// Задействован ли порт (есть в реестре).
    pub fn is_in_use(&self, proto: PortProto, port: u16) -> bool {
        self.entries.contains_key(&(proto, port))
    }

    /// Роль порта в реестре (если помечен).
    pub fn entries_role(&self, proto: PortProto, port: u16) -> Option<PortRole> {
        self.entries.get(&(proto, port)).and_then(|e| e.role)
    }

    /// Осиновной порт — текущий задействованный порт (интернет извне).
    pub fn main_port(&self) -> Option<(PortProto, u16)> {
        self.entries
            .values()
            .filter(|e| e.role == Some(PortRole::Main))
            .map(|e| (e.proto, e.port))
            .min()
    }

    /// Вторичный порт — свободный порт для выхода пользователей в интернет.
    pub fn secondary_port(&self) -> Option<u16> {
        self.entries
            .values()
            .filter(|e| e.role == Some(PortRole::Secondary))
            .map(|e| e.port)
            .min()
    }

    /// Пометить задействованный порт как основной (к нему подводят интернет извне).
    pub fn mark_main(&mut self, proto: PortProto, port: u16) -> bool {
        let Some(_) = self.entries.get(&(proto, port)) else {
            return false;
        };
        for (_, e) in self.entries.iter_mut() {
            if e.role == Some(PortRole::Main) {
                e.role = None;
            }
        }
        if let Some(e) = self.entries.get_mut(&(proto, port)) {
            e.role = Some(PortRole::Main);
        }
        // Печатание убрано в info!: ensure_roles вызывается кажые 30 сек и
        // переставляет роль заново, топя лог одной и той же строкой. Сводку о
        // текущих ролях печатает scan_loop — только при их изменении.
        debug!(
            "Осиновной порт помечен: {}:{} (интернет извне будет подведён к нему)",
            proto.as_str(),
            port
        );
        true
    }

    /// Пометить свободный порт как вторичный (выход пользователей в интернет).
    pub fn mark_secondary(&mut self, port: u16) -> bool {
        if self.is_in_use(PortProto::Tcp, port) || self.is_in_use(PortProto::Udp, port) {
            return false;
        }
        for (_, e) in self.entries.iter_mut() {
            if e.role == Some(PortRole::Secondary) {
                e.role = None;
            }
        }
        self.entries.insert(
            (PortProto::Tcp, port),
            PortEntry {
                port,
                proto: PortProto::Tcp,
                redirect_to: None,
                role: Some(PortRole::Secondary),
            },
        );
        // См. коментарий в mark_main: печатание убранны в debug!, сводку о
        // ролях печатает scan_loop только при изменении.
        debug!(
            "Вторичный порт помечен: tcp:{} (пользователи будут выходить в интернет через него)",
            port
        );
        true
    }

    /// Автоскан-пометка: основной = первый задействованный порт,
    /// вторичный = первый свободный порт. Делается только если роли ещё не ставлены.
    pub fn ensure_roles(&mut self) {
        if self.main_port().is_none() {
            if let Some((proto, port)) = self.in_use_ports().into_iter().next() {
                self.mark_main(proto, port);
            }
        }
        if self.secondary_port().is_none() {
            if let Some(port) = self.free_port() {
                self.mark_secondary(port);
            }
        }
    }

    /// Сколько записей сейчас лежит в RAM-хранилище списков.
    pub fn entries_len(&self) -> usize {
        self.entries.len()
    }

    /// Все задействованные порты (сортированно по порту).
    pub fn in_use_ports(&self) -> Vec<(PortProto, u16)> {
        let mut v: Vec<_> = self.entries.keys().cloned().collect();
        v.sort();
        v
    }

    /// Подобрать свободный порт: не задействован и не используется как redirect-цель.
    pub fn free_port(&self) -> Option<u16> {
        let mut used_targets: std::collections::HashSet<u16> = std::collections::HashSet::new();
        for e in self.entries.values() {
            if let Some(t) = e.redirect_to {
                used_targets.insert(t);
            }
        }
        for port in 1024..=65535u16 {
            if self.is_in_use(PortProto::Tcp, port) || self.is_in_use(PortProto::Udp, port) {
                continue;
            }
            if used_targets.contains(&port) {
                continue;
            }
            return Some(port);
        }
        None
    }

    /// Для занятого порта гарантировать redirect на свободный порт и вернуть его.
    pub fn ensure_redirect(&mut self, proto: PortProto, port: u16) -> Option<u16> {
        if let Some(entry) = self.entries.get_mut(&(proto, port)) {
            if let Some(target) = entry.redirect_to {
                return Some(target);
            }
        }
        let target = self.free_port()?;
        if let Some(entry) = self.entries.get_mut(&(proto, port)) {
            entry.redirect_to = Some(target);
        }
        info!(
            "Порт {}:{} занят -> пускание соединения на свободный порт {}",
            proto.as_str(),
            port,
            target
        );
        Some(target)
    }

    /// Текущий redirect-цель для порта.
    pub fn redirect_target(&self, proto: PortProto, port: u16) -> Option<u16> {
        self.entries.get(&(proto, port)).and_then(|e| e.redirect_to)
    }

    /// Обновить списки из /proc/net (определение задействованных портов).
    pub fn refresh(&mut self) -> Result<()> {
        let mut found: HashMap<(PortProto, u16), ()> = HashMap::new();
        scan_proc_net("/proc/net/tcp", PortProto::Tcp, true, &mut found);
        scan_proc_net("/proc/net/tcp6", PortProto::Tcp, true, &mut found);
        scan_proc_net("/proc/net/udp", PortProto::Udp, false, &mut found);
        scan_proc_net("/proc/net/udp6", PortProto::Udp, false, &mut found);

        // Сохранить существующие redirect-цели и роли при обновлении.
        let mut redirects: HashMap<(PortProto, u16), u16> = HashMap::new();
        let mut roles: HashMap<(PortProto, u16), PortRole> = HashMap::new();
        for (k, e) in self.entries.iter() {
            if let Some(t) = e.redirect_to {
                redirects.insert(cloned_key(k), t);
            }
            if let Some(r) = e.role {
                roles.insert(cloned_key(k), r);
            }
        }

        self.entries.clear();
        for (k, _) in found {
            let redirect_to = redirects.get(&k).cloned();
            let role = roles.get(&k).cloned();
            self.entries
                .insert(k, PortEntry { port: k.1, proto: k.0, redirect_to, role });
        }
        Ok(())
    }

    /// Сохранить списки на второй диск (текстовый построчный формат).
    pub fn save(&self) -> Result<()> {
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut out = String::from("# zapret-ai ports snapshot\n");
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        out.push_str(&format!("# saved_at={}\n", now));
        let mut v: Vec<_> = self.entries.values().cloned().collect();
        v.sort_by_key(|e| (e.proto.as_str(), e.port));
        for e in v {
            let redirect = match e.redirect_to {
                Some(t) => format!("{}", t),
                None => "-".to_string(),
            };
            let role = match e.role {
                Some(r) => r.as_str().to_string(),
                None => "-".to_string(),
            };
            out.push_str(&format!("{} {} {} {}\n", e.proto.as_str(), e.port, redirect, role));
        }
        // Атомарная запись: сперва во временный файл, потом подмена имени.
        // Так списки на втором диске не повращиваются, если демона убрают
        // посреди записи или диск ушёл в ро.
        let tmp = format!("{}.tmp", self.path);
        fs::write(&tmp, out.clone()).context("запись списков портов во временный файл")?;
        if let Err(e) = fs::rename(&tmp, &self.path) {
            warn!(
                "Подмена {} -> {} не удалась ({}), списки оставлены во временном файле",
                tmp,
                self.path,
                e
            );
            fs::write(&self.path, out).context("запись списков портов на второй диск")?;
            let _ = fs::remove_file(&tmp);
        }
        Ok(())
    }

    /// Загрузить списки со второго диска при старте (если файл есть).
    pub fn load(&mut self) -> Result<()> {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(_) => return Ok(()),
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with("#") {
                continue;
            }
            let mut cols = line.split_whitespace();
            let (Some(p), Some(port), Some(redirect)) = (cols.next(), cols.next(), cols.next()) else { continue };
            let proto = PortProto::from_str(p);
            let Ok(port) = port.parse::<u16>() else { continue };
            let redirect_to = if redirect == "-" { None } else { redirect.parse::<u16>().ok() };
            let role = cols
                .next()
                .filter(|r| *r != "-")
                .map(PortRole::from_str);
            self.entries
                .insert((proto, port), PortEntry { port, proto, redirect_to, role });
        }
        info!("Загружено {} записей портов из {}", self.entries.len(), self.path);
        Ok(())
    }
}
/// Клонировать ключ кортежа (хелпер для redirects-карты).
fn cloned_key(k: &(PortProto, u16)) -> (PortProto, u16) {
    (k.0, k.1)
}

/// Прочитать один /proc/net/<файл> и собрать порты в `found`.
///
/// Формат строк: `sl local_address rem_address state ...`, где local_address
/// = `<hex_ip>:<hex_port>`. Для tcp берём только LISTEN (state `0A`),
/// для udp — все привязанные порты.
fn scan_proc_net(
    path: &str,
    proto: PortProto,
    listen_only: bool,
    found: &mut HashMap<(PortProto, u16), ()>,
) {
    let Ok(text) = fs::read_to_string(path) else { return };
    for (i, line) in text.lines().enumerate() {
        if i == 0 {
            continue; // заголовок
        }
        let mut cols = line.split_whitespace();
        let (Some(_sl), Some(local), Some(_rem)) = (cols.next(), cols.next(), cols.next()) else { continue };
        let state = cols.next().unwrap_or("-");
        if listen_only && state != "0A" {
            continue; // не LISTEN
        }
        let Some(hex_port) = local.split(':').last() else { continue };
        let Ok(port) = u16::from_str_radix(hex_port, 16) else { continue };
        found.insert((proto, port), ());
    }
}

/// Обёртка реестра для фоновых задач (RAM + автосохранение на второй диск).
#[derive(Clone)]
pub struct PortMonitor {
    reg: Arc<Mutex<PortRegistry>>,
}

impl PortMonitor {
    pub fn new(path: &str) -> Self {
        let mut reg = PortRegistry::new(path);
        let _ = reg.load();
        Self { reg: Arc::new(Mutex::new(reg)) }
    }

    /// Синхронный доступ к RAM-спискам извне фоновых задач (скан и сохранение).
    pub fn with<R, F>(&self, f: F) -> R
    where
        F: FnOnce(&mut PortRegistry) -> R,
    {
        f(&mut *self.reg.lock().unwrap())
    }

    /// Сколько записей портов сейчас лежит в RAM.
    pub fn len(&self) -> usize {
        self.with(|r| r.entries_len())
    }

    /// Путь на втором диске, куда пишутся списки.
    pub fn path(&self) -> String {
        self.with(|r| r.path().to_string())
    }

    /// Синхронное сохранение списков на второй диск. Вызывается из `save_loop`
    /// каждые 5 минут и при остановке демона (грацефул шатдаун).
    pub fn save_now(&self) -> Result<()> {
        let reg = self.reg.lock().unwrap();
        reg.save()
    }

    /// Фоновая задача скана: обновлять списки задействованных портов каждые 30 сек
    /// и держать помечку основного (задействованный) и вторичного (свободный) порта.
    pub async fn scan_loop(&self) {
        // Печатать роли портов только при их ИЗМЕНЕНИИ, а не на кажом скане:
        // иначе одни и те же две строки топят лог каждые 30 секунд.
        let mut last_main: Option<(PortProto, u16)> = None;
        let mut last_sec: Option<u16> = None;
        loop {
            {
                let mut reg = self.reg.lock().unwrap();
                if let Err(e) = reg.refresh() {
                    warn!("Скан портов: {}", e);
                }
                reg.ensure_roles();
                let cur_main = reg.main_port();
                let cur_sec = reg.secondary_port();
                if cur_main != last_main {
                    if let Some((proto, port)) = cur_main {
                        info!(
                            "Осиновной порт: {}:{}",
                            proto.as_str(),
                            port
                        );
                    }
                    last_main = cur_main;
                }
                if cur_sec != last_sec {
                    if let Some(port) = cur_sec {
                        info!("Вторичный порт: tcp:{}", port);
                    }
                    last_sec = cur_sec;
                }
            }
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    }

    /// Фоновая задача сохранения: писать списки на второй диск каждые 5 минут.
    pub async fn save_loop(&self) {
        loop {
            tokio::time::sleep(Duration::from_secs(SAVE_INTERVAL_SECS)).await;
            match self.save_now() {
                Ok(()) => info!(
                    "Списки портов сохранены на второй диск: {} ({} записей)",
                    self.path(),
                    self.len()
                ),
                Err(e) => warn!("Сохранение портов на второй диск: {}", e),
            }
        }
    }
}