//! Оператор 2 — распределение целей по спискам уровней блокировки.
//!
//! Один списк = один урвень/тип блокировки. Цель попадает в списк по
//! наличию и типу зафиксированной блокировки в её трафике.

use crate::models::{BlockLevel, ListAssignment};
use super::collector::SourceResolver;

pub struct Classifier;

impl Classifier {
    pub fn new() -> Self {
        Self
    }

    /// Присваивает цели урвень блокировки по её трафику.
    pub fn classify(&self, event: &crate::models::TrafficEvent) -> Option<ListAssignment> {
        let (source, kind) = SourceResolver::resolve(&event.target, &event.target_type);

        // DPI-редирект в HTTP-ответе — прямой сигнал блокировки от ТСПУ,
        // даже если аномалия по трафику ещё не зафиксирована.
        if event.dpi_redirect {
            return Some(ListAssignment {
                target: event.target.clone(),
                source,
                kind,
                level: BlockLevel::PayloadDpi,
                reason: "dpi-редирект в http-ответе (либа zapret2)".to_string(),
            });
        }

        if !event.is_anomaly {
            return Some(ListAssignment {
                target: event.target.clone(),
                source,
                kind,
                level: BlockLevel::Clean,
                reason: "блокировка не зафиксирована".to_string(),
            });
        }

        let reason = event.anomaly_reason.as_deref().unwrap_or("").to_lowercase();
        let level = if reason.contains("rst") || reason.contains("сброс") || reason.contains("reset") {
            BlockLevel::Reset
        } else if reason.contains("тормоз") || reason.contains("throttl") || reason.contains("замедл") {
            BlockLevel::Throttle
        } else if reason.contains("таймаут") || reason.contains("timeout") {
            BlockLevel::Blackhole
        } else if reason.contains("ретранс") || reason.contains("retrans") {
            BlockLevel::PayloadDpi
        } else {
            BlockLevel::SniDpi
        };

        Some(ListAssignment {
            target: event.target.clone(),
            source,
            kind,
            level,
            reason: event
                .anomaly_reason
                .clone()
                .unwrap_or_else(|| "аномалия трафика".to_string()),
        })
    }
}
