//! 操作日志工作区：只读渲染内存环形缓存，支持级别/关键词过滤。
//!
//! 过滤状态保存在 egui 的临时内存中（不落盘），每次渲染复用
//! [`filtered_items`] 纯函数；颜色一律取自当前主题令牌，浅色主题下也可读。

use crate::icons::IconKind;
use crate::notifications::{Notification, NotificationRing, NotifyLevel};
use crate::widgets::{self, BadgeTone};

/// 按级别/关键词过滤日志（纯函数，便于测试）。
pub fn filtered_items<'a>(
    ring: &'a NotificationRing,
    level: Option<NotifyLevel>,
    query: &str,
) -> Vec<&'a Notification> {
    let query = query.trim().to_ascii_lowercase();
    ring.items()
        .filter(|item| level.map(|l| item.level == l).unwrap_or(true))
        .filter(|item| query.is_empty() || item.message.to_ascii_lowercase().contains(&query))
        .collect()
}

/// 各日志级别的条数（顺序固定：信息/成功/警告/错误）。
pub fn counts_by_level(ring: &NotificationRing) -> [(NotifyLevel, usize); 4] {
    let levels = [
        NotifyLevel::Info,
        NotifyLevel::Success,
        NotifyLevel::Warn,
        NotifyLevel::Error,
    ];
    levels.map(|level| {
        let count = ring.items().filter(|item| item.level == level).count();
        (level, count)
    })
}

/// 日志过滤条件（UI 状态，只保存在 egui 临时内存中）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogFilter {
    /// 只显示该级别；`None` = 全部级别。
    pub level: Option<NotifyLevel>,
    /// 关键词（去首尾空白、大小写不敏感的子串匹配）。
    pub query: String,
}

impl LogFilter {
    /// 级别下拉的全部选项（顺序固定：全部 → 信息 → 成功 → 警告 → 错误）。
    pub const LEVELS: [Option<NotifyLevel>; 5] = [
        None,
        Some(NotifyLevel::Info),
        Some(NotifyLevel::Success),
        Some(NotifyLevel::Warn),
        Some(NotifyLevel::Error),
    ];

    /// 是否设置了任何过滤条件。
    pub fn is_active(&self) -> bool {
        self.level.is_some() || !self.query.trim().is_empty()
    }

    /// 对日志环应用当前过滤条件（复用 [`filtered_items`]）。
    pub fn apply<'a>(&self, ring: &'a NotificationRing) -> Vec<&'a Notification> {
        filtered_items(ring, self.level, &self.query)
    }
}

/// 过滤计数文本：“N / 总数”。
pub fn count_text(matched: usize, total: usize) -> String {
    format!("{matched} / {total}")
}

/// 日志级别的语义色调（计数徽章与条目圆点共用）。
pub fn level_tone(level: NotifyLevel) -> BadgeTone {
    match level {
        NotifyLevel::Info => BadgeTone::Info,
        NotifyLevel::Success => BadgeTone::Success,
        NotifyLevel::Warn => BadgeTone::Warning,
        NotifyLevel::Error => BadgeTone::Danger,
    }
}

/// 过滤状态的 egui 内存 id。
fn filter_id() -> egui::Id {
    egui::Id::unique("log-filter")
}

/// 渲染日志页（仅内存、已脱敏）。
pub fn ui(ring: &NotificationRing, ui: &mut egui::Ui) {
    ui.label(egui::RichText::new("仅保存在内存中；敏感字段在写入时已脱敏。").weak());

    // 过滤状态从 egui 临时内存取出、编辑后写回（不持久化到磁盘）。
    let mut filter: LogFilter = ui
        .ctx()
        .data_mut(|data| data.get_persisted(filter_id()).unwrap_or_default());
    ui.horizontal_wrapped(|ui| {
        ui.label("级别");
        egui::ComboBox::from_id_salt("log-level")
            .selected_text(filter.level.map(NotifyLevel::label).unwrap_or("全部"))
            .show_ui(ui, |ui| {
                for level in LogFilter::LEVELS {
                    let label = level.map(NotifyLevel::label).unwrap_or("全部");
                    ui.selectable_value(&mut filter.level, level, label);
                }
            });
        ui.label("关键词");
        let t = widgets::current_tokens(ui);
        crate::icons::icon(ui, IconKind::Search, 14.0, t.text_secondary);
        ui.add(
            egui::TextEdit::singleline(&mut filter.query)
                .hint_text("匹配消息内容")
                .desired_width(200.0),
        );
        if ui
            .add_enabled(filter.is_active(), egui::Button::new("清除过滤"))
            .clicked()
        {
            filter = LogFilter::default();
        }
    });
    ui.ctx()
        .data_mut(|data| data.insert_persisted(filter_id(), filter.clone()));

    ui.horizontal_wrapped(|ui| {
        for (level, count) in counts_by_level(ring) {
            widgets::badge_dot(
                ui,
                &format!("{}：{count}", level.label()),
                level_tone(level),
            );
        }
    });
    ui.separator();

    let matched = filter.apply(ring);
    ui.horizontal(|ui| {
        ui.label(format!("显示 {}", count_text(matched.len(), ring.len())));
        if filter.is_active() {
            widgets::badge(ui, "已过滤", BadgeTone::Info);
        }
    });

    egui::ScrollArea::vertical()
        .stick_to_bottom(true)
        .show(ui, |ui| {
            if ring.is_empty() {
                widgets::empty_state(ui, "🗒", "暂无日志");
                return;
            }
            if matched.is_empty() {
                widgets::empty_state(ui, "🔍", "没有匹配的日志");
                return;
            }
            for item in matched {
                ui.horizontal(|ui| {
                    widgets::badge_dot(ui, item.level.label(), level_tone(item.level));
                    ui.label(&item.message);
                });
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ring() -> NotificationRing {
        let mut ring = NotificationRing::new(10);
        ring.push(NotifyLevel::Info, "启动");
        ring.push(NotifyLevel::Warn, "PIN=1234 被拒绝");
        ring.push(NotifyLevel::Error, "连接失败");
        ring
    }

    #[test]
    fn filtering_by_level_and_query() {
        let ring = sample_ring();
        assert_eq!(filtered_items(&ring, None, "").len(), 3);
        assert_eq!(filtered_items(&ring, Some(NotifyLevel::Warn), "").len(), 1);
        let by_query = filtered_items(&ring, None, "连接");
        assert_eq!(by_query.len(), 1);
        assert_eq!(by_query[0].level, NotifyLevel::Error);
        // 查询命中脱敏后的占位文本，而不是原始 PIN。
        let pin_query = filtered_items(&ring, None, "1234");
        assert!(pin_query.is_empty());
    }

    #[test]
    fn counts_cover_all_levels() {
        let ring = sample_ring();
        let counts = counts_by_level(&ring);
        assert_eq!(counts[0], (NotifyLevel::Info, 1));
        assert_eq!(counts[1], (NotifyLevel::Success, 0));
        assert_eq!(counts[2], (NotifyLevel::Warn, 1));
        assert_eq!(counts[3], (NotifyLevel::Error, 1));
    }

    #[test]
    fn log_filter_state_drives_results() {
        let ring = sample_ring();
        let empty = LogFilter::default();
        assert!(!empty.is_active());
        assert_eq!(empty.apply(&ring).len(), 3);

        let by_level = LogFilter {
            level: Some(NotifyLevel::Error),
            query: String::new(),
        };
        assert!(by_level.is_active());
        assert_eq!(by_level.apply(&ring).len(), 1);

        let by_query = LogFilter {
            level: None,
            query: "  启动 ".to_owned(),
        };
        assert!(by_query.is_active());
        assert_eq!(by_query.apply(&ring).len(), 1);

        // 级别与关键词同时生效（交集）。
        let both = LogFilter {
            level: Some(NotifyLevel::Warn),
            query: "连接".to_owned(),
        };
        assert!(both.apply(&ring).is_empty());
    }

    #[test]
    fn log_filter_levels_are_ordered_and_distinct() {
        assert_eq!(LogFilter::LEVELS[0], None);
        assert_eq!(LogFilter::LEVELS.len(), 5);
        for (i, a) in LogFilter::LEVELS.iter().enumerate() {
            for b in &LogFilter::LEVELS[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn count_text_shows_matched_over_total() {
        assert_eq!(count_text(3, 10), "3 / 10");
        assert_eq!(count_text(0, 0), "0 / 0");
    }

    #[test]
    fn level_tones_are_semantic_and_distinct() {
        assert_eq!(level_tone(NotifyLevel::Info), BadgeTone::Info);
        assert_eq!(level_tone(NotifyLevel::Success), BadgeTone::Success);
        assert_eq!(level_tone(NotifyLevel::Warn), BadgeTone::Warning);
        assert_eq!(level_tone(NotifyLevel::Error), BadgeTone::Danger);
        let tones = [
            level_tone(NotifyLevel::Info),
            level_tone(NotifyLevel::Success),
            level_tone(NotifyLevel::Warn),
            level_tone(NotifyLevel::Error),
        ];
        for (i, a) in tones.iter().enumerate() {
            for b in &tones[i + 1..] {
                assert_ne!(a, b, "不同级别应使用不同色调");
            }
        }
    }
}
