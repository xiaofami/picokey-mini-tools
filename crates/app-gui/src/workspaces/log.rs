//! 操作日志工作区：只读渲染内存环形缓存。

use crate::notifications::{Notification, NotificationRing, NotifyLevel};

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

/// 渲染日志页（仅内存、已脱敏）。
pub fn ui(ring: &NotificationRing, ui: &mut egui::Ui) {
    ui.label(egui::RichText::new("仅保存在内存中；敏感字段在写入时已脱敏。").weak());
    ui.horizontal(|ui| {
        for (level, count) in counts_by_level(ring) {
            ui.colored_label(
                crate::widgets::notify_color(level),
                format!("{}：{count}", level.label()),
            );
        }
    });
    ui.separator();
    egui::ScrollArea::vertical()
        .stick_to_bottom(true)
        .show(ui, |ui| {
            if ring.is_empty() {
                ui.label(egui::RichText::new("暂无日志").weak());
                return;
            }
            for item in ring.items() {
                let color = crate::widgets::notify_color(item.level);
                ui.horizontal(|ui| {
                    ui.colored_label(color, egui::RichText::new(item.level.label()).strong());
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
}
