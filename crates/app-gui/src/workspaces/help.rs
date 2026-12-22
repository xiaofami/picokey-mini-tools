//! 帮助 / 关于工作区：快捷键、工作区说明、版本与构建信息、安全须知。

use crate::icons::IconKind;
use crate::theme::{
    FONT_BODY, FONT_CAPTION, SPACING_LG, SPACING_MD, SPACING_SM, SPACING_XL, SPACING_XS,
};
use crate::widgets;

/// 一个帮助区块。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelpSection {
    pub title: &'static str,
    pub icon: IconKind,
    pub items: Vec<(&'static str, &'static str)>,
}

/// 全部帮助内容（纯数据，便于测试与 UI 复用）。
pub fn sections() -> Vec<HelpSection> {
    vec![
        HelpSection {
            title: "全局快捷键",
            icon: IconKind::Help,
            items: vec![
                ("r", "刷新当前页"),
                ("t", "切换深浅主题"),
                ("q", "退出（弹出确认）"),
                ("侧栏", "点击切换工作区"),
            ],
        },
        HelpSection {
            title: "工作区",
            icon: IconKind::Dashboard,
            items: vec![
                ("仪表盘", "概览指标卡、后端状态与快捷入口"),
                ("设备信息", "picokey info 全量字段、可折叠分组与复制"),
                ("安全与配置", "PIN 管理、策略配置、危险操作三个页签"),
                ("Passkey", "resident passkey 列表、搜索与删除"),
                ("OATH / TOTP / HOTP", "账户增删改、验证码、access code"),
                ("EF_PHY / LED", "读取/写入物理配置、预设、BOOTSEL"),
                ("备份 / 恢复 / 刷固件", "BOOTSEL 向导、进度与强确认"),
                ("离线工具 / 安全审计", "结构查看、提取、迁移、PIN 审计"),
                ("操作日志", "本次会话的内存日志（已脱敏）"),
                ("帮助 / 关于", "快捷键、工作区说明与安全须知"),
            ],
        },
    ]
}

/// 安全须知（不承诺任何未实现的能力）。
pub fn security_notes() -> Vec<&'static str> {
    vec![
        "PIN / secret / access code 只存在于内存中的隐藏输入，不写入日志、通知或配置。",
        "操作日志是固定容量的内存环形缓存，敏感值在写入前脱敏；退出即丢失。",
        "重置 / 恢复 / 刷机 / BOOTSEL 等危险操作需要精确输入确认文本。",
        "备份与迁移的输出文件由 core 层强制 0600 并拒绝符号链接。",
        "验证码与审计结果属于敏感信息：不要截图、上传或粘贴到聊天工具。",
        "真实设备操作无法在无设备环境验证；本程序不替用户输入 PIN。",
    ]
}

/// 版本与构建信息（纯数据，便于测试）。
pub fn build_info() -> Vec<(&'static str, String)> {
    vec![
        ("版本", env!("CARGO_PKG_VERSION").to_owned()),
        (
            "构建",
            if cfg!(debug_assertions) {
                "调试（debug）".to_owned()
            } else {
                "发布（release）".to_owned()
            },
        ),
        (
            "平台",
            format!("{} / {}", std::env::consts::OS, std::env::consts::ARCH),
        ),
        ("界面", "egui + eframe（glow/OpenGL）".to_owned()),
    ]
}

/// 帮助页切两列的最小内容宽。
pub const TWO_COLUMN_MIN_WIDTH: f32 = 900.0;

/// 帮助页列数：内容宽 <900 单列，≥900 两列。
pub fn column_count(width: f32) -> usize {
    if width >= TWO_COLUMN_MIN_WIDTH {
        2
    } else {
        1
    }
}

/// 帮助页的卡片类型（[`HelpCard::ALL`] 的顺序也是单列时的堆叠顺序）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelpCard {
    About,
    Shortcuts,
    Workspaces,
    Security,
}

impl HelpCard {
    /// 全部卡片（单列堆叠顺序：关于 → 快捷键 → 工作区 → 安全说明）。
    pub const ALL: [Self; 4] = [
        Self::About,
        Self::Shortcuts,
        Self::Workspaces,
        Self::Security,
    ];

    /// 卡片标题；快捷键/工作区卡片复用 [`sections`] 的标题。
    pub fn title(self) -> &'static str {
        match self {
            Self::About => "关于 PicoKey GUI",
            Self::Shortcuts => "全局快捷键",
            Self::Workspaces => "工作区",
            Self::Security => "安全说明",
        }
    }
}

/// 按列数分配卡片：单列时全部纵向堆叠；
/// 两列时左 = 关于 + 全局快捷键，右 = 工作区分组 + 安全说明。
pub fn column_layout(columns: usize) -> Vec<Vec<HelpCard>> {
    if columns >= 2 {
        vec![
            vec![HelpCard::About, HelpCard::Shortcuts],
            vec![HelpCard::Workspaces, HelpCard::Security],
        ]
    } else {
        vec![HelpCard::ALL.to_vec()]
    }
}

/// 卡片内容撑满所在列宽（帮助页不设固定最大宽度）。
fn fill(ui: &mut egui::Ui) {
    ui.set_min_width(ui.available_width());
}

/// 渲染帮助页（规格 9.10）：关于、快捷键、工作区、安全说明四张卡，按内容宽 1/2 列排列。
pub fn ui(ui: &mut egui::Ui) {
    let columns = column_count(ui.available_width());
    if columns > 1 {
        ui.columns(columns, |columns| {
            let layout = column_layout(columns.len());
            for (column, cards) in columns.iter_mut().zip(layout) {
                for (index, card) in cards.iter().enumerate() {
                    if index > 0 {
                        column.add_space(SPACING_MD);
                    }
                    help_card(*card, column);
                }
            }
        });
    } else {
        for (index, card) in HelpCard::ALL.iter().enumerate() {
            if index > 0 {
                ui.add_space(SPACING_MD);
            }
            help_card(*card, ui);
        }
    }
    ui.add_space(SPACING_XL);
}

/// 按卡片类型渲染；每张卡片都撑满所在列宽。
fn help_card(card: HelpCard, ui: &mut egui::Ui) {
    match card {
        HelpCard::About => about_card(ui),
        HelpCard::Shortcuts => {
            if let Some(section) = sections()
                .into_iter()
                .find(|section| section.title == HelpCard::Shortcuts.title())
            {
                section_card(ui, &section, true);
            }
        }
        HelpCard::Workspaces => {
            if let Some(section) = sections()
                .into_iter()
                .find(|section| section.title == HelpCard::Workspaces.title())
            {
                section_card(ui, &section, false);
            }
        }
        HelpCard::Security => security_card(ui),
    }
}

/// 关于卡：产品名 + 版本/平台/构建/界面技术栈。
fn about_card(ui: &mut egui::Ui) {
    widgets::card_icon(
        ui,
        "help-about",
        IconKind::Info,
        HelpCard::About.title(),
        |ui| {
            fill(ui);
            let rows: Vec<(String, String)> = build_info()
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect();
            widgets::kv_grid(ui, "help-build-info", &rows);
            ui.add_space(SPACING_XS);
            let t = widgets::current_tokens(ui);
            ui.add(
                egui::Label::new(
                    egui::RichText::new("原生 Rust 桌面管理工具（不依赖 Python 运行时）")
                        .size(FONT_CAPTION)
                        .color(t.text_tertiary),
                )
                .wrap(),
            );
        },
    );
}

/// 快捷键 / 工作区表格卡：两列键值，行距统一；快捷键的键用等宽字体。
fn section_card(ui: &mut egui::Ui, section: &HelpSection, mono_keys: bool) {
    widgets::card_icon(ui, section.title, section.icon, section.title, |ui| {
        fill(ui);
        let t = widgets::current_tokens(ui);
        let max_width = ui.available_width();
        egui::Grid::new(format!("help-{}", section.title))
            .num_columns(2)
            .striped(true)
            .spacing([SPACING_LG, SPACING_SM])
            .max_col_width(max_width)
            .show(ui, |ui| {
                for (key, value) in &section.items {
                    let mut key_text = egui::RichText::new(*key)
                        .size(FONT_BODY)
                        .strong()
                        .color(t.text_primary);
                    if mono_keys {
                        key_text = key_text.monospace();
                    }
                    ui.add(egui::Label::new(key_text).wrap());
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(*value)
                                .size(FONT_BODY)
                                .color(t.text_secondary),
                        )
                        .wrap(),
                    );
                    ui.end_row();
                }
            });
    });
}

/// 安全说明卡：项目符号行，行距 8。
fn security_card(ui: &mut egui::Ui) {
    widgets::card_icon(
        ui,
        "help-security",
        IconKind::Shield,
        HelpCard::Security.title(),
        |ui| {
            fill(ui);
            let t = widgets::current_tokens(ui);
            for (index, note) in security_notes().iter().enumerate() {
                if index > 0 {
                    ui.add_space(SPACING_SM);
                }
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new("•")
                            .size(FONT_BODY)
                            .color(t.text_tertiary),
                    );
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(*note)
                                .size(FONT_BODY)
                                .color(t.text_primary),
                        )
                        .wrap(),
                    );
                });
            }
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_count_switches_at_900() {
        assert_eq!(column_count(0.0), 1);
        assert_eq!(column_count(899.0), 1);
        assert_eq!(column_count(899.9), 1);
        assert_eq!(column_count(900.0), 2);
        assert_eq!(column_count(1600.0), 2);
    }

    #[test]
    fn column_layout_assigns_all_cards_per_breakpoint() {
        // 共四张卡，标题互不重复。
        assert_eq!(HelpCard::ALL.len(), 4);
        for (index, a) in HelpCard::ALL.iter().enumerate() {
            for b in &HelpCard::ALL[index + 1..] {
                assert_ne!(a, b);
                assert_ne!(a.title(), b.title(), "卡片标题应可区分");
            }
        }

        let single = column_layout(column_count(899.0));
        assert_eq!(single.len(), 1);
        assert_eq!(single[0], HelpCard::ALL.to_vec(), "单列时全部纵向堆叠");

        let two = column_layout(column_count(900.0));
        assert_eq!(two.len(), 2);
        assert_eq!(two[0], vec![HelpCard::About, HelpCard::Shortcuts]);
        assert_eq!(two[1], vec![HelpCard::Workspaces, HelpCard::Security]);
        let total: usize = two.iter().map(Vec::len).sum();
        assert_eq!(total, HelpCard::ALL.len(), "两列不得丢失或重复卡片");
    }

    #[test]
    fn content_items_are_complete() {
        let sections = sections();
        let shortcuts = &sections[0].items;
        for key in ["r", "t", "q"] {
            assert!(shortcuts.iter().any(|(k, _)| *k == key), "缺少快捷键 {key}");
        }
        assert!(shortcuts.iter().any(|(k, _)| *k == "侧栏"));
        assert_eq!(sections[1].items.len(), 10, "工作区条目应齐全");
        assert_eq!(security_notes().len(), 6);
        assert_eq!(build_info().len(), 4);
    }

    #[test]
    fn sections_cover_all_workspaces_and_shortcuts() {
        let sections = sections();
        assert!(sections.len() >= 2);
        let workspaces = &sections[1].items;
        assert_eq!(workspaces.len(), 10);
        assert!(workspaces.iter().any(|(name, _)| *name == "设备信息"));
        assert!(workspaces.iter().any(|(name, _)| *name == "安全与配置"));
        assert!(workspaces
            .iter()
            .any(|(name, _)| *name == "离线工具 / 安全审计"));
        assert!(workspaces.iter().any(|(name, _)| *name == "帮助 / 关于"));
        let shortcuts = &sections[0].items;
        assert!(shortcuts.iter().any(|(key, _)| *key == "q"));
    }

    #[test]
    fn help_sections_carry_distinct_icons() {
        let sections = sections();
        assert_eq!(sections[0].icon, IconKind::Help);
        assert_eq!(sections[1].icon, IconKind::Dashboard);
        for (i, a) in sections.iter().enumerate() {
            for b in &sections[i + 1..] {
                assert_ne!(a.icon, b.icon, "帮助分组图标应互不相同");
            }
        }
    }

    #[test]
    fn security_notes_do_not_contain_secrets() {
        let notes = security_notes();
        assert!(!notes.is_empty());
        for note in notes {
            assert!(!note.contains("123456"));
            assert!(!note.to_ascii_lowercase().contains("hunter2"));
        }
    }

    #[test]
    fn build_info_reports_version_and_platform() {
        let rows = build_info();
        let get = |key: &str| {
            rows.iter()
                .find(|(k, _)| *k == key)
                .map(|(_, value)| value.as_str())
        };
        assert_eq!(get("版本"), Some(env!("CARGO_PKG_VERSION")));
        let platform = get("平台").unwrap();
        assert!(platform.contains(std::env::consts::OS));
        assert!(platform.contains(std::env::consts::ARCH));
        let build = get("构建").unwrap();
        assert_eq!(build.contains("调试"), cfg!(debug_assertions));
        assert_eq!(build.contains("发布"), !cfg!(debug_assertions));
        assert!(get("界面").unwrap().contains("egui"));
        // 帮助页不展示任何 secret。
        for (_, value) in &rows {
            assert!(!value.to_ascii_lowercase().contains("pin"));
        }
    }
}
