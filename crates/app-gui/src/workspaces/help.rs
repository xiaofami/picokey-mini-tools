//! 帮助 / 关于工作区：快捷键、工作区说明、版本与构建信息、安全须知。

use crate::icons::IconKind;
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

/// 渲染帮助页（规格 9.10）：关于卡、分组卡、安全说明卡。
pub fn ui(ui: &mut egui::Ui) {
    use crate::theme::{FONT_BODY, FONT_CAPTION};

    let t = widgets::current_tokens(ui);

    // 关于卡：产品名 + 版本/平台/构建/界面技术栈。
    widgets::card_icon(ui, "help-about", IconKind::Help, "PicoKey GUI", |ui| {
        let rows: Vec<(String, String)> = build_info()
            .into_iter()
            .map(|(key, value)| (key.to_owned(), value))
            .collect();
        widgets::kv_grid(ui, "help-build-info", &rows);
        ui.add_space(4.0);
        ui.label(
            egui::RichText::new("原生 Rust 桌面管理工具（不依赖 Python 运行时）")
                .size(FONT_CAPTION)
                .color(t.text_tertiary),
        );
    });

    // 分组卡：快捷键 / 工作区说明等。
    for section in sections() {
        ui.add_space(12.0);
        widgets::card_icon(ui, section.title, section.icon, section.title, |ui| {
            egui::Grid::new(format!("help-{}", section.title))
                .num_columns(2)
                .striped(true)
                .spacing([24.0, 8.0])
                .show(ui, |ui| {
                    for (key, value) in &section.items {
                        ui.label(
                            egui::RichText::new(*key)
                                .size(FONT_BODY)
                                .strong()
                                .color(t.text_primary),
                        );
                        ui.label(
                            egui::RichText::new(*value)
                                .size(FONT_BODY)
                                .color(t.text_secondary),
                        );
                        ui.end_row();
                    }
                });
        });
    }

    // 安全说明卡：项目符号行 13，行距 8。
    ui.add_space(12.0);
    widgets::card_icon(ui, "help-security", IconKind::Shield, "安全说明", |ui| {
        for (index, note) in security_notes().iter().enumerate() {
            if index > 0 {
                ui.add_space(8.0);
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
    });

    ui.add_space(24.0);
}

#[cfg(test)]
mod tests {
    use super::*;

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
