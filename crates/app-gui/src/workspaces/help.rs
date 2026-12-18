//! 帮助 / 关于工作区：快捷键、工作区说明与安全须知。

/// 一个帮助区块。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelpSection {
    pub title: &'static str,
    pub items: Vec<(&'static str, &'static str)>,
}

/// 全部帮助内容（纯数据，便于测试与 UI 复用）。
pub fn sections() -> Vec<HelpSection> {
    vec![
        HelpSection {
            title: "全局快捷键",
            items: vec![
                ("r", "刷新仪表盘"),
                ("t", "切换深浅主题"),
                ("q", "退出（弹出确认）"),
                ("侧栏", "点击切换工作区"),
            ],
        },
        HelpSection {
            title: "工作区",
            items: vec![
                ("仪表盘", "设备/PCSC/工具/审计后端/OATH 摘要"),
                ("PIN / 配置 / 重置", "设置或修改 PIN、配置策略、重置设备"),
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

/// 渲染帮助页。
pub fn ui(ui: &mut egui::Ui) {
    ui.label(egui::RichText::new("PicoKey GUI").strong());
    ui.label(format!("版本：{}", env!("CARGO_PKG_VERSION")));
    ui.label(egui::RichText::new("原生 Rust 桌面管理工具（不依赖 Python 运行时）").weak());
    ui.add_space(8.0);

    for section in sections() {
        ui.separator();
        ui.label(egui::RichText::new(section.title).strong());
        egui::Grid::new(format!("help-{}", section.title))
            .num_columns(2)
            .striped(true)
            .show(ui, |ui| {
                for (key, value) in &section.items {
                    ui.label(egui::RichText::new(*key).strong());
                    ui.label(*value);
                    ui.end_row();
                }
            });
    }

    ui.add_space(8.0);
    ui.separator();
    ui.label(egui::RichText::new("安全说明").strong());
    for note in security_notes() {
        ui.label(format!("• {note}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections_cover_all_workspaces_and_shortcuts() {
        let sections = sections();
        assert!(sections.len() >= 2);
        let workspaces = &sections[1].items;
        assert_eq!(workspaces.len(), 9);
        assert!(workspaces
            .iter()
            .any(|(name, _)| *name == "离线工具 / 安全审计"));
        assert!(workspaces.iter().any(|(name, _)| *name == "帮助 / 关于"));
        let shortcuts = &sections[0].items;
        assert!(shortcuts.iter().any(|(key, _)| *key == "q"));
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
}
