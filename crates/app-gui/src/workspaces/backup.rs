//! 备份 / 恢复 / 刷固件工作区：BOOTSEL 提示、自动等待检测、进度与强确认。
//!
//! 长操作经 [`Task`] 在线程里执行（GUI 不会阻塞）；测试用 `start_inline`
//! 同步执行并直接检查状态机。危险操作确认文本：`BACKUP` / `RESTORE` / `FLASH`。

use std::path::{Path, PathBuf};
use std::sync::Arc;

use core_backup::export::{export_backup, BackupArtifacts};
use core_backup::picotool::{
    wait_for_bootsel, BootselDevice, BootselWait, PicotoolError, PicotoolRunner, BOOTSEL_HINT,
};

use crate::icons::IconKind;
use crate::notifications::{NotificationRing, NotifyLevel};
use crate::state::{ConfirmGate, ConfirmKind, Confirmed, Task, TaskUpdate};
use crate::widgets::{self, BadgeTone, ProgressState};

/// 向导模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BackupMode {
    #[default]
    Backup,
    Restore,
    FlashFirmware,
}

impl BackupMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::Backup => "导出备份",
            Self::Restore => "恢复备份",
            Self::FlashFirmware => "刷写固件",
        }
    }

    pub fn confirm_kind(self) -> ConfirmKind {
        match self {
            Self::Backup => ConfirmKind::Backup,
            Self::Restore => ConfirmKind::Restore,
            Self::FlashFirmware => ConfirmKind::FlashFirmware,
        }
    }

    pub fn path_label(self) -> &'static str {
        match self {
            Self::Backup => "输出路径（.uf2 或目录内文件名）",
            Self::Restore => "备份镜像路径（.bin）",
            Self::FlashFirmware => "固件路径（.uf2）",
        }
    }
}

/// 向导阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WizardStep {
    #[default]
    Idle,
    Confirm,
    WaitingBootsel,
    Running,
    Done,
    Failed,
}

impl WizardStep {
    pub fn label(self) -> &'static str {
        match self {
            Self::Idle => "空闲",
            Self::Confirm => "等待确认",
            Self::WaitingBootsel => "等待 BOOTSEL 设备",
            Self::Running => "执行中",
            Self::Done => "完成",
            Self::Failed => "失败",
        }
    }

    pub fn is_busy(self) -> bool {
        matches!(self, Self::WaitingBootsel | Self::Running)
    }
}

/// 向导步骤条的四步（顺序固定）。
pub const WIZARD_STEPS: [&str; 4] = ["确认", "等待 BOOTSEL", "执行", "完成"];

/// 步骤条中单个步骤的状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepState {
    /// 尚未到达。
    Pending,
    /// 当前步骤。
    Active,
    /// 已完成。
    Done,
    /// 失败（向导已终止）。
    Failed,
}

/// 把向导阶段映射为步骤条状态（纯函数，便于测试）。
///
/// 失败时无法精确知道停在哪一步，统一把“执行”标为失败：
/// 真实错误原因由状态栏文本展示。
pub fn step_states(step: WizardStep) -> [StepState; 4] {
    use StepState::{Active, Done, Failed, Pending};
    match step {
        WizardStep::Idle => [Pending; 4],
        WizardStep::Confirm => [Active, Pending, Pending, Pending],
        WizardStep::WaitingBootsel => [Done, Active, Pending, Pending],
        WizardStep::Running => [Done, Done, Active, Pending],
        WizardStep::Done => [Done; 4],
        WizardStep::Failed => [Done, Done, Failed, Pending],
    }
}

/// 是否提供并允许点击“重启设备”按钮。
///
/// 只有备份（`picotool save` 后设备仍停在 BOOTSEL）需要手动重启；
/// 恢复/刷机使用 `picotool load -x` 会自动重启。演示后端必须禁用。
pub fn can_reboot(mode: BackupMode, step: WizardStep, busy: bool, real_backend: bool) -> bool {
    mode == BackupMode::Backup && step == WizardStep::Done && !busy && real_backend
}

/// 后台任务结果（不含任何备份内容）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupTaskResult {
    Exported(BackupArtifacts),
    Restored,
    Flashed,
}

/// 把 `Arc<dyn PicotoolRunner>` 适配成可移入线程的具体类型。
#[derive(Clone)]
pub struct SharedPicotool(pub Arc<dyn PicotoolRunner + Send + Sync>);

impl PicotoolRunner for SharedPicotool {
    fn probe(&self) -> Result<BootselDevice, PicotoolError> {
        self.0.probe()
    }

    fn dump_bin(&self, output: &Path) -> Result<(), PicotoolError> {
        self.0.dump_bin(output)
    }

    fn load_image(&self, input: &Path) -> Result<(), PicotoolError> {
        self.0.load_image(input)
    }

    fn flash_firmware(&self, firmware: &Path) -> Result<(), PicotoolError> {
        self.0.flash_firmware(firmware)
    }

    fn reboot(&self) -> Result<(), PicotoolError> {
        self.0.reboot()
    }
}

/// 同步执行一次向导动作（供后台线程与测试复用）。
pub fn run_mode<R: PicotoolRunner + ?Sized>(
    mode: BackupMode,
    runner: &R,
    path: &Path,
    wait: &BootselWait,
    notify: &mut dyn FnMut(&str),
) -> Result<BackupTaskResult, String> {
    match mode {
        BackupMode::Backup => {
            wait_for_bootsel(runner, wait, notify).map_err(|e| e.to_string())?;
            notify("已检测到 BOOTSEL 设备，开始导出备份…");
            export_backup(runner, path)
                .map(BackupTaskResult::Exported)
                .map_err(|e| e.to_string())
        }
        BackupMode::Restore => {
            wait_for_bootsel(runner, wait, notify).map_err(|e| e.to_string())?;
            notify("已检测到 BOOTSEL 设备，开始写入备份…");
            runner.load_image(path).map_err(|e| e.to_string())?;
            Ok(BackupTaskResult::Restored)
        }
        BackupMode::FlashFirmware => {
            wait_for_bootsel(runner, wait, notify).map_err(|e| e.to_string())?;
            notify("已检测到 BOOTSEL 设备，开始刷写固件…");
            runner.flash_firmware(path).map_err(|e| e.to_string())?;
            Ok(BackupTaskResult::Flashed)
        }
    }
}

/// 备份/恢复/刷机工作区状态机。
#[derive(Debug)]
pub struct BackupWorkspace {
    pub mode: BackupMode,
    pub output_path: String,
    pub input_path: String,
    pub firmware_path: String,
    pub confirm: ConfirmGate,
    pub step: WizardStep,
    pub progress: Option<ProgressState>,
    pub messages: NotificationRing,
    pub bootsel_hint: Option<String>,
    pub wait: BootselWait,
    pub artifacts: Option<BackupArtifacts>,
    pub task: Option<Task<BackupTaskResult>>,
    pub status: String,
}

impl Default for BackupWorkspace {
    fn default() -> Self {
        // 默认把备份放在下载目录（可编辑）；不读取/保存任何敏感配置。
        let output_path = directories::UserDirs::new()
            .and_then(|dirs| {
                dirs.download_dir()
                    .map(|dir| dir.join("picokey-backup.uf2"))
            })
            .map(|path| path.display().to_string())
            .unwrap_or_default();
        Self {
            mode: BackupMode::default(),
            output_path,
            input_path: String::new(),
            firmware_path: String::new(),
            confirm: ConfirmGate::default(),
            step: WizardStep::default(),
            progress: None,
            messages: NotificationRing::new(200),
            bootsel_hint: None,
            wait: BootselWait {
                poll_interval: std::time::Duration::from_millis(500),
                max_attempts: Some(120),
            },
            artifacts: None,
            task: None,
            status: String::new(),
        }
    }
}

impl BackupWorkspace {
    /// 当前模式使用的路径。
    pub fn path_text(&self) -> &str {
        match self.mode {
            BackupMode::Backup => &self.output_path,
            BackupMode::Restore => &self.input_path,
            BackupMode::FlashFirmware => &self.firmware_path,
        }
    }

    pub fn path(&self) -> Result<PathBuf, String> {
        let text = self.path_text().trim();
        if text.is_empty() {
            return Err(format!("请填写{}", self.mode.path_label()));
        }
        Ok(PathBuf::from(text))
    }

    /// 发起强确认请求。
    pub fn request(&mut self) {
        self.confirm.request(self.mode.confirm_kind());
        self.step = WizardStep::Confirm;
        self.status = self.mode.confirm_kind().warning().to_owned();
    }

    /// 校验确认文本并启动后台任务（线程）。
    pub fn start<R: PicotoolRunner + Send + 'static>(&mut self, runner: R) -> Result<(), String> {
        let confirmed = self.confirm.try_confirm().map_err(|e| e.to_string())?;
        self.handle_confirmed(runner, confirmed)
    }

    /// 校验确认文本并同步执行（测试/无 UI 环境）。
    pub fn start_inline<R: PicotoolRunner + 'static>(&mut self, runner: R) -> Result<(), String> {
        let confirmed = self.confirm.try_confirm().map_err(|e| e.to_string())?;
        self.handle_confirmed_inline(runner, confirmed)
    }

    pub fn handle_confirmed<R: PicotoolRunner + Send + 'static>(
        &mut self,
        runner: R,
        confirmed: Confirmed,
    ) -> Result<(), String> {
        let (mode, path, wait) = self.prepare(confirmed)?;
        self.task = Some(Task::spawn(Self::job(mode, runner, path, wait)));
        Ok(())
    }

    pub fn handle_confirmed_inline<R: PicotoolRunner + 'static>(
        &mut self,
        runner: R,
        confirmed: Confirmed,
    ) -> Result<(), String> {
        let (mode, path, wait) = self.prepare(confirmed)?;
        self.task = Some(Task::run_inline(Self::job(mode, runner, path, wait)));
        Ok(())
    }

    /// 校验确认与路径，并进入“等待 BOOTSEL”阶段。
    fn prepare(
        &mut self,
        confirmed: Confirmed,
    ) -> Result<(BackupMode, PathBuf, BootselWait), String> {
        if confirmed.kind != self.mode.confirm_kind() {
            return Err("确认动作与当前向导模式不匹配".to_owned());
        }
        let path = self.path()?;
        let mode = self.mode;
        let wait = self.wait.clone();
        self.step = WizardStep::WaitingBootsel;
        self.progress = Some(ProgressState::indeterminate("等待 BOOTSEL 设备…"));
        self.messages.clear();
        self.bootsel_hint = None;
        self.artifacts = None;
        self.status = "正在等待 BOOTSEL 设备…".to_owned();
        Ok((mode, path, wait))
    }

    fn job<R: PicotoolRunner + 'static>(
        mode: BackupMode,
        runner: R,
        path: PathBuf,
        wait: BootselWait,
    ) -> impl FnOnce(&mut dyn FnMut(TaskUpdate<BackupTaskResult>)) {
        move |emit: &mut dyn FnMut(TaskUpdate<BackupTaskResult>)| {
            emit(TaskUpdate::Progress {
                label: format!("{}：等待 BOOTSEL 设备…", mode.label()),
                fraction: None,
            });
            let mut notify = |message: &str| {
                emit(TaskUpdate::Message {
                    level: NotifyLevel::Info,
                    message: message.to_owned(),
                });
            };
            match run_mode(mode, &runner, &path, &wait, &mut notify) {
                Ok(done) => emit(TaskUpdate::Done(done)),
                Err(error) => emit(TaskUpdate::Failed(error)),
            }
        }
    }

    /// 非阻塞地消费后台更新（GUI 每帧调用）。
    pub fn poll(&mut self) {
        let Some(task) = self.task.as_mut() else {
            return;
        };
        let updates = task.poll();
        let finished = task.is_finished();
        for update in updates {
            self.handle_update(update);
        }
        if finished {
            self.task = None;
        }
    }

    /// 应用一条任务更新（纯状态机，便于测试阶段切换）。
    pub fn handle_update(&mut self, update: TaskUpdate<BackupTaskResult>) {
        match update {
            TaskUpdate::Progress { label, fraction } => {
                self.progress = Some(ProgressState { label, fraction });
                if self.step == WizardStep::WaitingBootsel && fraction.is_some() {
                    self.step = WizardStep::Running;
                }
            }
            TaskUpdate::Message { level, message } => {
                if message.contains("BOOTSEL") {
                    self.bootsel_hint = Some(message.clone());
                }
                // 设备已进入 BOOTSEL 并开始实际读写：切入“执行中”阶段。
                if message.contains("已检测到 BOOTSEL") {
                    self.step = WizardStep::Running;
                    self.progress = Some(ProgressState::indeterminate("正在执行…"));
                }
                self.messages.push(level, message);
            }
            TaskUpdate::Done(result) => {
                self.step = WizardStep::Done;
                self.progress = None;
                self.status = match &result {
                    BackupTaskResult::Exported(artifacts) => format!(
                        "备份完成：{} 字节，已写出 .bin/.uf2/.sha256",
                        artifacts.image_len
                    ),
                    BackupTaskResult::Restored => "备份已恢复到设备".to_owned(),
                    BackupTaskResult::Flashed => "固件已刷写".to_owned(),
                };
                if let BackupTaskResult::Exported(artifacts) = result {
                    self.artifacts = Some(artifacts);
                }
            }
            TaskUpdate::Failed(error) => {
                self.step = WizardStep::Failed;
                self.progress = None;
                self.status = format!("操作失败：{error}");
            }
        }
    }

    /// 是否正在后台执行。
    pub fn is_busy(&self) -> bool {
        self.step.is_busy()
            || self
                .task
                .as_ref()
                .map(|t| !t.is_finished())
                .unwrap_or(false)
    }

    /// 结果摘要行（不含备份内容）。
    pub fn result_rows(&self) -> Vec<(String, String)> {
        let Some(artifacts) = &self.artifacts else {
            return Vec::new();
        };
        vec![
            (
                "镜像大小".to_owned(),
                format!("{} 字节", artifacts.image_len),
            ),
            (".bin".to_owned(), artifacts.bin.display().to_string()),
            (".uf2".to_owned(), artifacts.uf2.display().to_string()),
            (".sha256".to_owned(), artifacts.sha256.display().to_string()),
            (".bin SHA-256".to_owned(), artifacts.bin_sha256.clone()),
            (".uf2 SHA-256".to_owned(), artifacts.uf2_sha256.clone()),
        ]
    }
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------

/// 四步向导步骤条：已完成（绿）、当前（强调色）、失败（红）、未到达（次要色）。
fn step_bar(ui: &mut egui::Ui, step: WizardStep) {
    let t = widgets::current_tokens(ui);
    let states = step_states(step);
    ui.horizontal_wrapped(|ui| {
        for (index, (label, state)) in WIZARD_STEPS.iter().zip(states).enumerate() {
            if index > 0 {
                ui.label(egui::RichText::new("›").color(t.text_secondary));
            }
            let (color, text) = match state {
                StepState::Pending => (t.text_secondary, (*label).to_owned()),
                StepState::Active => (t.accent, format!("{label}（进行中）")),
                StepState::Done => (t.success, format!("✓ {label}")),
                StepState::Failed => (t.danger, format!("✗ {label}")),
            };
            let rich = egui::RichText::new(text).color(color);
            ui.label(if state == StepState::Active {
                rich.strong()
            } else {
                rich
            });
        }
    });
}

/// 通知级别的语义色调（消息列表的圆点徽章）。
fn message_tone(level: NotifyLevel) -> BadgeTone {
    match level {
        NotifyLevel::Info => BadgeTone::Info,
        NotifyLevel::Success => BadgeTone::Success,
        NotifyLevel::Warn => BadgeTone::Warning,
        NotifyLevel::Error => BadgeTone::Danger,
    }
}

/// 备份/恢复/刷机页面。
///
/// `runner` 由应用注入；`enabled=false`（演示后端）时禁用会写真实文件的操作。
pub fn ui(
    state: &mut BackupWorkspace,
    runner: &Arc<dyn PicotoolRunner + Send + Sync>,
    enabled: bool,
    ui: &mut egui::Ui,
) {
    state.poll();

    ui.horizontal(|ui| {
        let t = widgets::current_tokens(ui);
        crate::icons::icon(ui, IconKind::Backup, 16.0, t.accent);
        for mode in [
            BackupMode::Backup,
            BackupMode::Restore,
            BackupMode::FlashFirmware,
        ] {
            ui.selectable_value(&mut state.mode, mode, mode.label());
        }
        ui.label(egui::RichText::new(format!("阶段：{}", state.step.label())).weak());
    });

    ui.add_space(6.0);
    step_bar(ui, state.step);

    if !enabled {
        ui.colored_label(
            widgets::current_tokens(ui).warning,
            "演示后端：备份/恢复/刷机已禁用（不会写真实文件或访问设备）。",
        );
    }

    ui.add_space(6.0);
    widgets::card_icon(ui, "backup-bootsel", IconKind::Usb, "BOOTSEL 提示", |ui| {
        ui.label("1. 拔下设备  2. 按住 BOOTSEL/BOOT  3. 插上 USB  4. 出现 RPI-RP2 后松开");
        ui.label(egui::RichText::new(BOOTSEL_HINT).weak());
        if let Some(hint) = &state.bootsel_hint {
            ui.label(egui::RichText::new(hint).strong());
        }
    });

    ui.add_space(6.0);
    ui.horizontal(|ui| {
        let t = widgets::current_tokens(ui);
        crate::icons::icon(ui, IconKind::Export, 16.0, t.text_secondary);
        ui.label(egui::RichText::new(state.mode.path_label()).strong());
    });
    match state.mode {
        BackupMode::Backup => {
            ui.add(
                egui::TextEdit::singleline(&mut state.output_path)
                    .hint_text("/path/to/picokey-backup.uf2"),
            );
        }
        BackupMode::Restore => {
            ui.add(
                egui::TextEdit::singleline(&mut state.input_path)
                    .hint_text("/path/to/picokey-backup.bin"),
            );
        }
        BackupMode::FlashFirmware => {
            ui.add(
                egui::TextEdit::singleline(&mut state.firmware_path)
                    .hint_text("/path/to/firmware.uf2"),
            );
        }
    }

    ui.horizontal(|ui| {
        if ui
            .add_enabled(enabled && !state.is_busy(), egui::Button::new("开始…"))
            .clicked()
        {
            state.request();
        }
        if ui
            .add_enabled(!state.is_busy(), egui::Button::new("刷新进度"))
            .clicked()
        {
            state.poll();
        }
        if state.is_busy() {
            ui.spinner();
        }
    });

    if let Some(progress) = &state.progress {
        ui.add_space(6.0);
        crate::widgets::progress_bar(ui, progress);
    }

    if !state.messages.is_empty() {
        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .max_height(160.0)
            .show(ui, |ui| {
                for message in state.messages.items() {
                    ui.horizontal(|ui| {
                        widgets::badge_dot(ui, message.level.label(), message_tone(message.level));
                        ui.label(&message.message);
                    });
                }
            });
    }

    let rows = state.result_rows();
    if !rows.is_empty() {
        ui.add_space(6.0);
        widgets::card_icon(
            ui,
            "backup-results",
            IconKind::Backup,
            "备份结果",
            |ui| {
                widgets::badge_dot(ui, "已完成", BadgeTone::Success);
                ui.add_space(4.0);
                widgets::kv_grid(ui, "backup-results-grid", &rows);
            },
        );
    }

    // 备份完成后设备仍停在 BOOTSEL：提供手动重启（演示后端禁用）。
    if state.mode == BackupMode::Backup && state.step == WizardStep::Done {
        ui.add_space(6.0);
        let allowed = can_reboot(state.mode, state.step, state.is_busy(), enabled);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(allowed, egui::Button::new("重启设备（退出 BOOTSEL）"))
                .clicked()
            {
                match runner.reboot() {
                    Ok(()) => {
                        state.status = "已请求设备重启，等待 RPI-RP2 消失…".to_owned();
                    }
                    Err(error) => {
                        state.status = format!("重启设备失败：{error}");
                    }
                }
            }
            if !enabled {
                ui.label(egui::RichText::new("演示后端：重启按钮已禁用。").weak());
            }
        });
    }

    if !state.status.is_empty() {
        ui.add_space(6.0);
        ui.label(&state.status);
    }

    if let Some(confirmed) = super::confirm_modal(ui.ctx(), &mut state.confirm) {
        let runner = SharedPicotool(Arc::clone(runner));
        if let Err(error) = state.handle_confirmed(runner, confirmed) {
            state.status = error;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_tones_follow_notify_levels() {
        assert_eq!(message_tone(NotifyLevel::Info), BadgeTone::Info);
        assert_eq!(message_tone(NotifyLevel::Success), BadgeTone::Success);
        assert_eq!(message_tone(NotifyLevel::Warn), BadgeTone::Warning);
        assert_eq!(message_tone(NotifyLevel::Error), BadgeTone::Danger);
        let tones = [
            message_tone(NotifyLevel::Info),
            message_tone(NotifyLevel::Success),
            message_tone(NotifyLevel::Warn),
            message_tone(NotifyLevel::Error),
        ];
        for (i, a) in tones.iter().enumerate() {
            for b in &tones[i + 1..] {
                assert_ne!(a, b, "不同级别应使用不同色调");
            }
        }
    }

    #[test]
    fn step_states_follow_wizard_phase() {
        use StepState::{Active, Done, Failed, Pending};
        assert_eq!(step_states(WizardStep::Idle), [Pending; 4]);
        assert_eq!(
            step_states(WizardStep::Confirm),
            [Active, Pending, Pending, Pending]
        );
        assert_eq!(
            step_states(WizardStep::WaitingBootsel),
            [Done, Active, Pending, Pending]
        );
        assert_eq!(
            step_states(WizardStep::Running),
            [Done, Done, Active, Pending]
        );
        assert_eq!(step_states(WizardStep::Done), [Done; 4]);
        assert_eq!(step_states(WizardStep::Failed)[2], Failed);
        // 任何阶段都不应同时出现两个当前步骤。
        for step in [
            WizardStep::Idle,
            WizardStep::Confirm,
            WizardStep::WaitingBootsel,
            WizardStep::Running,
            WizardStep::Done,
            WizardStep::Failed,
        ] {
            assert!(step_states(step).iter().filter(|s| **s == Active).count() <= 1);
        }
    }

    #[test]
    fn reboot_is_only_offered_after_backup_on_real_backend() {
        // 备份完成 + 真实后端 + 空闲：可用。
        assert!(can_reboot(
            BackupMode::Backup,
            WizardStep::Done,
            false,
            true
        ));
        // 演示模式（real_backend=false）必须禁用。
        assert!(!can_reboot(
            BackupMode::Backup,
            WizardStep::Done,
            false,
            false
        ));
        // 后台任务未结束（忙）时禁用。
        assert!(!can_reboot(
            BackupMode::Backup,
            WizardStep::Done,
            true,
            true
        ));
        // 向导未完成时禁用。
        assert!(!can_reboot(
            BackupMode::Backup,
            WizardStep::Running,
            false,
            true
        ));
        assert!(!can_reboot(
            BackupMode::Backup,
            WizardStep::Failed,
            false,
            true
        ));
        // 恢复/刷机由 picotool load -x 自动重启，不提供按钮。
        assert!(!can_reboot(
            BackupMode::Restore,
            WizardStep::Done,
            false,
            true
        ));
        assert!(!can_reboot(
            BackupMode::FlashFirmware,
            WizardStep::Done,
            false,
            true
        ));
    }
}
