//! 工作区共享状态：时钟注入、隐藏输入、强确认状态机、后台任务。
//!
//! 设计原则：
//! - 状态机与 UI 解耦：所有命令方法可在 headless 测试中直接调用；
//! - PIN/secret/access code 只存在于内存（[`SecretInput`]，`Debug` 永远隐藏）；
//! - 强确认文本（RESET/BACKUP/RESTORE/BOOTSEL...）由 [`ConfirmGate`] 统一校验；
//! - 耗时任务经 [`Task`] 在线程中执行，通过通道回报进度，不阻塞 UI。

use std::fmt;
use std::sync::mpsc::{self, Receiver, TryRecvError};

use zeroize::Zeroizing;

use crate::notifications::NotifyLevel;

// ---------------------------------------------------------------------------
// 时钟注入（实现位于 [`crate::clock`]，此处 re-export 保持既有路径）
// ---------------------------------------------------------------------------

pub use crate::clock::{Clock, FixedClock, SystemClock};

// ---------------------------------------------------------------------------
// 隐藏输入
// ---------------------------------------------------------------------------

/// 只存在于内存的敏感输入（PIN / secret / access code）。
///
/// 值用 [`Zeroizing`] 持有，`Debug` 只输出 `<已隐藏>`；UI 默认以密码框显示。
pub struct SecretInput {
    value: Zeroizing<String>,
    visible: bool,
}

impl Default for SecretInput {
    fn default() -> Self {
        Self {
            value: Zeroizing::new(String::new()),
            visible: false,
        }
    }
}

impl fmt::Debug for SecretInput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretInput")
            .field("value", &"<已隐藏>")
            .field("visible", &self.visible)
            .field("len", &self.value.len())
            .finish()
    }
}

impl SecretInput {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: Zeroizing::new(value.into()),
            visible: false,
        }
    }

    pub fn value(&self) -> &str {
        &self.value
    }

    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    pub fn len(&self) -> usize {
        self.value.len()
    }

    /// 供 egui `TextEdit` 直接编辑的缓冲区（仍只存在于内存）。
    pub fn as_mut_string(&mut self) -> &mut String {
        &mut self.value
    }

    pub fn visible(&self) -> bool {
        self.visible
    }

    pub fn toggle_visible(&mut self) {
        self.visible = !self.visible;
    }

    /// 覆盖值；旧值在赋值时由 `Zeroizing` 清零。
    pub fn set(&mut self, value: impl Into<String>) {
        self.value = Zeroizing::new(value.into());
    }

    /// 清空并清零。
    pub fn clear(&mut self) {
        self.value = Zeroizing::new(String::new());
    }

    /// 掩码显示（不泄漏长度以外的信息）。
    pub fn masked(&self) -> String {
        "•".repeat(self.value.chars().count())
    }
}

// ---------------------------------------------------------------------------
// 强确认状态机
// ---------------------------------------------------------------------------

/// 需要强确认的动作。危险操作必须输入指定文本。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfirmKind {
    ResetDevice,
    OathReset,
    DeletePasskey,
    DeleteOath,
    Bootsel,
    Backup,
    Restore,
    FlashFirmware,
    OfflineAudit,
    /// 覆盖已有文件前的二次确认（resident passkey 元数据导出）。
    ExportPasskeys,
}

impl ConfirmKind {
    /// 必须精确输入的确认文本（去首尾空白后比较）。
    pub const fn required_text(self) -> &'static str {
        match self {
            Self::ResetDevice | Self::OathReset => "RESET",
            Self::DeletePasskey | Self::DeleteOath => "DELETE",
            Self::Bootsel => "BOOTSEL",
            Self::Backup => "BACKUP",
            Self::Restore => "RESTORE",
            Self::FlashFirmware => "FLASH",
            Self::OfflineAudit => "AUDIT",
            Self::ExportPasskeys => "EXPORT",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::ResetDevice => "重置 FIDO 设备",
            Self::OathReset => "清空 OATH 账户",
            Self::DeletePasskey => "删除 resident passkey",
            Self::DeleteOath => "删除 OATH 账户",
            Self::Bootsel => "进入 BOOTSEL 模式",
            Self::Backup => "导出整片备份",
            Self::Restore => "恢复备份到设备",
            Self::FlashFirmware => "刷写固件",
            Self::OfflineAudit => "离线 PIN 审计",
            Self::ExportPasskeys => "导出 passkey 元数据",
        }
    }

    pub const fn warning(self) -> &'static str {
        match self {
            Self::ResetDevice => "此操作会清空设备上的所有 passkey、PIN 与配置，且不可撤销。",
            Self::OathReset => "此操作会清空所有 OATH 账户与 access code，且不可撤销。",
            Self::DeletePasskey => "删除后该 passkey 无法再用于登录，且不可撤销。",
            Self::DeleteOath => "删除后该 OATH 账户及其验证码将消失，且不可撤销。",
            Self::Bootsel => "设备将重启进入 RPI-RP2/BOOTSEL 模式；若正有其他操作进行，请先取消。",
            Self::Backup => "将读取整片 Flash 并写出含敏感凭据的备份文件（0600）。",
            Self::Restore => "将把备份镜像整片写回设备，覆盖当前全部数据，且不可撤销。",
            Self::FlashFirmware => "将刷写固件 UF2，设备会重启，且可能覆盖当前数据。",
            Self::OfflineAudit => {
                "PIN 审计会枚举你自有备份中的 PIN 空间：仅用于你自己的备份；\
                 结果属于敏感信息，不要截图或上传。"
            }
            Self::ExportPasskeys => {
                "将把 resident passkey 的公开元数据写入指定文件（权限 0600），\
                 不会导出 PIN、私钥或 secret。"
            }
        }
    }

    /// 确认后是否需要在设备上触摸/按键。
    pub const fn touch_hint(self) -> Option<&'static str> {
        match self {
            Self::ResetDevice => Some("确认后请在设备上触摸按钮，直到操作完成。"),
            Self::Bootsel => Some("确认后设备会重启，请留意 RPI-RP2 是否出现。"),
            _ => None,
        }
    }
}

/// 一次待确认请求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmRequest {
    pub kind: ConfirmKind,
    /// 关联对象（如 RP ID、账户名）；不存放任何 secret。
    pub subject: Option<String>,
}

/// 已通过强确认的动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmed {
    pub kind: ConfirmKind,
    pub subject: Option<String>,
}

/// 强确认错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmError {
    NotPending,
    TextMismatch { expected: &'static str },
}

impl fmt::Display for ConfirmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotPending => write!(f, "没有待确认的操作"),
            Self::TextMismatch { expected } => {
                write!(f, "确认文本不匹配：请输入 {expected} 后重试")
            }
        }
    }
}

/// 强确认状态机：请求 → 输入文本 → 精确匹配后消费。
#[derive(Debug, Default, Clone)]
pub struct ConfirmGate {
    request: Option<ConfirmRequest>,
    input: String,
}

impl ConfirmGate {
    pub fn is_pending(&self) -> bool {
        self.request.is_some()
    }

    pub fn pending(&self) -> Option<&ConfirmRequest> {
        self.request.as_ref()
    }

    /// 发起确认请求；会清空上一次输入。
    pub fn request(&mut self, kind: ConfirmKind) {
        self.request_for(kind, None);
    }

    pub fn request_for(&mut self, kind: ConfirmKind, subject: impl Into<Option<String>>) {
        self.input.zeroize_clear();
        self.request = Some(ConfirmRequest {
            kind,
            subject: subject.into(),
        });
    }

    pub fn input(&self) -> &str {
        &self.input
    }

    pub fn input_mut(&mut self) -> &mut String {
        &mut self.input
    }

    /// 校验并消费确认；失败时保留请求以便重试。
    pub fn try_confirm(&mut self) -> Result<Confirmed, ConfirmError> {
        let Some(request) = self.request.clone() else {
            return Err(ConfirmError::NotPending);
        };
        let expected = request.kind.required_text();
        if self.input.trim() != expected {
            return Err(ConfirmError::TextMismatch { expected });
        }
        self.input.zeroize_clear();
        self.request = None;
        Ok(Confirmed {
            kind: request.kind,
            subject: request.subject,
        })
    }

    pub fn cancel(&mut self) {
        self.input.zeroize_clear();
        self.request = None;
    }
}

trait ZeroizeClear {
    fn zeroize_clear(&mut self);
}

impl ZeroizeClear for String {
    fn zeroize_clear(&mut self) {
        use zeroize::Zeroize;
        self.zeroize();
        self.clear();
    }
}

// ---------------------------------------------------------------------------
// 后台任务（线程 + 通道）
// ---------------------------------------------------------------------------

/// 后台任务上报的更新。
#[derive(Debug, Clone, PartialEq)]
pub enum TaskUpdate<R> {
    Progress {
        label: String,
        fraction: Option<f32>,
    },
    Message {
        level: NotifyLevel,
        message: String,
    },
    Done(R),
    Failed(String),
}

/// 在线程中运行、经通道回报的一次性任务。
pub struct Task<R: Send + 'static> {
    rx: Receiver<TaskUpdate<R>>,
    finished: bool,
}

impl<R: Send + 'static> fmt::Debug for Task<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Task")
            .field("finished", &self.finished)
            .finish()
    }
}

impl<R: Send + 'static> Task<R> {
    /// 在新线程中执行 `job`；`emit` 负责把更新送回 UI。
    pub fn spawn<F>(job: F) -> Self
    where
        F: FnOnce(&mut dyn FnMut(TaskUpdate<R>)) + Send + 'static,
    {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut emit = |update: TaskUpdate<R>| {
                let _ = tx.send(update);
            };
            job(&mut emit);
        });
        Self {
            rx,
            finished: false,
        }
    }

    /// 同步执行（测试/无 UI 环境），更新先入队再由 [`Self::poll`] 取回。
    pub fn run_inline<F>(job: F) -> Self
    where
        F: FnOnce(&mut dyn FnMut(TaskUpdate<R>)),
    {
        let (tx, rx) = mpsc::channel();
        {
            let mut emit = |update: TaskUpdate<R>| {
                let _ = tx.send(update);
            };
            job(&mut emit);
        }
        Self {
            rx,
            finished: false,
        }
    }

    pub fn is_finished(&self) -> bool {
        self.finished
    }

    /// 非阻塞地取走当前所有更新；收到 Done/Failed 后标记结束。
    pub fn poll(&mut self) -> Vec<TaskUpdate<R>> {
        if self.finished {
            return Vec::new();
        }
        let mut out = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(update) => {
                    if matches!(&update, TaskUpdate::Done(_) | TaskUpdate::Failed(_)) {
                        self.finished = true;
                    }
                    out.push(update);
                    if self.finished {
                        break;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.finished = true;
                    out.push(TaskUpdate::Failed("后台任务异常结束".to_owned()));
                    break;
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_input_debug_is_redacted_and_clear_zeroizes() {
        let mut secret = SecretInput::new("123456");
        let text = format!("{secret:?}");
        assert!(!text.contains("123456"));
        assert!(text.contains("已隐藏"));
        assert_eq!(secret.value(), "123456");
        assert!(!secret.visible());
        secret.toggle_visible();
        assert!(secret.visible());
        secret.clear();
        assert!(secret.is_empty());
        assert_eq!(secret.masked(), "");
    }

    #[test]
    fn confirm_gate_requires_exact_text() {
        let mut gate = ConfirmGate::default();
        assert_eq!(gate.try_confirm(), Err(ConfirmError::NotPending));
        gate.request(ConfirmKind::ResetDevice);
        assert!(gate.is_pending());
        *gate.input_mut() = "reset".to_owned();
        assert_eq!(
            gate.try_confirm(),
            Err(ConfirmError::TextMismatch { expected: "RESET" })
        );
        // 失败后仍可重试，输入被保留。
        *gate.input_mut() = "  RESET ".to_owned();
        let confirmed = gate.try_confirm().unwrap();
        assert_eq!(confirmed.kind, ConfirmKind::ResetDevice);
        assert!(!gate.is_pending());
        assert!(gate.input().is_empty());
    }

    #[test]
    fn confirm_gate_cancel_and_subject() {
        let mut gate = ConfirmGate::default();
        gate.request_for(ConfirmKind::DeletePasskey, Some("example.com".to_owned()));
        *gate.input_mut() = "DELETE".to_owned();
        let confirmed = gate.try_confirm().unwrap();
        assert_eq!(confirmed.subject.as_deref(), Some("example.com"));
        gate.request(ConfirmKind::Bootsel);
        gate.cancel();
        assert!(!gate.is_pending());
        assert!(gate.input().is_empty());
    }

    #[test]
    fn task_inline_reports_updates_and_finishes() {
        let mut task = Task::run_inline(|emit| {
            emit(TaskUpdate::Progress {
                label: "准备".to_owned(),
                fraction: Some(0.5),
            });
            emit(TaskUpdate::Done(42u32));
        });
        assert!(!task.is_finished());
        let updates = task.poll();
        assert_eq!(updates.len(), 2);
        assert!(task.is_finished());
        assert!(task.poll().is_empty());
        assert!(matches!(updates[0], TaskUpdate::Progress { .. }));
        assert_eq!(updates[1], TaskUpdate::Done(42));
    }

    #[test]
    fn task_thread_delivers_done() {
        let mut task = Task::spawn(|emit| {
            emit(TaskUpdate::Done("ok".to_owned()));
        });
        for _ in 0..1000 {
            let updates = task.poll();
            if updates.iter().any(|u| matches!(u, TaskUpdate::Done(_))) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        panic!("后台任务未在预期时间内完成");
    }
}
