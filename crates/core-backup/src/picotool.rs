//! `picotool` 外部进程封装与 BOOTSEL 等待。
//!
//! [`PicotoolRunner`] 是唯一的外部工具边界：GUI/CLI 注入真实实现或 fake，
//! 单测只断言命令参数拼装，不实际调用 `picotool`、更不刷机。
//! 本模块**不调用 Python**。

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// picotool 交互错误（不含任何备份内容）。
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum PicotoolError {
    #[error("未找到 picotool 可执行文件")]
    NotFound,
    #[error("未检测到处于 BOOTSEL 模式的 RP 设备")]
    DeviceNotDetected,
    #[error("picotool 无法启动: {0}")]
    SpawnFailed(String),
    #[error("picotool 执行失败（{status}）: {message}")]
    CommandFailed { status: String, message: String },
    #[error("picotool 输出无效: {0}")]
    InvalidOutput(String),
    #[error("等待 BOOTSEL 超时（已轮询 {0} 次）")]
    Timeout(u32),
}

/// 已检测到的 BOOTSEL 设备摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootselDevice {
    pub description: String,
}

/// 一条待执行的 picotool 命令（参数可被 fake 记录并断言）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PicotoolCommand {
    pub program: OsString,
    pub args: Vec<OsString>,
}

impl PicotoolCommand {
    pub fn new(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
        }
    }

    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    /// 供日志/测试使用的无损（UTF-8 可显示）参数列表。
    pub fn args_lossy(&self) -> Vec<String> {
        self.args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    /// 人类可读命令行（仅结构信息，绝不包含 PIN/secret）。
    pub fn display(&self) -> String {
        let mut text = self.program.to_string_lossy().into_owned();
        for arg in &self.args {
            text.push(' ');
            text.push_str(&arg.to_string_lossy());
        }
        text
    }
}

/// 固定程序名。
pub const PICOTOOL_PROGRAM: &str = "picotool";

pub fn probe_command(program: &str) -> PicotoolCommand {
    PicotoolCommand::new(program).arg("info")
}

/// 导出整片 Flash 为 raw bin（`picotool save -a -v -t bin <path>`）。
pub fn dump_bin_command(program: &str, output: &Path) -> PicotoolCommand {
    PicotoolCommand::new(program)
        .arg("save")
        .arg("-a")
        .arg("-v")
        .arg("-t")
        .arg("bin")
        .arg(output.as_os_str())
}

/// 把整片镜像写回设备（`picotool load -v -x <path>`）。
pub fn load_image_command(program: &str, input: &Path) -> PicotoolCommand {
    PicotoolCommand::new(program)
        .arg("load")
        .arg("-v")
        .arg("-x")
        .arg(input.as_os_str())
}

/// 刷写固件 UF2（同样走 `picotool load -v -x`，但语义独立便于 GUI 提示）。
pub fn flash_firmware_command(program: &str, firmware: &Path) -> PicotoolCommand {
    load_image_command(program, firmware)
}

pub fn reboot_command(program: &str) -> PicotoolCommand {
    PicotoolCommand::new(program).arg("reboot")
}

/// picotool 操作边界；GUI/CLI 注入真实实现或 fake。
pub trait PicotoolRunner {
    /// 检测 BOOTSEL 设备（`picotool info`）。
    fn probe(&self) -> Result<BootselDevice, PicotoolError>;
    /// 导出整片 Flash 到 raw bin 文件。
    fn dump_bin(&self, output: &Path) -> Result<(), PicotoolError>;
    /// 把整片镜像写回设备（备份恢复）。
    fn load_image(&self, input: &Path) -> Result<(), PicotoolError>;
    /// 刷写固件 UF2。
    fn flash_firmware(&self, firmware: &Path) -> Result<(), PicotoolError>;
    /// 让设备重启退出 BOOTSEL。
    fn reboot(&self) -> Result<(), PicotoolError>;
}

/// 错误文本保留的最大字节数（避免把整段 stderr 塞进日志）。
const MAX_ERROR_MESSAGE_BYTES: usize = 500;

/// 按 UTF-8 字符边界把 `message` 截断到最多 `max` 字节。
///
/// 与 `String::truncate` 不同，这里保证不会切在多字节字符中间而 panic；
/// 跨越边界的那个字符会被完整丢弃。
fn truncate_message(message: &mut String, max: usize) {
    if message.len() <= max {
        return;
    }
    let mut end = max;
    while !message.is_char_boundary(end) {
        end -= 1;
    }
    message.truncate(end);
}

/// 真实 picotool 进程实现（只在用户机器上执行；测试不调用）。
#[derive(Debug, Clone)]
pub struct ProcessPicotool {
    program: OsString,
}

impl Default for ProcessPicotool {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessPicotool {
    pub fn new() -> Self {
        Self {
            program: OsString::from(PICOTOOL_PROGRAM),
        }
    }

    pub fn with_program(program: impl Into<OsString>) -> Self {
        Self {
            program: program.into(),
        }
    }

    pub fn program(&self) -> &OsString {
        &self.program
    }

    fn run(&self, command: &PicotoolCommand) -> Result<std::process::Output, PicotoolError> {
        let output = Command::new(&command.program)
            .args(&command.args)
            .output()
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::NotFound {
                    PicotoolError::NotFound
                } else {
                    // 权限不足、ETXTBSY、资源耗尽等属于“启动失败”，
                    // 不能当作“没有 BOOTSEL 设备”处理。
                    PicotoolError::SpawnFailed(error.to_string())
                }
            })?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let mut message = stderr.trim().to_string();
            truncate_message(&mut message, MAX_ERROR_MESSAGE_BYTES);
            if message.is_empty() {
                message = "无 stderr 输出".into();
            }
            return Err(PicotoolError::CommandFailed {
                status: output.status.to_string(),
                message,
            });
        }
        Ok(output)
    }
}

impl PicotoolRunner for ProcessPicotool {
    fn probe(&self) -> Result<BootselDevice, PicotoolError> {
        match self.run(&probe_command(&self.program.to_string_lossy())) {
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let description = stdout
                    .lines()
                    .map(str::trim)
                    .find(|line| !line.is_empty())
                    .unwrap_or("RP2040 BOOTSEL")
                    .to_string();
                Ok(BootselDevice { description })
            }
            // 只有 `picotool info` 真实执行且非零退出（无 BOOTSEL 设备）才视为
            // “尚未检测到”；SpawnFailed/NotFound 等启动错误原样上抛。
            Err(PicotoolError::CommandFailed { .. }) => Err(PicotoolError::DeviceNotDetected),
            Err(error) => Err(error),
        }
    }

    fn dump_bin(&self, output: &Path) -> Result<(), PicotoolError> {
        self.run(&dump_bin_command(&self.program.to_string_lossy(), output))?;
        Ok(())
    }

    fn load_image(&self, input: &Path) -> Result<(), PicotoolError> {
        self.run(&load_image_command(&self.program.to_string_lossy(), input))?;
        Ok(())
    }

    fn flash_firmware(&self, firmware: &Path) -> Result<(), PicotoolError> {
        self.run(&flash_firmware_command(
            &self.program.to_string_lossy(),
            firmware,
        ))?;
        Ok(())
    }

    fn reboot(&self) -> Result<(), PicotoolError> {
        self.run(&reboot_command(&self.program.to_string_lossy()))?;
        Ok(())
    }
}

/// BOOTSEL 等待参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootselWait {
    pub poll_interval: Duration,
    pub max_attempts: Option<u32>,
}

impl Default for BootselWait {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_millis(500),
            max_attempts: None,
        }
    }
}

/// 手动进入 BOOTSEL 的中文提示（与既有脚本语义一致）。
pub const BOOTSEL_HINT: &str = "\
未检测到处于 BOOTSEL 模式的 RP 设备。
请手动进入 BOOTSEL 模式：
  1. 拔下设备
  2. 按住 BOOTSEL/BOOT 键
  3. 插上 USB
  4. 出现 RPI-RP2 后松开按键
等待进入 BOOTSEL 模式（按 Ctrl-C 取消）...";

pub const BOOTSEL_DETECTED: &str = "已检测到 BOOTSEL 设备，继续执行...";

/// 先探测；未检测到则输出手动进入提示并轮询，直到设备出现或达到上限。
///
/// `notify` 用于向 UI/终端推送提示；测试中可传 `Duration::ZERO` 与
/// `max_attempts` 避免真实等待。
pub fn wait_for_bootsel<R: PicotoolRunner + ?Sized>(
    runner: &R,
    wait: &BootselWait,
    notify: &mut dyn FnMut(&str),
) -> Result<BootselDevice, PicotoolError> {
    match runner.probe() {
        Ok(device) => return Ok(device),
        Err(PicotoolError::DeviceNotDetected) => {}
        Err(error) => return Err(error),
    }
    notify(BOOTSEL_HINT);
    let mut attempts: u32 = 0;
    loop {
        if let Some(max) = wait.max_attempts {
            if attempts >= max {
                return Err(PicotoolError::Timeout(attempts));
            }
        }
        if !wait.poll_interval.is_zero() {
            std::thread::sleep(wait.poll_interval);
        }
        attempts += 1;
        match runner.probe() {
            Ok(device) => {
                notify(BOOTSEL_DETECTED);
                return Ok(device);
            }
            Err(PicotoolError::DeviceNotDetected) => {}
            Err(error) => return Err(error),
        }
    }
}

/// 等待 BOOTSEL 后把备份镜像写回设备。
pub fn restore_backup<R: PicotoolRunner + ?Sized>(
    runner: &R,
    image: &Path,
    wait: &BootselWait,
    notify: &mut dyn FnMut(&str),
) -> Result<(), PicotoolError> {
    wait_for_bootsel(runner, wait, notify)?;
    runner.load_image(image)
}

/// 等待 BOOTSEL 后刷写固件。
pub fn flash_firmware<R: PicotoolRunner + ?Sized>(
    runner: &R,
    firmware: &Path,
    wait: &BootselWait,
    notify: &mut dyn FnMut(&str),
) -> Result<(), PicotoolError> {
    wait_for_bootsel(runner, wait, notify)?;
    runner.flash_firmware(firmware)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::path::PathBuf;

    #[derive(Default)]
    struct FakePicotool {
        probe_results: RefCell<Vec<Result<BootselDevice, PicotoolError>>>,
        calls: RefCell<Vec<String>>,
    }

    impl FakePicotool {
        fn with_probe_results(results: Vec<Result<BootselDevice, PicotoolError>>) -> Self {
            Self {
                probe_results: RefCell::new(results),
                calls: RefCell::new(Vec::new()),
            }
        }

        fn record(&self, text: impl Into<String>) {
            self.calls.borrow_mut().push(text.into());
        }
    }

    impl PicotoolRunner for FakePicotool {
        fn probe(&self) -> Result<BootselDevice, PicotoolError> {
            self.record("probe");
            let mut results = self.probe_results.borrow_mut();
            if results.is_empty() {
                Err(PicotoolError::DeviceNotDetected)
            } else {
                results.remove(0)
            }
        }

        fn dump_bin(&self, output: &Path) -> Result<(), PicotoolError> {
            self.record(format!("dump {}", output.display()));
            Ok(())
        }

        fn load_image(&self, input: &Path) -> Result<(), PicotoolError> {
            self.record(format!("load {}", input.display()));
            Ok(())
        }

        fn flash_firmware(&self, firmware: &Path) -> Result<(), PicotoolError> {
            self.record(format!("flash {}", firmware.display()));
            Ok(())
        }

        fn reboot(&self) -> Result<(), PicotoolError> {
            self.record("reboot");
            Ok(())
        }
    }

    fn detected() -> Result<BootselDevice, PicotoolError> {
        Ok(BootselDevice {
            description: "RP2040".into(),
        })
    }

    #[test]
    fn command_construction_matches_documented_arguments() {
        let path = PathBuf::from("/tmp/backup.bin");
        assert_eq!(probe_command("picotool").args_lossy(), ["info"]);
        assert_eq!(
            dump_bin_command("picotool", &path).args_lossy(),
            ["save", "-a", "-v", "-t", "bin", "/tmp/backup.bin"]
        );
        assert_eq!(
            load_image_command("picotool", &path).args_lossy(),
            ["load", "-v", "-x", "/tmp/backup.bin"]
        );
        assert_eq!(
            flash_firmware_command("picotool", &path).args_lossy(),
            ["load", "-v", "-x", "/tmp/backup.bin"]
        );
        assert_eq!(reboot_command("picotool").args_lossy(), ["reboot"]);
    }

    #[test]
    fn truncate_message_keeps_utf8_boundaries() {
        // 499 个 ASCII + 一个 3 字节汉字：500 不是字符边界，不能 panic。
        let mut message = "a".repeat(499);
        message.push('中');
        assert_eq!(message.len(), 502);
        truncate_message(&mut message, 500);
        assert_eq!(message, "a".repeat(499));
        assert!(message.is_char_boundary(message.len()));

        // 恰好落在边界上时保留完整字符。
        let mut exact = "a".repeat(498);
        exact.push('中');
        assert_eq!(exact.len(), 501);
        truncate_message(&mut exact, 501);
        assert_eq!(exact, format!("{}中", "a".repeat(498)));

        // 短消息不变；上限小于首个字符时截断为空串。
        let mut short = "abc中".to_string();
        truncate_message(&mut short, 500);
        assert_eq!(short, "abc中");

        let mut tiny = "中".to_string();
        truncate_message(&mut tiny, 1);
        assert_eq!(tiny, "");
    }

    #[test]
    fn wait_hints_then_detects() {
        let fake = FakePicotool::with_probe_results(vec![
            Err(PicotoolError::DeviceNotDetected),
            Err(PicotoolError::DeviceNotDetected),
            detected(),
        ]);
        let mut messages = Vec::new();
        let wait = BootselWait {
            poll_interval: Duration::ZERO,
            max_attempts: Some(10),
        };
        let device = wait_for_bootsel(&fake, &wait, &mut |message| {
            messages.push(message.to_string())
        })
        .unwrap();
        assert_eq!(device.description, "RP2040");
        assert_eq!(messages, [BOOTSEL_HINT, BOOTSEL_DETECTED]);
        assert_eq!(fake.calls.borrow().as_slice(), ["probe", "probe", "probe"]);
    }

    #[test]
    fn wait_times_out_without_device() {
        let fake = FakePicotool::default();
        let wait = BootselWait {
            poll_interval: Duration::ZERO,
            max_attempts: Some(3),
        };
        let mut messages = Vec::new();
        let error = wait_for_bootsel(&fake, &wait, &mut |message| {
            messages.push(message.to_string())
        })
        .unwrap_err();
        assert_eq!(error, PicotoolError::Timeout(3));
        assert_eq!(messages, [BOOTSEL_HINT]);
        // 一次初始探测 + 3 次轮询。
        assert_eq!(fake.calls.borrow().len(), 4);
    }

    #[test]
    fn restore_and_flash_wait_then_call_runner() {
        let fake = FakePicotool::with_probe_results(vec![detected(), detected()]);
        let wait = BootselWait {
            poll_interval: Duration::ZERO,
            max_attempts: Some(1),
        };
        let mut messages = Vec::new();
        restore_backup(&fake, Path::new("/tmp/picokey.bin"), &wait, &mut |m| {
            messages.push(m.to_string())
        })
        .unwrap();
        flash_firmware(&fake, Path::new("/tmp/fw.uf2"), &wait, &mut |m| {
            messages.push(m.to_string())
        })
        .unwrap();
        assert_eq!(
            fake.calls.borrow().as_slice(),
            [
                "probe",
                "load /tmp/picokey.bin",
                "probe",
                "flash /tmp/fw.uf2"
            ]
        );
        // 已在 BOOTSEL 时不再打印手动提示。
        assert!(messages.is_empty());
    }

    #[test]
    fn missing_picotool_is_not_treated_as_absent_device() {
        let fake = FakePicotool::with_probe_results(vec![Err(PicotoolError::NotFound)]);
        let wait = BootselWait {
            poll_interval: Duration::ZERO,
            max_attempts: Some(1),
        };
        let error = wait_for_bootsel(&fake, &wait, &mut |_| {}).unwrap_err();
        assert_eq!(error, PicotoolError::NotFound);
        assert_eq!(fake.calls.borrow().as_slice(), ["probe"]);
    }
}
