//! T3 集成测试：picotool 参数拼装与 BOOTSEL 等待（fake runner / fake 可执行文件）。
//!
//! 不执行真实 `picotool`、不连接设备：命令参数用纯函数构造断言，进程层用一个
//! 记录参数的 shell 脚本替代（仅 unix），BOOTSEL 轮询注入 `Duration::ZERO` 避免
//! 任何真实等待。

mod common;

use common::temp_dir;
use core_backup::picotool::{
    dump_bin_command, flash_firmware_command, load_image_command, probe_command, reboot_command,
    wait_for_bootsel, BootselDevice, BootselWait, PicotoolError, PicotoolRunner, ProcessPicotool,
    BOOTSEL_DETECTED, BOOTSEL_HINT,
};
use std::cell::RefCell;
use std::path::Path;
use std::time::Duration;

/// 串行化所有会 fork/exec 的测试：多线程测试进程里，若一个线程正持有脚本的
/// 写 fd，另一个线程 fork 出的子进程会继承它，随后 exec 同一脚本就会得到
/// ETXTBSY。互斥锁保证“写脚本 + 执行”不被其它线程的 fork 穿插。
static PROCESS_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn lock_process() -> std::sync::MutexGuard<'static, ()> {
    PROCESS_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[test]
fn command_builders_use_expected_picotool_cli() {
    let path = Path::new("/tmp/picokey-backup.bin");
    assert_eq!(probe_command("picotool").args_lossy(), ["info"]);
    assert_eq!(
        dump_bin_command("picotool", path).args_lossy(),
        ["save", "-a", "-v", "-t", "bin", "/tmp/picokey-backup.bin"]
    );
    assert_eq!(
        load_image_command("picotool", path).args_lossy(),
        ["load", "-v", "-x", "/tmp/picokey-backup.bin"]
    );
    assert_eq!(
        flash_firmware_command("picotool", path).args_lossy(),
        ["load", "-v", "-x", "/tmp/picokey-backup.bin"]
    );
    assert_eq!(reboot_command("picotool").args_lossy(), ["reboot"]);

    // 可读命令只包含程序名与参数，不含任何敏感值。
    assert_eq!(probe_command("picotool").display(), "picotool info");
}

/// 记录调用的 fake runner；probe 结果按队列返回。
#[derive(Default)]
struct FakeRunner {
    probe_results: RefCell<Vec<Result<BootselDevice, PicotoolError>>>,
    calls: RefCell<Vec<String>>,
}

impl FakeRunner {
    fn with_probe_results(results: Vec<Result<BootselDevice, PicotoolError>>) -> Self {
        Self {
            probe_results: RefCell::new(results),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn record(&self, call: impl Into<String>) {
        self.calls.borrow_mut().push(call.into());
    }
}

impl PicotoolRunner for FakeRunner {
    fn probe(&self) -> Result<BootselDevice, PicotoolError> {
        self.record("info");
        let mut results = self.probe_results.borrow_mut();
        if results.is_empty() {
            Err(PicotoolError::DeviceNotDetected)
        } else {
            results.remove(0)
        }
    }

    fn dump_bin(&self, output: &Path) -> Result<(), PicotoolError> {
        self.record(format!("save {}", output.display()));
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
        description: "RP2040 BOOTSEL".into(),
    })
}

#[test]
fn wait_polls_with_injected_zero_interval_until_detected() {
    let fake = FakeRunner::with_probe_results(vec![
        Err(PicotoolError::DeviceNotDetected),
        Err(PicotoolError::DeviceNotDetected),
        detected(),
    ]);
    let wait = BootselWait {
        poll_interval: Duration::ZERO,
        max_attempts: Some(10),
    };
    let mut messages = Vec::new();
    let device = wait_for_bootsel(&fake, &wait, &mut |message| {
        messages.push(message.to_string())
    })
    .unwrap();
    assert_eq!(device.description, "RP2040 BOOTSEL");
    assert_eq!(messages, [BOOTSEL_HINT, BOOTSEL_DETECTED]);
    assert_eq!(fake.calls.borrow().as_slice(), ["info", "info", "info"]);
}

#[test]
fn wait_times_out_with_bounded_polling() {
    let fake = FakeRunner::default();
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
fn wait_propagates_spawn_failure_instead_of_polling() {
    let fake = FakeRunner::with_probe_results(vec![Err(PicotoolError::SpawnFailed(
        "Permission denied".into(),
    ))]);
    let wait = BootselWait {
        poll_interval: Duration::ZERO,
        max_attempts: Some(3),
    };
    let error = wait_for_bootsel(&fake, &wait, &mut |_| {}).unwrap_err();
    assert!(matches!(error, PicotoolError::SpawnFailed(_)));
    // 启动失败不是“设备未出现”，不进入轮询。
    assert_eq!(fake.calls.borrow().as_slice(), ["info"]);
}

#[test]
fn missing_program_maps_to_not_found() {
    let _guard = lock_process();
    let runner = ProcessPicotool::with_program("/nonexistent/picotool-for-test");
    assert_eq!(runner.probe().unwrap_err(), PicotoolError::NotFound);
}

#[cfg(unix)]
fn write_script(dir: &Path, name: &str, body: &str) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let script = dir.join(name);
    std::fs::write(&script, body).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    script
}

#[cfg(unix)]
#[test]
fn process_picotool_invokes_program_with_expected_arguments() {
    let _guard = lock_process();
    let dir = temp_dir("fake-picotool");
    let log = dir.join("calls.log");
    let log_literal = log.display().to_string().replace('\'', r#"'\''"#);
    let script = write_script(
        &dir,
        "fake-picotool.sh",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log_literal}'\n\
             case \"$1\" in info) echo 'RP2040 BOOTSEL';; esac\nexit 0\n"
        ),
    );

    let runner = ProcessPicotool::with_program(script.as_os_str().to_os_string());
    let device = runner.probe().unwrap();
    assert_eq!(device.description, "RP2040 BOOTSEL");

    let bin = dir.join("backup.bin");
    let firmware = dir.join("firmware.uf2");
    runner.dump_bin(&bin).unwrap();
    runner.load_image(&bin).unwrap();
    runner.flash_firmware(&firmware).unwrap();
    runner.reboot().unwrap();

    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines,
        [
            "info".to_string(),
            format!("save -a -v -t bin {}", bin.display()),
            format!("load -v -x {}", bin.display()),
            format!("load -v -x {}", firmware.display()),
            "reboot".to_string(),
        ]
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn process_picotool_maps_failed_info_to_device_not_detected() {
    let _guard = lock_process();
    let dir = temp_dir("fake-picotool-fail");
    let script = write_script(&dir, "fail.sh", "#!/bin/sh\nexit 1\n");
    let runner = ProcessPicotool::with_program(script.as_os_str().to_os_string());
    assert_eq!(
        runner.probe().unwrap_err(),
        PicotoolError::DeviceNotDetected
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn process_picotool_truncates_multibyte_stderr_without_panic() {
    let _guard = lock_process();
    let dir = temp_dir("fake-picotool-utf8");
    // 499 个 ASCII + 一个 3 字节汉字 = 502 字节，截断点 500 落在汉字中间。
    let stderr_text = format!("{}中", "a".repeat(499));
    assert_eq!(stderr_text.len(), 502);
    let script = write_script(
        &dir,
        "multibyte.sh",
        &format!("#!/bin/sh\nprintf '%s' '{stderr_text}' >&2\nexit 1\n"),
    );
    let runner = ProcessPicotool::with_program(script.as_os_str().to_os_string());

    // dump_bin 原样返回 CommandFailed，可直接检查截断后的 message。
    let error = runner.dump_bin(&dir.join("out.bin")).unwrap_err();
    let message = match error {
        PicotoolError::CommandFailed { message, .. } => message,
        other => panic!("期望 CommandFailed，实际: {other:?}"),
    };
    assert!(message.len() <= 500, "message 长度 {}", message.len());
    assert!(message.is_char_boundary(message.len()));
    assert_eq!(message, "a".repeat(499), "跨越边界的汉字应被完整丢弃");
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn process_picotool_propagates_spawn_failure_instead_of_absent_device() {
    let _guard = lock_process();
    let dir = temp_dir("fake-picotool-spawn");
    // 有 shebang 但没有可执行位：exec 返回 EACCES，属于启动失败。
    let not_executable = dir.join("not-executable");
    std::fs::write(&not_executable, "#!/bin/sh\nexit 0\n").unwrap();
    let runner = ProcessPicotool::with_program(not_executable.as_os_str().to_os_string());

    let error = runner.probe().unwrap_err();
    assert!(
        matches!(error, PicotoolError::SpawnFailed(_)),
        "spawn 失败不应被误报为设备不存在，实际: {error:?}"
    );
    assert_ne!(error, PicotoolError::DeviceNotDetected);
    let _ = std::fs::remove_dir_all(dir);
}
