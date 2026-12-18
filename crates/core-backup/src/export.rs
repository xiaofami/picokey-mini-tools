//! 整片备份导出：`.bin`（picotool dump）+ `.uf2`（纯 Rust 转换）+ `.sha256`。
//!
//! 所有输出文件强制 0600，写入前拒绝符号链接；备份内容只落在磁盘文件，
//! 不进入日志或 stdout。

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::picotool::{self, BootselWait, PicotoolRunner};
use crate::secure_io;
use crate::uf2;
use crate::{BackupError, Result};

/// 一次备份生成的三个文件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupArtifacts {
    pub bin: PathBuf,
    pub uf2: PathBuf,
    pub sha256: PathBuf,
    /// UF2 文件的 SHA-256（小写 hex）。
    pub uf2_sha256: String,
    /// 原始 bin 的 SHA-256（小写 hex）。
    pub bin_sha256: String,
    pub image_len: usize,
}

/// 计算 SHA-256。
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

/// 把输出路径规范为 `.uf2`：已有 `uf2` 扩展名则保留，否则追加 `.uf2`。
pub fn normalize_uf2_path(path: &Path) -> PathBuf {
    let has_uf2 = path
        .extension()
        .map(|ext| ext.eq_ignore_ascii_case("uf2"))
        .unwrap_or(false);
    if has_uf2 {
        return path.to_path_buf();
    }
    let mut raw = path.as_os_str().to_os_string();
    raw.push(".uf2");
    PathBuf::from(raw)
}

/// 由 `.uf2` 路径推导 `.bin` / `.sha256` / `.uf2` 三件套。
pub fn backup_paths(output: &Path) -> BackupArtifacts {
    let uf2 = normalize_uf2_path(output);
    let mut bin = uf2.clone();
    bin.set_extension("bin");
    let mut sha256 = uf2.clone();
    sha256.set_extension("sha256");
    BackupArtifacts {
        bin,
        uf2,
        sha256,
        uf2_sha256: String::new(),
        bin_sha256: String::new(),
        image_len: 0,
    }
}

/// `sha256sum` 兼容文本：`<hex>  <path>`，每行一个文件。
pub fn sha256sum_text(entries: &[(PathBuf, String)]) -> String {
    let mut out = String::new();
    for (path, digest) in entries {
        out.push_str(digest);
        out.push_str("  ");
        out.push_str(&path.display().to_string());
        out.push('\n');
    }
    out
}

/// 用 picotool 导出整片 Flash，并生成 UF2 与 SHA-256 清单。
///
/// - `output` 可带或不带 `.uf2` 扩展名；
/// - `.bin` 由 `picotool save -a -v -t bin` 生成，随后强制 0600；
/// - `.uf2` 与 `.sha256` 由本函数以 0600 写入。
pub fn export_backup<R: PicotoolRunner + ?Sized>(
    runner: &R,
    output: &Path,
) -> Result<BackupArtifacts> {
    let mut artifacts = backup_paths(output);
    for path in [&artifacts.bin, &artifacts.uf2, &artifacts.sha256] {
        secure_io::reject_symlink(path)?;
    }
    let parent = artifacts
        .uf2
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !parent.is_dir() {
        return Err(BackupError::Format(format!(
            "输出目录不存在: {}",
            parent.display()
        )));
    }

    runner.dump_bin(&artifacts.bin)?;
    secure_io::enforce_0600(&artifacts.bin)?;
    let image = secure_io::read_file(&artifacts.bin)?;
    let encoded = uf2::encode_flash(&image)?;
    secure_io::write_secure(&artifacts.uf2, &encoded)?;

    artifacts.uf2_sha256 = sha256_hex(&encoded);
    artifacts.bin_sha256 = sha256_hex(&image);
    artifacts.image_len = image.len();
    let text = sha256sum_text(&[
        (artifacts.uf2.clone(), artifacts.uf2_sha256.clone()),
        (artifacts.bin.clone(), artifacts.bin_sha256.clone()),
    ]);
    secure_io::write_secure(&artifacts.sha256, text.as_bytes())?;
    Ok(artifacts)
}

/// 等待 BOOTSEL 后把备份写回设备。
pub fn restore_backup_file<R: PicotoolRunner + ?Sized>(
    runner: &R,
    image: &Path,
    wait: &BootselWait,
    notify: &mut dyn FnMut(&str),
) -> Result<()> {
    picotool::restore_backup(runner, image, wait, notify)?;
    Ok(())
}

/// 等待 BOOTSEL 后刷写固件 UF2。
pub fn flash_firmware_file<R: PicotoolRunner + ?Sized>(
    runner: &R,
    firmware: &Path,
    wait: &BootselWait,
    notify: &mut dyn FnMut(&str),
) -> Result<()> {
    picotool::flash_firmware(runner, firmware, wait, notify)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::picotool::{BootselDevice, PicotoolError};
    use std::cell::RefCell;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("core-backup-{tag}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    struct FakeRunner {
        image: Vec<u8>,
        calls: RefCell<Vec<String>>,
    }

    impl FakeRunner {
        fn new(image: Vec<u8>) -> Self {
            Self {
                image,
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl PicotoolRunner for FakeRunner {
        fn probe(&self) -> std::result::Result<BootselDevice, PicotoolError> {
            Ok(BootselDevice {
                description: "fake".into(),
            })
        }

        fn dump_bin(&self, output: &Path) -> std::result::Result<(), PicotoolError> {
            self.calls
                .borrow_mut()
                .push(format!("dump {}", output.display()));
            fs::write(output, &self.image).unwrap();
            Ok(())
        }

        fn load_image(&self, input: &Path) -> std::result::Result<(), PicotoolError> {
            self.calls
                .borrow_mut()
                .push(format!("load {}", input.display()));
            Ok(())
        }

        fn flash_firmware(&self, firmware: &Path) -> std::result::Result<(), PicotoolError> {
            self.calls
                .borrow_mut()
                .push(format!("flash {}", firmware.display()));
            Ok(())
        }

        fn reboot(&self) -> std::result::Result<(), PicotoolError> {
            Ok(())
        }
    }

    fn sample_image() -> Vec<u8> {
        (0..2 * 1024 * 1024).map(|i| (i % 253) as u8).collect()
    }

    #[test]
    fn export_writes_secure_bin_uf2_and_sha256() {
        let dir = temp_dir("export");
        let image = sample_image();
        let runner = FakeRunner::new(image.clone());
        let output = dir.join("picokey-flash-test.uf2");
        let artifacts = export_backup(&runner, &output).unwrap();

        assert_eq!(artifacts.bin, dir.join("picokey-flash-test.bin"));
        assert_eq!(artifacts.uf2, output);
        assert_eq!(artifacts.sha256, dir.join("picokey-flash-test.sha256"));
        assert_eq!(artifacts.image_len, image.len());
        assert_eq!(artifacts.bin_sha256, sha256_hex(&image));

        let raw = fs::read(&artifacts.bin).unwrap();
        assert_eq!(raw, image);
        let uf2_bytes = fs::read(&artifacts.uf2).unwrap();
        assert_eq!(uf2::decode(&uf2_bytes).unwrap(), image);
        assert_eq!(artifacts.uf2_sha256, sha256_hex(&uf2_bytes));

        let text = fs::read_to_string(&artifacts.sha256).unwrap();
        assert_eq!(
            text,
            sha256sum_text(&[
                (artifacts.uf2.clone(), artifacts.uf2_sha256.clone()),
                (artifacts.bin.clone(), artifacts.bin_sha256.clone()),
            ])
        );
        assert!(text.contains(&artifacts.uf2_sha256));
        assert!(text.contains(&artifacts.bin_sha256));

        #[cfg(unix)]
        for path in [&artifacts.bin, &artifacts.uf2, &artifacts.sha256] {
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{} 权限应为 0600", path.display());
        }

        assert_eq!(
            runner.calls.borrow().as_slice(),
            [format!("dump {}", artifacts.bin.display())]
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn export_appends_uf2_extension_when_missing() {
        let dir = temp_dir("noext");
        let runner = FakeRunner::new(vec![0u8; 512]);
        let artifacts = export_backup(&runner, &dir.join("backup")).unwrap();
        assert_eq!(artifacts.uf2, dir.join("backup.uf2"));
        assert_eq!(artifacts.bin, dir.join("backup.bin"));
        assert_eq!(artifacts.sha256, dir.join("backup.sha256"));
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[test]
    fn export_refuses_symlink_output_and_does_not_call_runner() {
        let dir = temp_dir("symlink");
        let target = dir.join("real.uf2");
        fs::write(&target, b"keep").unwrap();
        let link = dir.join("backup.uf2");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let runner = FakeRunner::new(vec![0u8; 512]);
        let error = export_backup(&runner, &link).unwrap_err();
        assert!(matches!(
            error,
            BackupError::SecureIo(secure_io::SecureIoError::Symlink(_))
        ));
        assert!(runner.calls.borrow().is_empty());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn restore_and_flash_delegate_to_picotool() {
        let dir = temp_dir("restore");
        let image = dir.join("backup.bin");
        let firmware = dir.join("firmware.uf2");
        fs::write(&image, b"x").unwrap();
        fs::write(&firmware, b"y").unwrap();
        let runner = FakeRunner::new(vec![]);
        let wait = BootselWait {
            poll_interval: std::time::Duration::ZERO,
            max_attempts: Some(1),
        };
        restore_backup_file(&runner, &image, &wait, &mut |_| {}).unwrap();
        flash_firmware_file(&runner, &firmware, &wait, &mut |_| {}).unwrap();
        assert_eq!(
            runner.calls.borrow().as_slice(),
            [
                format!("load {}", image.display()),
                format!("flash {}", firmware.display())
            ]
        );
        let _ = fs::remove_dir_all(dir);
    }
}
