//! 安全文件 IO：输出强制 0600、拒绝符号链接（lstat + `O_NOFOLLOW`）、
//! 敏感字符串默认脱敏且可清零。
//!
//! 敏感值（PIN、OATH access code、secret）不进 argv、不写日志：调用方应使用
//! [`SecretString`]（`Debug`/`Display` 只输出 `***`），需要隐藏输入时从
//! stdin/环境变量读取，而不是命令行参数。

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use zeroize::Zeroizing;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

/// 敏感输出文件的固定权限。
pub const SECURE_FILE_MODE: u32 = 0o600;

/// 平台 `O_NOFOLLOW`（无 libc 依赖）。未知平台回退 0，此时仍由 lstat 预检兜底。
#[cfg(target_os = "linux")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
const O_NOFOLLOW: i32 = 0;

#[derive(Debug, thiserror::Error)]
pub enum SecureIoError {
    #[error("IO 错误: {0}")]
    Io(#[from] io::Error),
    #[error("拒绝写入符号链接路径: {0}")]
    Symlink(PathBuf),
    #[error("路径是目录，无法写入: {0}")]
    IsDirectory(PathBuf),
    #[error("路径不是普通文件: {0}")]
    NotRegular(PathBuf),
    #[error("环境变量 {0} 未设置或为空")]
    MissingEnv(String),
    #[error("无法生成安全的临时文件名")]
    TempNameExhausted,
}

fn open_options(mode: u32, create_new: bool, truncate: bool) -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).read(false);
    if create_new {
        options.create_new(true);
    } else {
        options.create(true).truncate(truncate);
    }
    #[cfg(unix)]
    {
        options.mode(mode);
        options.custom_flags(O_NOFOLLOW);
    }
    #[cfg(not(unix))]
    {
        let _ = (mode, truncate);
    }
    options
}

/// 若路径存在且是符号链接/目录/非普通文件则报错；不存在视为可写。
pub fn reject_symlink(path: &Path) -> Result<(), SecureIoError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                Err(SecureIoError::Symlink(path.to_path_buf()))
            } else if file_type.is_dir() {
                Err(SecureIoError::IsDirectory(path.to_path_buf()))
            } else if !file_type.is_file() {
                Err(SecureIoError::NotRegular(path.to_path_buf()))
            } else {
                Ok(())
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(SecureIoError::Io(error)),
    }
}

/// 以 `O_NOFOLLOW` 打开（或创建）一个 0600 输出文件，并再次强制权限。
pub fn create_secure(path: &Path) -> Result<File, SecureIoError> {
    reject_symlink(path)?;
    let file = open_options(SECURE_FILE_MODE, false, true).open(path)?;
    set_file_mode_0600(&file)?;
    Ok(file)
}

fn set_file_mode_0600(file: &File) -> Result<(), SecureIoError> {
    #[cfg(unix)]
    {
        file.set_permissions(fs::Permissions::from_mode(SECURE_FILE_MODE))?;
    }
    #[cfg(not(unix))]
    {
        let _ = file;
    }
    Ok(())
}

/// 把已有文件权限强制为 0600（用于外部工具刚写出的备份文件）。
pub fn enforce_0600(path: &Path) -> Result<(), SecureIoError> {
    reject_symlink(path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(O_NOFOLLOW);
    let file = options.open(path)?;
    set_file_mode_0600(&file)
}

/// 一次性写入 0600 文件（覆盖已有内容，但拒绝符号链接）。
pub fn write_secure(path: &Path, data: &[u8]) -> Result<(), SecureIoError> {
    let mut file = create_secure(path)?;
    file.write_all(data)?;
    file.sync_all()?;
    Ok(())
}

/// 读取普通文件（不做符号链接限制，输入由调用方决定；但拒绝目录）。
pub fn read_file(path: &Path) -> Result<Vec<u8>, SecureIoError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => {
            return Err(SecureIoError::IsDirectory(path.to_path_buf()))
        }
        Ok(_) => {}
        Err(error) => return Err(SecureIoError::Io(error)),
    }
    Ok(fs::read(path)?)
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// 同目录 0600 临时文件：全部写成功后再原子替换目标，失败时自动清理。
pub struct SecureTempFile {
    file: Option<File>,
    path: Option<PathBuf>,
}

impl SecureTempFile {
    /// 在 `dir` 下创建 `prefix` 开头的 0600 临时文件。
    pub fn create_in(dir: &Path, prefix: &str) -> Result<Self, SecureIoError> {
        for _ in 0..128 {
            let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let name = format!("{prefix}{}-{nanos}-{counter}.tmp", std::process::id());
            let path = dir.join(name);
            match open_options(SECURE_FILE_MODE, true, false).open(&path) {
                Ok(file) => {
                    set_file_mode_0600(&file)?;
                    return Ok(Self {
                        file: Some(file),
                        path: Some(path),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(SecureIoError::Io(error)),
            }
        }
        Err(SecureIoError::TempNameExhausted)
    }

    /// 写入全部数据并 fsync。
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), SecureIoError> {
        let file = self
            .file
            .as_mut()
            .ok_or_else(|| SecureIoError::Io(io::Error::other("临时文件已提交")))?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    }

    /// 原子替换目标路径；目标为符号链接时拒绝。
    pub fn commit(mut self, target: &Path) -> Result<(), SecureIoError> {
        reject_symlink(target)?;
        drop(self.file.take());
        let path = self
            .path
            .take()
            .ok_or_else(|| SecureIoError::Io(io::Error::other("临时文件已提交")))?;
        fs::rename(&path, target)?;
        Ok(())
    }
}

impl Drop for SecureTempFile {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

/// 敏感字符串：不实现 `Clone`，`Debug`/`Display` 只输出 `***`，Drop 时清零。
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(Zeroizing::new(value.into()))
    }

    /// 从显式环境变量读取；未设置或为空时报错（错误不含值）。
    pub fn from_env(var: &str) -> Result<Self, SecureIoError> {
        match std::env::var(var) {
            Ok(value) if !value.is_empty() => Ok(Self::new(value)),
            _ => Err(SecureIoError::MissingEnv(var.to_string())),
        }
    }

    /// 读取明文用于 KDF；调用方不得记录返回值。
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// 常量时间比较（不泄漏长度以外的内容）。
    pub fn ct_eq(&self, other: &[u8]) -> bool {
        core_crypto::secret::constant_time_eq(self.0.as_bytes(), other)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(***)")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        core_crypto::secret::constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretString {}

/// 从 stdin 等 reader 读取一行敏感值（不回显、不记录）。
pub fn read_secret_line<R: BufRead>(reader: &mut R) -> io::Result<SecretString> {
    let mut buffer = Zeroizing::new(String::new());
    reader.read_line(&mut buffer)?;
    let trimmed = buffer.trim_end_matches(['\r', '\n']);
    Ok(SecretString::new(trimmed))
}
