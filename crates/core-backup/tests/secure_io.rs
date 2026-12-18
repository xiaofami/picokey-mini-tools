//! T3 集成测试：安全 IO（0600、拒绝符号链接、原子提交、敏感值脱敏）。
//!
//! 只操作临时目录，不读写任何真实备份。

mod common;

use common::temp_dir;
use core_backup::secure_io::{
    create_secure, enforce_0600, read_file, read_secret_line, write_secure, SecretString,
    SecureIoError, SecureTempFile, SECURE_FILE_MODE,
};
use std::fs;
use std::io::Cursor;
use std::path::Path;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn dir_names(dir: &Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    names
}

#[test]
fn write_secure_creates_0600_and_overwrites() {
    let dir = temp_dir("secure-write");
    let path = dir.join("out.bin");
    write_secure(&path, b"first").unwrap();
    #[cfg(unix)]
    assert_eq!(mode(&path), SECURE_FILE_MODE);
    assert_eq!(fs::read(&path).unwrap(), b"first");

    write_secure(&path, b"second").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"second");
    #[cfg(unix)]
    assert_eq!(mode(&path), SECURE_FILE_MODE);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn create_secure_returns_0600_file() {
    let dir = temp_dir("secure-create");
    let path = dir.join("file.bin");
    let mut file = create_secure(&path).unwrap();
    use std::io::Write;
    file.write_all(b"x").unwrap();
    #[cfg(unix)]
    assert_eq!(mode(&path), SECURE_FILE_MODE);
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn write_secure_refuses_symlink_and_directory() {
    let dir = temp_dir("secure-refuse");
    let target = dir.join("target.bin");
    fs::write(&target, b"keep").unwrap();
    let link = dir.join("link.bin");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let error = write_secure(&link, b"data").unwrap_err();
    assert!(matches!(error, SecureIoError::Symlink(_)));
    assert_eq!(fs::read(&target).unwrap(), b"keep");

    let error = write_secure(&dir, b"data").unwrap_err();
    assert!(matches!(error, SecureIoError::IsDirectory(_)));
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn enforce_0600_tightens_existing_file() {
    let dir = temp_dir("secure-enforce");
    let path = dir.join("loose.bin");
    fs::write(&path, b"data").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(mode(&path), 0o644);

    enforce_0600(&path).unwrap();
    assert_eq!(mode(&path), SECURE_FILE_MODE);
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn secure_temp_file_commits_atomically() {
    let dir = temp_dir("secure-temp");
    let target = dir.join("final.bin");
    let mut temp = SecureTempFile::create_in(&dir, ".test-").unwrap();
    temp.write_all(b"payload").unwrap();
    assert_eq!(dir_names(&dir).len(), 1, "提交前只有临时文件");
    temp.commit(&target).unwrap();

    assert_eq!(fs::read(&target).unwrap(), b"payload");
    #[cfg(unix)]
    assert_eq!(mode(&target), SECURE_FILE_MODE);
    assert_eq!(
        dir_names(&dir),
        [target.file_name().unwrap().to_os_string()],
        "临时文件应被 rename 而不是残留"
    );
    let _ = fs::remove_dir_all(dir);
}

#[cfg(unix)]
#[test]
fn secure_temp_file_is_cleaned_up_after_failed_commit() {
    let dir = temp_dir("secure-temp-fail");
    let target = dir.join("target.bin");
    fs::write(&target, b"keep").unwrap();
    let link = dir.join("link.bin");
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let mut temp = SecureTempFile::create_in(&dir, ".test-").unwrap();
    temp.write_all(b"payload").unwrap();
    let error = temp.commit(&link).unwrap_err();
    assert!(matches!(error, SecureIoError::Symlink(_)));
    assert_eq!(fs::read(&target).unwrap(), b"keep");

    let mut names = dir_names(&dir);
    names.sort();
    let mut expected = vec![
        target.file_name().unwrap().to_os_string(),
        link.file_name().unwrap().to_os_string(),
    ];
    expected.sort();
    assert_eq!(names, expected, "失败的临时文件应被清理");
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn secret_string_redacts_and_compares_in_constant_time() {
    let secret = SecretString::new("hunter2");
    assert_eq!(format!("{secret:?}"), "SecretString(***)");
    assert_eq!(format!("{secret}"), "***");
    assert!(!format!("{secret:?}").contains("hunter2"));
    assert!(secret.ct_eq(b"hunter2"));
    assert!(!secret.ct_eq(b"hunter3"));
    assert!(!secret.ct_eq(b"hunter"));
    assert_eq!(secret.expose(), "hunter2");
    assert!(!secret.is_empty());
}

#[test]
fn read_secret_line_trims_line_endings() {
    let mut input = Cursor::new(b"top-secret\r\nrest".to_vec());
    let secret = read_secret_line(&mut input).unwrap();
    assert_eq!(secret.expose(), "top-secret");
    // 剩余的 "rest" 还可以继续读。
    let next = read_secret_line(&mut input).unwrap();
    assert_eq!(next.expose(), "rest");
}

#[test]
fn read_file_rejects_directory() {
    let dir = temp_dir("secure-read");
    let error = read_file(&dir).unwrap_err();
    assert!(matches!(error, SecureIoError::IsDirectory(_)));
    let _ = fs::remove_dir_all(dir);
}

#[test]
fn secret_from_env_error_only_names_the_variable() {
    let var = format!("CORE_BACKUP_TEST_SECRET_{}", std::process::id());
    // 确保变量不存在（测试进程内唯一名称）。
    std::env::remove_var(&var);
    let error = SecretString::from_env(&var).unwrap_err();
    assert!(matches!(&error, SecureIoError::MissingEnv(name) if name == &var));
    assert!(error.to_string().contains(&var));
    assert!(!error.to_string().contains("hunter"));
}
