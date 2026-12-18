//! 性能辅助：SHA-256 加速检测与可选基准。
//!
//! `sha2` 在 x86_64 上通过 `cpufeatures` 运行时检测 SHA-NI（需要 SHA、SSE4.1、
//! SSSE3 三项 CPU 特性）；不满足时自动回退到通用实现。本模块只做检测与测量，
//! 不改变算法选择，也不接触任何敏感数据。
//!
//! 长基准默认不跑（`#[ignore]`）：
//!
//! ```bash
//! cargo test -p core-crypto --release -- --ignored --nocapture
//! ```

use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// 当前 CPU 是否支持 SHA-NI（x86_64 上的 SHA + SSE4.1 + SSSE3）。
///
/// 其他架构返回 `false`：ARMv8 的 SHA 扩展由 `sha2` 的对应后端另行处理，
/// 不在此判断。
pub fn sha_ni_supported() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("sha")
            && std::arch::is_x86_feature_detected!("sse4.1")
            && std::arch::is_x86_feature_detected!("ssse3")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// 人类可读的 SHA-256 加速描述（关于页/日志可用，不含敏感信息）。
pub fn sha_acceleration() -> &'static str {
    if sha_ni_supported() {
        "SHA-NI"
    } else {
        "软件（通用实现）"
    }
}

/// 对 `data` 重复计算 SHA-256 并返回总耗时（基准用，不打印数据）。
pub fn bench_sha256(data: &[u8], iterations: u32) -> Duration {
    let started = Instant::now();
    for _ in 0..iterations {
        let digest = Sha256::digest(data);
        std::hint::black_box(digest);
    }
    started.elapsed()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        let digest = Sha256::digest(b"abc");
        assert_eq!(
            hex_encode(&digest),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn sha_ni_detection_is_stable() {
        // 运行时检测只取决于 CPU，同一进程内多次调用必须一致。
        assert_eq!(sha_ni_supported(), sha_ni_supported());
        let label = sha_acceleration();
        assert!(label == "SHA-NI" || label.starts_with("软件"));
    }

    #[test]
    fn short_bench_completes_quickly() {
        let elapsed = bench_sha256(b"picokey", 16);
        assert!(elapsed < Duration::from_secs(5));
    }

    #[test]
    #[ignore = "长基准：手动 cargo test -p core-crypto --release -- --ignored --nocapture"]
    fn bench_sha256_long() {
        let data = vec![0xABu8; 1 << 20];
        let iterations = 64;
        let elapsed = bench_sha256(&data, iterations);
        let mib = (data.len() as f64 * iterations as f64) / (1024.0 * 1024.0);
        let throughput = mib / elapsed.as_secs_f64();
        println!("SHA-256: {throughput:.1} MiB/s（{}）", sha_acceleration());
    }
}
