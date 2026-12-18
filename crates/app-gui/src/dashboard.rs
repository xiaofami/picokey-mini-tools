/// 单项探测状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeStatus {
    /// 探测成功，携带摘要文本。
    Ok(String),
    /// 功能不可用/未检测到（非崩溃）。
    Unavailable(String),
    /// 探测失败（已隔离，不影响其他项）。
    Error(String),
}

impl ProbeStatus {
    pub fn ok(msg: impl Into<String>) -> Self {
        Self::Ok(msg.into())
    }

    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self::Unavailable(msg.into())
    }

    pub fn error(msg: impl Into<String>) -> Self {
        Self::Error(msg.into())
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Ok(_) => "正常",
            Self::Unavailable(_) => "不可用",
            Self::Error(_) => "错误",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Ok(m) | Self::Unavailable(m) | Self::Error(m) => m,
        }
    }

    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok(_))
    }
}

/// 仪表盘探测快照。各字段独立，失败隔离。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DashboardSnapshot {
    pub device: ProbeStatus,
    pub pcsc: ProbeStatus,
    pub tools: ProbeStatus,
    pub audit_backend: ProbeStatus,
    pub oath_summary: ProbeStatus,
}

impl DashboardSnapshot {
    /// 默认快照：不访问真实设备，全部给出中文原因。
    pub fn unavailable_default() -> Self {
        Self {
            device: ProbeStatus::unavailable("未检测到 FIDO 设备（请检查插入或 hidraw 权限）"),
            pcsc: ProbeStatus::unavailable("未检测到 PC/SC 读卡器（请检查 pcscd/libccid）"),
            tools: ProbeStatus::unavailable("未加载工具状态（后续工作区接入）"),
            audit_backend: ProbeStatus::unavailable("未检测到 PIN 审计后端（后续工作区接入）"),
            oath_summary: ProbeStatus::unavailable(
                "未加载 OATH 摘要（按 r 刷新或进入 OATH 工作区）",
            ),
        }
    }

    /// 用于展示的行列表（标题, 状态）。
    pub fn rows(&self) -> Vec<(&'static str, &ProbeStatus)> {
        vec![
            ("FIDO 设备", &self.device),
            ("PC/SC", &self.pcsc),
            ("脚本与工具", &self.tools),
            ("PIN 审计后端", &self.audit_backend),
            ("OATH 摘要", &self.oath_summary),
        ]
    }
}

impl Default for DashboardSnapshot {
    fn default() -> Self {
        Self::unavailable_default()
    }
}

/// 探测源 trait：GUI/TUI 通过它注入探测结果，测试可注入 fake。
pub trait ProbeSource {
    fn probe(&self) -> DashboardSnapshot;
}

/// 默认探测源：不触碰真实设备/备份，仅返回不可用原因。
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopProbeSource;

impl ProbeSource for NoopProbeSource {
    fn probe(&self) -> DashboardSnapshot {
        DashboardSnapshot::unavailable_default()
    }
}

/// 固定结果探测源（测试/演示用）。
#[derive(Debug, Clone)]
pub struct StaticProbeSource {
    snapshot: DashboardSnapshot,
}

impl StaticProbeSource {
    pub fn new(snapshot: DashboardSnapshot) -> Self {
        Self { snapshot }
    }
}

impl ProbeSource for StaticProbeSource {
    fn probe(&self) -> DashboardSnapshot {
        self.snapshot.clone()
    }
}

/// 安全地执行单项探测：捕获 panic/错误并转换为中文错误状态。
pub fn isolate_probe<F>(name: &str, f: F) -> ProbeStatus
where
    F: FnOnce() -> Result<String, String> + std::panic::UnwindSafe,
{
    match std::panic::catch_unwind(f) {
        Ok(Ok(msg)) => ProbeStatus::ok(msg),
        Ok(Err(err)) => ProbeStatus::error(format!("{name}探测失败：{err}")),
        Err(_) => ProbeStatus::error(format!("{name}探测异常：内部错误已隔离")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_snapshot_has_chinese_reasons() {
        let snap = DashboardSnapshot::default();
        assert!(!snap.device.is_ok());
        assert!(snap.device.message().contains("未检测到"));
        assert!(snap.pcsc.message().contains("PC/SC"));
        assert!(snap.oath_summary.message().contains("OATH"));
    }

    #[test]
    fn rows_cover_all_fields() {
        let snap = DashboardSnapshot::default();
        let rows = snap.rows();
        assert_eq!(rows.len(), 5);
        assert_eq!(rows[0].0, "FIDO 设备");
        assert_eq!(rows[4].0, "OATH 摘要");
    }

    #[test]
    fn static_probe_source_returns_snapshot() {
        let snap = DashboardSnapshot {
            device: ProbeStatus::ok("PicoKey"),
            pcsc: ProbeStatus::unavailable("无"),
            tools: ProbeStatus::error("坏了"),
            audit_backend: ProbeStatus::ok("sha-ni"),
            oath_summary: ProbeStatus::ok("3 个账户"),
        };
        let src = StaticProbeSource::new(snap.clone());
        assert_eq!(src.probe(), snap);
    }

    #[test]
    fn isolate_probe_catches_panic() {
        let status = isolate_probe("设备", || -> Result<String, String> {
            panic!("boom");
        });
        match status {
            ProbeStatus::Error(msg) => {
                assert!(msg.contains("设备探测异常"));
                assert!(msg.contains("已隔离"));
            }
            other => panic!("expected error, got {other:?}"),
        }
    }

    #[test]
    fn isolate_probe_maps_err() {
        let status = isolate_probe("PCSC", || Err("权限不足".to_owned()));
        assert_eq!(
            status,
            ProbeStatus::Error("PCSC探测失败：权限不足".to_owned())
        );
    }

    #[test]
    fn isolate_probe_maps_ok() {
        let status = isolate_probe("工具", || Ok("picokey-oath 可用".to_owned()));
        assert_eq!(status, ProbeStatus::Ok("picokey-oath 可用".to_owned()));
    }
}
