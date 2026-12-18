//! `core-phy`：EF_PHY 物理配置（TLV）读写、预设与 BOOTSEL。
//!
//! 所有设备访问都经过 [`PhyBackend`] trait：默认构建只提供内存 fake，
//! feature `device-pcsc` 启用基于 CCID/PC/SC 的 rescue 后端。
//! 本 crate 不接触真实 PIN/secret，也不依赖 GUI。

pub mod fake;
pub mod tlv;

pub use fake::FakePhyBackend;
pub use tlv::{
    describe, ColorOrder, LedConfig, LedDriver, Opts, PhyDescription, PhyError, PhyField, PhyTlv,
    PhyUpdates, Result, UsbInterfaces,
};

/// 写入前提示：设备可能要求按键确认。
pub const WRITE_TOUCH_PROMPT: &str = "如果设备已启用按键确认，请在设备上按一下 BOOTSEL / BOOT 键。";
/// 写入成功后的提示。
pub const WRITE_OK_PROMPT: &str = "EF_PHY 写入成功，正在回读确认。";
/// 重启提示。
pub const REBOOT_PROMPT: &str = "正在重启设备让配置生效，请稍等几秒后重新插拔或重新测试。";
/// 不重启时的提示。
pub const NO_REBOOT_PROMPT: &str = "已写入（未重启）；需要重新插拔设备后 LED/按键配置才会生效。";
/// 进入 BOOTSEL 的操作提示。
pub const BOOTSEL_PROMPT: &str =
    "请先按住设备上的 BOOTSEL / BOOT 按键不放，再继续；设备重启后会进入 RPI-RP2 模式。";
/// BOOTSEL 备用提示。
pub const BOOTSEL_FALLBACK_PROMPT: &str = "如果没有出现 RPI-RP2，请断电后按住 BOOTSEL 再上电。";

/// EF_PHY 后端抽象。
pub trait PhyBackend {
    /// 读取当前 EF_PHY 原始 TLV。
    fn read(&mut self) -> Result<PhyTlv>;
    /// 写入完整 EF_PHY 数据（调用方负责先校验）。
    fn write(&mut self, data: &PhyTlv) -> Result<()>;
    /// 普通重启（配置生效）。
    fn reboot(&mut self) -> Result<()>;
    /// 重启并进入 BOOTSEL；默认与普通重启相同，真实后端可覆盖。
    fn bootsel(&mut self) -> Result<()> {
        self.reboot()
    }
}

/// 一次 apply 的选项。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApplyOptions {
    /// 只计算将要写入的数据，不写设备。
    pub dry_run: bool,
    /// 写入成功后是否重启设备。
    pub reboot: bool,
}

impl Default for ApplyOptions {
    fn default() -> Self {
        Self {
            dry_run: false,
            reboot: true,
        }
    }
}

/// apply 的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// 新数据是否与当前数据不同。
    pub changed: bool,
    /// 写入前的描述。
    pub before: PhyDescription,
    /// 计划写入的 TLV（dry-run 时也会填充）。
    pub planned: PhyTlv,
    /// 写入后的回读描述（dry-run 或未变化时为 `None`）。
    pub after: Option<PhyDescription>,
    /// 是否已发送重启命令。
    pub rebooted: bool,
}

/// EF_PHY 高层操作：读-改-写、回读、重启。
#[derive(Debug, Clone)]
pub struct PhyManager<B: PhyBackend> {
    backend: B,
}

impl<B: PhyBackend> PhyManager<B> {
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn backend_mut(&mut self) -> &mut B {
        &mut self.backend
    }

    pub fn into_backend(self) -> B {
        self.backend
    }

    /// 读取并解析当前 EF_PHY。
    pub fn read(&mut self) -> Result<PhyDescription> {
        let raw = self.backend.read()?;
        let bytes = raw.encode()?;
        describe(&bytes)
    }

    /// 读取-修改-写入，并在写入后回读；可选择是否重启。
    pub fn apply(&mut self, updates: &PhyUpdates, options: ApplyOptions) -> Result<ApplyOutcome> {
        if updates.is_empty() {
            return Err(PhyError::InvalidField {
                tag: 0,
                reason: "没有指定任何要修改的字段".into(),
            });
        }
        let current = self.backend.read()?;
        let current_bytes = current.encode()?;
        let before = describe(&current_bytes)?;
        let planned = updates.apply(&current)?;
        if planned == current {
            return Ok(ApplyOutcome {
                changed: false,
                before,
                planned,
                after: None,
                rebooted: false,
            });
        }
        if options.dry_run {
            return Ok(ApplyOutcome {
                changed: true,
                before,
                planned,
                after: None,
                rebooted: false,
            });
        }
        self.backend.write(&planned)?;
        let after_raw = self.backend.read()?;
        let after = describe(&after_raw.encode()?)?;
        if after_raw != planned {
            return Err(PhyError::InvalidField {
                tag: 0,
                reason: "写入后回读的数据与预期不一致".into(),
            });
        }
        let mut rebooted = false;
        if options.reboot {
            self.backend.reboot()?;
            rebooted = true;
        }
        Ok(ApplyOutcome {
            changed: true,
            before,
            planned,
            after: Some(after),
            rebooted,
        })
    }

    /// 应用 RP2040-Zero 预设。
    pub fn preset_zero(&mut self, options: ApplyOptions) -> Result<ApplyOutcome> {
        self.apply(&PhyUpdates::preset_zero(), options)
    }

    /// 重启进入 BOOTSEL（调用方需先展示 [`BOOTSEL_PROMPT`] 并等待用户确认）。
    pub fn bootsel(&mut self) -> Result<()> {
        self.backend.bootsel()
    }

    /// 普通重启。
    pub fn reboot(&mut self) -> Result<()> {
        self.backend.reboot()
    }
}

// ---------------------------------------------------------------------------
// rescue CCID 后端（feature = "device-pcsc"）
// ---------------------------------------------------------------------------

#[cfg(feature = "device-pcsc")]
mod ccid {
    use super::*;

    /// Rescue applet AID。
    pub const RESCUE_AID: [u8; 8] = [0xA0, 0x58, 0x3F, 0xC1, 0x9B, 0x7E, 0x4F, 0x21];
    /// SELECT（按 AID）。
    pub const INS_SELECT: u8 = 0xA4;
    /// 读取 EF_PHY。
    pub const INS_READ_PHY: u8 = 0x1E;
    /// 写入 EF_PHY。
    pub const INS_WRITE_PHY: u8 = 0x1C;
    /// 重启。
    pub const INS_REBOOT: u8 = 0x1F;

    fn sw_message(sw: u16) -> &'static str {
        match sw {
            0x9000 => "成功",
            0x6982 => "安全状态不满足",
            0x6985 => "条件不满足",
            0x6A80 => "参数错误",
            0x6D00 => "不支持该指令",
            0x6700 => "长度错误",
            _ => "未知状态",
        }
    }

    /// 通过 PC/SC 访问 rescue CCID applet 的 [`PhyBackend`]。
    pub struct RescueCcidBackend {
        card: pcsc::Card,
        reader: String,
    }

    impl std::fmt::Debug for RescueCcidBackend {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("RescueCcidBackend")
                .field("reader", &self.reader)
                .finish()
        }
    }

    impl RescueCcidBackend {
        /// 打开读卡器：`reader_query` 为名称子串；默认优先包含 “pico” 的读卡器。
        pub fn open(reader_query: Option<&str>) -> Result<Self> {
            let ctx = pcsc::Context::establish(pcsc::Scope::User).map_err(|e| {
                PhyError::Transport(format!("无法连接 PC/SC 服务（pcscd 是否运行？）: {e}"))
            })?;
            let mut buf = [0u8; 2048];
            let readers: Vec<String> = ctx
                .list_readers(&mut buf)
                .map_err(|e| PhyError::Transport(format!("无法枚举读卡器: {e}")))?
                .map(|r| r.to_string_lossy().into_owned())
                .collect();
            if readers.is_empty() {
                return Err(PhyError::Transport(
                    "未发现 PC/SC 读卡器。请先运行 scripts/setup-ccid.sh 并确认 pcscd 正在运行。"
                        .into(),
                ));
            }
            let chosen = match reader_query {
                Some(query) => readers
                    .iter()
                    .find(|r| r.to_lowercase().contains(&query.to_lowercase()))
                    .cloned()
                    .ok_or_else(|| {
                        PhyError::Transport(format!("未找到名称包含 {query:?} 的读卡器"))
                    })?,
                None => readers
                    .iter()
                    .find(|r| r.to_lowercase().contains("pico"))
                    .cloned()
                    .unwrap_or_else(|| readers[0].clone()),
            };
            let reader_c = std::ffi::CString::new(chosen.as_str())
                .map_err(|_| PhyError::Transport("读卡器名称包含非法字符".into()))?;
            let card = ctx
                .connect(&reader_c, pcsc::ShareMode::Shared, pcsc::Protocols::ANY)
                .map_err(|e| PhyError::Transport(format!("无法连接读卡器 {chosen}: {e}")))?;
            Ok(Self {
                card,
                reader: chosen,
            })
        }

        pub fn reader_name(&self) -> &str {
            &self.reader
        }

        fn transmit(&mut self, apdu: &[u8]) -> Result<Vec<u8>> {
            let mut recv = [0u8; 260];
            let response = self
                .card
                .transmit(apdu, &mut recv)
                .map_err(|e| PhyError::Transport(format!("APDU 发送失败: {e}")))?;
            if response.len() < 2 {
                return Err(PhyError::Transport("APDU 响应长度不足".into()));
            }
            let sw =
                u16::from_be_bytes([response[response.len() - 2], response[response.len() - 1]]);
            if sw != 0x9000 {
                return Err(PhyError::Status(sw, sw_message(sw)));
            }
            Ok(response[..response.len() - 2].to_vec())
        }

        fn select(&mut self) -> Result<()> {
            let mut apdu = vec![0x00, INS_SELECT, 0x04, 0x00, RESCUE_AID.len() as u8];
            apdu.extend_from_slice(&RESCUE_AID);
            self.transmit(&apdu).map(|_| ())
        }
    }

    impl PhyBackend for RescueCcidBackend {
        fn read(&mut self) -> Result<PhyTlv> {
            self.select()?;
            let data = self.transmit(&[0x80, INS_READ_PHY, 0x01, 0x00, 0x00])?;
            PhyTlv::parse(&data)
        }

        fn write(&mut self, data: &PhyTlv) -> Result<()> {
            data.validate()?;
            let raw = data.encode()?;
            if raw.len() < 2 {
                return Err(PhyError::Empty);
            }
            if raw.len() > 255 {
                return Err(PhyError::FieldTooLong);
            }
            self.select()?;
            let mut apdu = vec![0x80, INS_WRITE_PHY, 0x01, 0x00, raw.len() as u8];
            apdu.extend_from_slice(&raw);
            self.transmit(&apdu).map(|_| ())
        }

        fn reboot(&mut self) -> Result<()> {
            // 设备重启会断开连接，因此这里把发送失败视为重启已开始。
            let _ = self.select();
            let _ = self.transmit(&[0x80, INS_REBOOT, 0x00, 0x00]);
            Ok(())
        }
    }
}

#[cfg(feature = "device-pcsc")]
pub use ccid::RescueCcidBackend;

#[cfg(test)]
mod tests {
    use super::*;
    use tlv::{TAG_LED_BRIGHTNESS, TAG_LED_GPIO};

    fn sample() -> PhyTlv {
        let mut tlv = PhyTlv::new();
        tlv.set(TAG_LED_GPIO, vec![16]);
        tlv.set(TAG_LED_BRIGHTNESS, vec![15]);
        tlv
    }

    #[test]
    fn manager_apply_writes_reads_back_and_reboots() {
        let mut manager = PhyManager::new(FakePhyBackend::new(sample()));
        let updates = PhyUpdates {
            brightness: Some(3),
            ..Default::default()
        };
        let outcome = manager.apply(&updates, ApplyOptions::default()).unwrap();
        assert!(outcome.changed);
        assert!(outcome.rebooted);
        assert_eq!(
            outcome.after.as_ref().unwrap().raw,
            outcome.planned.encode().unwrap()
        );
        assert_eq!(manager.backend().reboots(), 1);
        assert_eq!(manager.backend().writes().len(), 1);
        assert_eq!(
            manager
                .read()
                .unwrap()
                .field(TAG_LED_BRIGHTNESS)
                .unwrap()
                .value,
            vec![3]
        );
    }

    #[test]
    fn manager_apply_no_change_does_not_write() {
        let mut manager = PhyManager::new(FakePhyBackend::new(sample()));
        let updates = PhyUpdates {
            brightness: Some(15),
            ..Default::default()
        };
        let outcome = manager.apply(&updates, ApplyOptions::default()).unwrap();
        assert!(!outcome.changed);
        assert!(!outcome.rebooted);
        assert!(manager.backend().writes().is_empty());
        assert_eq!(manager.backend().reboots(), 0);
    }

    #[test]
    fn manager_dry_run_does_not_touch_device() {
        let mut manager = PhyManager::new(FakePhyBackend::new(sample()));
        let updates = PhyUpdates {
            led_gpio: Some(2),
            ..Default::default()
        };
        let outcome = manager
            .apply(
                &updates,
                ApplyOptions {
                    dry_run: true,
                    reboot: true,
                },
            )
            .unwrap();
        assert!(outcome.changed);
        assert!(outcome.after.is_none());
        assert!(manager.backend().writes().is_empty());
        assert_eq!(manager.backend().reboots(), 0);
    }

    #[test]
    fn manager_preset_zero_and_bootsel() {
        let mut manager = PhyManager::new(FakePhyBackend::new(sample()));
        let outcome = manager.preset_zero(ApplyOptions::default()).unwrap();
        assert!(outcome.changed);
        assert_eq!(manager.backend().bootsel_calls(), 0);
        manager.bootsel().unwrap();
        assert_eq!(manager.backend().bootsel_calls(), 1);
    }

    #[test]
    fn manager_rejects_empty_updates() {
        let mut manager = PhyManager::new(FakePhyBackend::new(sample()));
        assert!(manager
            .apply(&PhyUpdates::default(), ApplyOptions::default())
            .is_err());
    }
}
