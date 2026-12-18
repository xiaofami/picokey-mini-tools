//! 内存版 `PhyBackend`，用于无设备环境下的单元测试与 GUI 注入。

use crate::tlv::{PhyError, PhyTlv, Result};
use crate::PhyBackend;

/// 可注入的 fake 后端：保存当前 EF_PHY 数据，并记录写入/重启/BOOTSEL 调用。
#[derive(Debug, Clone, Default)]
pub struct FakePhyBackend {
    data: PhyTlv,
    writes: Vec<Vec<u8>>,
    reboots: u32,
    bootsel_calls: u32,
    fail_next: Option<PhyError>,
}

impl FakePhyBackend {
    pub fn new(data: PhyTlv) -> Self {
        Self {
            data,
            ..Self::default()
        }
    }

    pub fn empty() -> Self {
        Self::default()
    }

    /// 从原始 TLV 字节构造；解析失败时返回错误。
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        Ok(Self::new(PhyTlv::parse(data)?))
    }

    pub fn data(&self) -> &PhyTlv {
        &self.data
    }

    pub fn writes(&self) -> &[Vec<u8>] {
        &self.writes
    }

    pub fn reboots(&self) -> u32 {
        self.reboots
    }

    pub fn bootsel_calls(&self) -> u32 {
        self.bootsel_calls
    }

    /// 让下一次操作返回指定错误（模拟通信失败）。
    pub fn fail_next(&mut self, error: PhyError) {
        self.fail_next = Some(error);
    }

    fn take_failure(&mut self) -> Option<PhyError> {
        self.fail_next.take()
    }
}

impl PhyBackend for FakePhyBackend {
    fn read(&mut self) -> Result<PhyTlv> {
        if let Some(error) = self.take_failure() {
            return Err(error);
        }
        Ok(self.data.clone())
    }

    fn write(&mut self, data: &PhyTlv) -> Result<()> {
        if let Some(error) = self.take_failure() {
            return Err(error);
        }
        data.validate()?;
        self.data = data.clone();
        self.writes.push(data.encode()?);
        Ok(())
    }

    fn reboot(&mut self) -> Result<()> {
        if let Some(error) = self.take_failure() {
            return Err(error);
        }
        self.reboots += 1;
        Ok(())
    }

    fn bootsel(&mut self) -> Result<()> {
        if let Some(error) = self.take_failure() {
            return Err(error);
        }
        self.bootsel_calls += 1;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlv::{TAG_LED_BRIGHTNESS, TAG_LED_GPIO};

    #[test]
    fn fake_backend_records_calls() {
        let mut backend = FakePhyBackend::empty();
        let mut tlv = PhyTlv::new();
        tlv.set(TAG_LED_GPIO, vec![16]);
        tlv.set(TAG_LED_BRIGHTNESS, vec![15]);
        backend.write(&tlv).unwrap();
        assert_eq!(backend.data(), &tlv);
        assert_eq!(backend.writes().len(), 1);
        backend.reboot().unwrap();
        backend.bootsel().unwrap();
        assert_eq!(backend.reboots(), 1);
        assert_eq!(backend.bootsel_calls(), 1);
    }

    #[test]
    fn fake_backend_can_fail_next() {
        let mut backend = FakePhyBackend::empty();
        backend.fail_next(PhyError::Transport("模拟断开".into()));
        assert!(backend.read().is_err());
        assert!(backend.read().is_ok());
    }
}
