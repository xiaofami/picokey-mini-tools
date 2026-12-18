//! 真实 CTAP2 HID 后端（feature `device-hid`）。
//!
//! 使用 `hidapi` 访问 FIDO HID 接口（usage page `0xF1D0` / usage `0x01`），
//! 实现 CTAPHID 通道初始化、消息分片/重组、KEEPALIVE（等待触摸）与错误映射。
//! 默认构建不编译本模块（本机没有 hidapi/libudev 头文件）。

use std::fmt;
use std::time::{Duration, Instant};

use hidapi::{HidApi, HidDevice, HidDeviceInfo};

use crate::device::{hid, DeviceDescriptor, Transport};
use crate::Ctap2Client;
use crate::{CtapError, Result};

/// FIDO HID usage page。
pub const FIDO_USAGE_PAGE: u16 = 0xF1D0;
/// FIDO HID usage。
pub const FIDO_USAGE: u16 = 0x01;

const READ_TIMEOUT_MS: i32 = 1000;
const DEFAULT_OPERATION_TIMEOUT: Duration = Duration::from_secs(30);

/// CTAPHID 能力位（INIT 响应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HidCapabilities(pub u8);

impl HidCapabilities {
    pub const WINK: u8 = 0x01;
    pub const LOCK: u8 = 0x02;
    pub const CBOR: u8 = 0x04;
    pub const NMSG: u8 = 0x08;

    pub const fn contains(self, bit: u8) -> bool {
        self.0 & bit != 0
    }
}

fn hid_error(code: u8) -> CtapError {
    match code {
        hid::ERR_INVALID_CMD => CtapError::Transport("HID 命令无效".into()),
        hid::ERR_INVALID_PAR => CtapError::Transport("HID 参数无效".into()),
        hid::ERR_INVALID_LEN => CtapError::InvalidLength("HID 消息长度无效"),
        hid::ERR_INVALID_SEQ => CtapError::Transport("HID 包序号无效".into()),
        hid::ERR_MSG_TIMEOUT => CtapError::Timeout,
        hid::ERR_CHANNEL_BUSY => CtapError::Transport("HID 通道忙".into()),
        hid::ERR_LOCK_REQUIRED => CtapError::Transport("HID 通道需要加锁".into()),
        hid::ERR_INVALID_CHANNEL => CtapError::Transport("HID 通道无效（请重新插拔设备）".into()),
        _ => CtapError::Transport(format!("HID 错误 0x{code:02X}")),
    }
}

fn descriptor_from_info(info: &HidDeviceInfo) -> DeviceDescriptor {
    DeviceDescriptor {
        product: info.product_string().unwrap_or("Pico FIDO").to_string(),
        path: info.path().to_string_lossy().into_owned(),
        vendor_id: info.vendor_id(),
        product_id: info.product_id(),
    }
}

fn is_fido(info: &HidDeviceInfo) -> bool {
    info.usage_page() == FIDO_USAGE_PAGE && info.usage() == FIDO_USAGE
}

/// 基于 hidapi 的 CTAP HID 传输。
pub struct HidTransport {
    device: HidDevice,
    cid: u32,
    descriptor: DeviceDescriptor,
    capabilities: HidCapabilities,
    protocol_version: u8,
    device_version: [u8; 3],
    operation_timeout: Duration,
}

impl fmt::Debug for HidTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HidTransport")
            .field("descriptor", &self.descriptor)
            .field("cid", &format_args!("0x{:08X}", self.cid))
            .field("capabilities", &self.capabilities)
            .field("protocol_version", &self.protocol_version)
            .finish()
    }
}

impl HidTransport {
    /// 枚举当前连接的 FIDO HID 设备。
    pub fn list_devices() -> Result<Vec<DeviceDescriptor>> {
        let api =
            HidApi::new().map_err(|e| CtapError::Transport(format!("无法初始化 hidapi: {e}")))?;
        Ok(api
            .device_list()
            .filter(|info| is_fido(info))
            .map(descriptor_from_info)
            .collect())
    }

    /// 打开一个 FIDO HID 设备并完成 CTAPHID INIT。
    ///
    /// `query` 为 path/product 的子串；默认使用第一个 FIDO 设备。
    pub fn open(query: Option<&str>) -> Result<Self> {
        let api =
            HidApi::new().map_err(|e| CtapError::Transport(format!("无法初始化 hidapi: {e}")))?;
        let candidates: Vec<&HidDeviceInfo> =
            api.device_list().filter(|info| is_fido(info)).collect();
        if candidates.is_empty() {
            return Err(CtapError::NoDevice);
        }
        let info = match query {
            Some(query) => {
                let needle = query.to_lowercase();
                candidates
                    .into_iter()
                    .find(|info| {
                        descriptor_from_info(info)
                            .product
                            .to_lowercase()
                            .contains(&needle)
                            || info
                                .path()
                                .to_string_lossy()
                                .to_lowercase()
                                .contains(&needle)
                    })
                    .ok_or_else(|| {
                        CtapError::Transport(format!("未找到匹配 {query:?} 的 FIDO HID 设备"))
                    })?
            }
            None => candidates[0],
        };
        let descriptor = descriptor_from_info(info);
        let device = info
            .open_device(&api)
            .map_err(|e| CtapError::Transport(format!("无法打开 FIDO HID 设备: {e}")))?;
        let mut transport = Self {
            device,
            cid: hid::BROADCAST_CID,
            descriptor,
            capabilities: HidCapabilities::default(),
            protocol_version: 0,
            device_version: [0; 3],
            operation_timeout: DEFAULT_OPERATION_TIMEOUT,
        };
        transport.init_channel()?;
        Ok(transport)
    }

    /// 打开第一个 FIDO 设备并构造高层客户端。
    pub fn open_client(query: Option<&str>) -> Result<Ctap2Client<Self>> {
        Ok(Ctap2Client::new(Self::open(query)?))
    }

    pub fn descriptor(&self) -> &DeviceDescriptor {
        &self.descriptor
    }

    pub fn capabilities(&self) -> HidCapabilities {
        self.capabilities
    }

    pub fn protocol_version(&self) -> u8 {
        self.protocol_version
    }

    pub fn device_version(&self) -> [u8; 3] {
        self.device_version
    }

    pub fn set_operation_timeout(&mut self, timeout: Duration) {
        self.operation_timeout = timeout;
    }

    fn write_packet(&mut self, packet: &[u8; hid::PACKET_SIZE]) -> Result<()> {
        // hidapi 要求首字节为 report ID（FIDO HID 使用 0）。
        let mut report = Vec::with_capacity(hid::PACKET_SIZE + 1);
        report.push(0);
        report.extend_from_slice(packet);
        self.device
            .write(&report)
            .map(|_| ())
            .map_err(|e| CtapError::Transport(format!("写入 HID 数据失败: {e}")))
    }

    fn read_packet(&mut self) -> Result<Option<[u8; hid::PACKET_SIZE]>> {
        let mut buf = [0u8; hid::PACKET_SIZE];
        let n = self
            .device
            .read_timeout(&mut buf, READ_TIMEOUT_MS)
            .map_err(|e| CtapError::Transport(format!("读取 HID 数据失败: {e}")))?;
        if n == 0 {
            return Ok(None);
        }
        if n != hid::PACKET_SIZE {
            return Err(CtapError::Transport(format!(
                "HID 包长度异常: {n} != {}",
                hid::PACKET_SIZE
            )));
        }
        Ok(Some(buf))
    }

    /// 读取一条完整消息；KEEPALIVE 表示设备正在等待用户触摸。
    fn read_message(&mut self, expected_cid: u32) -> Result<(u32, u8, Vec<u8>)> {
        let mut reassembler = hid::Reassembler::new(hid::DEFAULT_MAX_MSG_SIZE);
        let start = Instant::now();
        loop {
            if start.elapsed() > self.operation_timeout {
                return Err(CtapError::Timeout);
            }
            let Some(packet) = self.read_packet()? else {
                continue;
            };
            let Some(message) = reassembler.push(&packet)? else {
                continue;
            };
            if message.cid != expected_cid {
                continue;
            }
            match message.cmd {
                hid::CMD_KEEPALIVE => {
                    // status: 1 = 处理中，2 = 等待用户在场；两种情况都继续等待。
                    continue;
                }
                hid::CMD_ERROR => {
                    let code = message.payload.first().copied().unwrap_or(hid::ERR_OTHER);
                    return Err(hid_error(code));
                }
                _ => return Ok((message.cid, message.cmd, message.payload)),
            }
        }
    }

    fn init_channel(&mut self) -> Result<()> {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce)
            .map_err(|e| CtapError::Transport(format!("无法获取系统随机数: {e}")))?;
        let packets = hid::fragment(hid::BROADCAST_CID, hid::CMD_INIT, &nonce)?;
        for packet in packets {
            self.write_packet(&packet)?;
        }
        let (cid, cmd, payload) = self.read_message(hid::BROADCAST_CID)?;
        if cmd != hid::CMD_INIT {
            return Err(CtapError::Transport(format!(
                "HID INIT 响应命令错误: 0x{cmd:02X}"
            )));
        }
        if payload.len() < 17 {
            return Err(CtapError::Transport("HID INIT 响应长度不足".into()));
        }
        if payload[..8] != nonce {
            return Err(CtapError::Transport("HID INIT 响应 nonce 不匹配".into()));
        }
        self.cid = u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]);
        if self.cid == 0 || self.cid == hid::BROADCAST_CID {
            return Err(CtapError::Transport("HID INIT 返回的通道 ID 无效".into()));
        }
        self.protocol_version = payload[12];
        self.device_version.copy_from_slice(&payload[13..16]);
        self.capabilities = HidCapabilities(payload[16]);
        Ok(())
    }
}

impl Transport for HidTransport {
    fn send(&mut self, command: u8, request: &[u8]) -> Result<Vec<u8>> {
        let mut payload = Vec::with_capacity(request.len() + 1);
        payload.push(command);
        payload.extend_from_slice(request);
        let packets = hid::fragment(self.cid, hid::CMD_CBOR, &payload)?;
        for packet in packets {
            self.write_packet(&packet)?;
        }
        let (_, cmd, response) = self.read_message(self.cid)?;
        if cmd != hid::CMD_CBOR {
            return Err(CtapError::Transport(format!(
                "HID 响应命令错误: 0x{cmd:02X}"
            )));
        }
        Ok(response)
    }

    fn descriptor(&self) -> Option<DeviceDescriptor> {
        Some(self.descriptor.clone())
    }
}
