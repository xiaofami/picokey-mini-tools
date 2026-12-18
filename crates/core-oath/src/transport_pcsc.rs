//! 真实 CCID/PCSC 后端（feature `device-pcsc`）。
//!
//! 需要系统 libpcsclite 头文件与运行中的 pcscd；默认构建不编译本模块。

use std::ffi::CString;

use pcsc::{Context, Protocols, Scope, ShareMode};

use crate::card::{ApduResponse, CcidCard};
use crate::{OathError, Result};

/// 通过 PC/SC 读卡器访问 OATH applet。
pub struct PcscCard {
    card: pcsc::Card,
    reader: String,
}

impl std::fmt::Debug for PcscCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PcscCard")
            .field("reader", &self.reader)
            .finish()
    }
}

impl PcscCard {
    /// 打开读卡器：`reader_query` 为名称子串；默认优先包含 “pico” 的读卡器。
    pub fn open(reader_query: Option<&str>) -> Result<Self> {
        let ctx = Context::establish(Scope::User).map_err(|e| {
            OathError::Transport(format!("无法连接 PC/SC 服务（pcscd 是否运行？）: {e}"))
        })?;
        let mut buf = [0u8; 2048];
        let readers: Vec<String> = ctx
            .list_readers(&mut buf)
            .map_err(|e| OathError::Transport(format!("无法枚举读卡器: {e}")))?
            .map(|r| r.to_string_lossy().into_owned())
            .collect();
        if readers.is_empty() {
            return Err(OathError::Transport(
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
                    OathError::Transport(format!("未找到名称包含 {query:?} 的读卡器"))
                })?,
            None => readers
                .iter()
                .find(|r| r.to_lowercase().contains("pico"))
                .cloned()
                .unwrap_or_else(|| readers[0].clone()),
        };
        let reader_c = CString::new(chosen.as_str())
            .map_err(|_| OathError::Transport("读卡器名称包含非法字符".into()))?;
        let card = ctx
            .connect(&reader_c, ShareMode::Shared, Protocols::ANY)
            .map_err(|e| OathError::Transport(format!("无法连接读卡器 {chosen}: {e}")))?;
        Ok(Self {
            card,
            reader: chosen,
        })
    }

    pub fn reader_name(&self) -> &str {
        &self.reader
    }
}

impl CcidCard for PcscCard {
    fn transmit(&mut self, apdu: &[u8]) -> Result<ApduResponse> {
        let mut recv = [0u8; 260];
        let response = self
            .card
            .transmit(apdu, &mut recv)
            .map_err(|e| OathError::Transport(format!("APDU 发送失败: {e}")))?;
        if response.len() < 2 {
            return Err(OathError::Format("APDU 响应长度不足".into()));
        }
        let sw = u16::from_be_bytes([response[response.len() - 2], response[response.len() - 1]]);
        Ok(ApduResponse::new(
            response[..response.len() - 2].to_vec(),
            sw,
        ))
    }

    fn reader_name(&self) -> Option<&str> {
        Some(&self.reader)
    }
}
