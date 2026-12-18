//! `core-flash`：Flash 文件系统、phy marker、EF_PIN/KEY_DEV、容器解析。
//!
//! 提供只读解析能力，不接触真实设备、不写入备份。

pub mod constants;
pub mod credential;
pub mod ef;
pub mod fs;
pub mod kdev;
pub mod oath;
pub mod phymarker;
pub mod testing;
