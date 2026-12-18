//! `app-gui`：PicoKey 原生桌面 GUI。
//!
//! T4 提供 eframe 框架、主题、仪表盘、统一组件与路由骨架；
//! T5 在 `workspaces/` 中通过 core trait/fake 注入接入全部设备工作区，
//! 并把状态机/命令分发（[`state`]）与 UI 解耦，便于 headless 测试。

pub mod app;
pub mod clock;
pub mod dashboard;
pub mod notifications;
pub mod security;
pub mod state;
pub mod theme;
pub mod widgets;
pub mod workspaces;
