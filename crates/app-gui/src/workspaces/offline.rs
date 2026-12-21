//! 离线工具 / 安全审计工作区：结构查看、凭据提取、跨设备迁移与 PIN 审计。
//!
//! 所有解析/提取/审计都直接调用 core-backup 的纯函数；PIN 只走隐藏输入，
//! 审计结果默认掩码显示，且绝不写入状态文本或日志。
//! PIN 审计需要强警告 + 强确认（文本 `AUDIT`），并在后台线程中运行。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use core_backup::audit::{audit_pin_with_progress, AuditOptions};
use core_backup::extract::{extract_credentials, structure_summary, ExtractedBundle};
use core_backup::import::{
    import_credentials, write_patched_outputs, ImportOnly, ImportOptions, SourceBundle,
};
use core_backup::json_schema::{ExtractDocument, StructureDocument};
use core_backup::secure_io::{self, SecretString};
use zeroize::Zeroizing;

use crate::icons::IconKind;
use crate::state::{ConfirmGate, ConfirmKind, Confirmed, SecretInput, Task, TaskUpdate};
use crate::widgets::{BadgeTone, ProgressState};

/// 结构摘要的 UI 视图（不含任何密钥材料）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StructureView {
    pub uid: Option<String>,
    pub serial_hash: Option<String>,
    pub pin_present: bool,
    pub pin_length: Option<usize>,
    pub pin_retries: Option<u32>,
    pub pin_locked: Option<bool>,
    pub keydev_format: Option<String>,
    pub record_count: usize,
    pub chain_errors: Vec<(String, String)>,
    pub warnings: Vec<String>,
    pub resident_slots: usize,
    pub oath_containers: usize,
    pub flash_size: usize,
}

impl StructureView {
    pub fn from_document(document: &StructureDocument) -> Self {
        Self {
            uid: document.device.serial_uid.clone(),
            serial_hash: document.device.serial_hash.clone(),
            pin_present: document.pin.present,
            pin_length: document.pin.length,
            pin_retries: document.pin.retries,
            pin_locked: document.pin.power_cycle_locked,
            keydev_format: document.keydev.format.clone(),
            record_count: document.flash.record_count,
            chain_errors: document
                .flash
                .chain_errors
                .iter()
                .map(|(region, error)| (region.clone(), error.clone()))
                .collect(),
            warnings: document.warnings.clone(),
            resident_slots: document.resident_containers.len(),
            oath_containers: document.oath.container_markers,
            flash_size: document.flash.size,
        }
    }

    pub fn rows(&self) -> Vec<(String, String)> {
        vec![
            (
                "设备 UID".to_owned(),
                self.uid.clone().unwrap_or_else(|| "-".into()),
            ),
            (
                "serial_hash".to_owned(),
                self.serial_hash.clone().unwrap_or_else(|| "-".into()),
            ),
            (
                "EF_PIN".to_owned(),
                if self.pin_present {
                    format!(
                        "存在，长度 {}，剩余 {}{}",
                        self.pin_length
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "?".into()),
                        self.pin_retries
                            .map(|n| n.to_string())
                            .unwrap_or_else(|| "?".into()),
                        if self.pin_locked == Some(true) {
                            "（已锁定）"
                        } else {
                            ""
                        }
                    )
                } else {
                    "缺失".to_owned()
                },
            ),
            (
                "EF_KEY_DEV".to_owned(),
                self.keydev_format.clone().unwrap_or_else(|| "缺失".into()),
            ),
            ("Flash 记录".to_owned(), self.record_count.to_string()),
            ("Flash 大小".to_owned(), self.flash_size.to_string()),
            ("resident 容器".to_owned(), self.resident_slots.to_string()),
            ("OATH 容器".to_owned(), self.oath_containers.to_string()),
            (
                "链表错误".to_owned(),
                if self.chain_errors.is_empty() {
                    "无".to_owned()
                } else {
                    self.chain_errors
                        .iter()
                        .map(|(region, error)| format!("{region}: {error}"))
                        .collect::<Vec<_>>()
                        .join("; ")
                },
            ),
        ]
    }
}

/// 提取结果的 UI 视图：只保留可公开的元数据，**不含 secret/私钥/hmac-secret**。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtractView {
    pub resident: Vec<String>,
    pub oath: Vec<String>,
    pub warnings: Vec<String>,
}

impl ExtractView {
    pub fn from_bundle(bundle: &ExtractedBundle) -> Self {
        let resident = bundle
            .resident()
            .iter()
            .map(|credential| {
                format!(
                    "#{} {} / {} / {} / {}",
                    credential.slot,
                    credential.rp_id,
                    credential.user_name,
                    credential.alg_name.as_deref().unwrap_or("-"),
                    short_hex(&credential.credential_id_hex)
                )
            })
            .collect();
        let oath = bundle
            .oath()
            .iter()
            .map(|account| {
                format!(
                    "{} / {} / {} / {} 位",
                    account.name, account.account_type, account.algorithm, account.digits
                )
            })
            .collect();
        Self {
            resident,
            oath,
            warnings: bundle.document.warnings.clone(),
        }
    }
}

fn short_hex(text: &str) -> String {
    if text.len() <= 16 {
        text.to_owned()
    } else {
        format!("{}…", &text[..16])
    }
}

/// 审计结果视图：找到的 PIN 用 [`SecretInput`] 保存，默认掩码。
#[derive(Debug)]
pub struct AuditOutcome {
    pub found: Option<SecretInput>,
    pub tried: u64,
    pub elapsed_ms: u128,
}

/// 离线工作区状态机。
#[derive(Debug)]
pub struct OfflineWorkspace {
    pub backup_path: String,
    pub uid_override: String,
    pub pin: SecretInput,
    pub source_json_path: String,
    pub target_backup_path: String,
    pub target_pin: SecretInput,
    pub oath_access_code: SecretInput,
    pub migration_output_dir: String,
    pub structure: Option<StructureView>,
    pub extracted: Option<ExtractView>,
    pub audit_start: String,
    pub audit_end: String,
    pub audit_threads: usize,
    pub audit_progress: Arc<AtomicU64>,
    pub audit_total: Option<u64>,
    pub audit: Option<AuditOutcome>,
    pub audit_visible: bool,
    pub progress: Option<ProgressState>,
    pub confirm: ConfirmGate,
    pub task: Option<Task<AuditOutcome>>,
    pub status: String,
}

impl Default for OfflineWorkspace {
    fn default() -> Self {
        Self {
            backup_path: String::new(),
            uid_override: String::new(),
            pin: SecretInput::default(),
            source_json_path: String::new(),
            target_backup_path: String::new(),
            target_pin: SecretInput::default(),
            oath_access_code: SecretInput::default(),
            migration_output_dir: String::new(),
            structure: None,
            extracted: None,
            audit_start: String::new(),
            audit_end: String::new(),
            audit_threads: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
            audit_progress: Arc::new(AtomicU64::new(0)),
            audit_total: None,
            audit: None,
            audit_visible: false,
            progress: None,
            confirm: ConfirmGate::default(),
            task: None,
            status: String::new(),
        }
    }
}

impl OfflineWorkspace {
    /// 解析可选的 UID 覆盖（16 位十六进制）。
    pub fn parse_uid(&self) -> Result<Option<[u8; 8]>, String> {
        let text = self.uid_override.trim();
        if text.is_empty() {
            return Ok(None);
        }
        let raw = hex::decode(text).map_err(|_| "UID 必须是十六进制".to_owned())?;
        if raw.len() != 8 {
            return Err("UID 必须是 8 字节（16 位十六进制）".to_owned());
        }
        let mut uid = [0u8; 8];
        uid.copy_from_slice(&raw);
        Ok(Some(uid))
    }

    /// 读取备份文件（输入允许任意普通文件；输出由 core 保证 0600）。
    pub fn read_backup(&self) -> Result<Vec<u8>, String> {
        let path = self.backup_path.trim();
        if path.is_empty() {
            return Err("请填写备份文件路径".to_owned());
        }
        secure_io::read_file(Path::new(path)).map_err(|e| e.to_string())
    }

    /// 结构摘要：无需 PIN。
    pub fn load_structure_bytes(&mut self, data: &[u8]) -> Result<(), String> {
        let uid = self.parse_uid()?;
        let document = structure_summary(data, uid).map_err(|e| e.to_string())?;
        self.structure = Some(StructureView::from_document(&document));
        self.status = "结构摘要已加载（只读，无需 PIN）".to_owned();
        Ok(())
    }

    pub fn load_structure(&mut self) -> Result<(), String> {
        let data = self.read_backup()?;
        self.load_structure_bytes(&data)
    }

    /// PIN 校验后提取 resident/OATH 元数据（结果视图不含 secret）。
    pub fn extract_bytes(&mut self, data: &[u8]) -> Result<(), String> {
        if self.pin.is_empty() {
            return Err("请输入备份对应设备的 PIN".to_owned());
        }
        let uid = self.parse_uid()?;
        let bundle = extract_credentials(data, self.pin.value().as_bytes(), uid)
            .map_err(|e| e.to_string())?;
        self.extracted = Some(ExtractView::from_bundle(&bundle));
        self.status = "提取完成：仅显示元数据，secret/私钥未写入界面或日志".to_owned();
        Ok(())
    }

    pub fn extract(&mut self) -> Result<(), String> {
        let data = self.read_backup()?;
        self.extract_bytes(&data)
    }

    /// 解析审计区间与线程数。
    pub fn audit_options(&self) -> Result<AuditOptions, String> {
        let start = if self.audit_start.trim().is_empty() {
            0
        } else {
            self.audit_start
                .trim()
                .parse::<u64>()
                .map_err(|_| "审计起点必须是十进制整数".to_owned())?
        };
        let end = if self.audit_end.trim().is_empty() {
            None
        } else {
            Some(
                self.audit_end
                    .trim()
                    .parse::<u64>()
                    .map_err(|_| "审计终点必须是十进制整数".to_owned())?,
            )
        };
        if self.audit_threads == 0 {
            return Err("线程数至少为 1".to_owned());
        }
        Ok(AuditOptions {
            threads: self.audit_threads,
            start,
            end,
        })
    }

    /// 发起 PIN 审计的强警告 + 强确认。
    pub fn request_audit(&mut self) {
        self.confirm.request(ConfirmKind::OfflineAudit);
        self.status = ConfirmKind::OfflineAudit.warning().to_owned();
    }

    /// 校验确认文本并同步启动（测试/无 UI）。
    pub fn start_audit_inline(&mut self, data: Vec<u8>) -> Result<(), String> {
        let confirmed = self.confirm.try_confirm().map_err(|e| e.to_string())?;
        self.handle_confirmed_audit_inline(data, confirmed)
    }

    pub fn handle_confirmed_audit(
        &mut self,
        data: Vec<u8>,
        confirmed: Confirmed,
    ) -> Result<(), String> {
        self.launch_audit(data, confirmed, true)
    }

    pub fn handle_confirmed_audit_inline(
        &mut self,
        data: Vec<u8>,
        confirmed: Confirmed,
    ) -> Result<(), String> {
        self.launch_audit(data, confirmed, false)
    }

    fn launch_audit(
        &mut self,
        data: Vec<u8>,
        confirmed: Confirmed,
        threaded: bool,
    ) -> Result<(), String> {
        if confirmed.kind != ConfirmKind::OfflineAudit {
            return Err("确认动作与审计不匹配".to_owned());
        }
        let options = self.audit_options()?;
        self.audit_progress.store(0, Ordering::Relaxed);
        self.audit_total = options.end.map(|end| end.saturating_sub(options.start) + 1);
        self.audit = None;
        self.progress = Some(ProgressState::indeterminate("枚举 PIN 空间…"));
        self.status = "审计进行中（后台线程，不会写回备份）".to_owned();

        let progress = Arc::clone(&self.audit_progress);
        let job = move |emit: &mut dyn FnMut(TaskUpdate<AuditOutcome>)| {
            emit(TaskUpdate::Progress {
                label: "枚举 PIN 空间…".to_owned(),
                fraction: None,
            });
            let callback = move |tried: u64| {
                progress.store(tried, Ordering::Relaxed);
            };
            match audit_pin_with_progress(&data, &options, Some(&callback)) {
                Ok(result) => emit(TaskUpdate::Done(AuditOutcome {
                    found: result.found.map(SecretInput::new),
                    tried: result.tried,
                    elapsed_ms: result.elapsed.as_millis(),
                })),
                Err(error) => emit(TaskUpdate::Failed(error.to_string())),
            }
        };
        self.task = Some(if threaded {
            Task::spawn(job)
        } else {
            Task::run_inline(job)
        });
        Ok(())
    }

    /// 非阻塞消费审计进度与结果。
    pub fn poll(&mut self) {
        // 只有任务仍在运行时才根据共享计数器更新进度，避免结束后又出现 100% 进度条。
        if self.task.is_some() {
            let tried = self.audit_progress.load(Ordering::Relaxed);
            if let Some(total) = self.audit_total {
                if total > 0 {
                    self.progress = Some(ProgressState::determinate(
                        format!("枚举 PIN 空间… 已尝试 {tried}"),
                        (tried as f32 / total as f32).clamp(0.0, 1.0),
                    ));
                }
            } else if self.progress.is_some() {
                self.progress = Some(ProgressState::indeterminate(format!(
                    "枚举 PIN 空间… 已尝试 {tried}"
                )));
            }
        }

        let Some(task) = self.task.as_mut() else {
            return;
        };
        let updates = task.poll();
        let finished = task.is_finished();
        for update in updates {
            match update {
                TaskUpdate::Progress { .. } => {}
                TaskUpdate::Message { .. } => {}
                TaskUpdate::Done(outcome) => {
                    self.status = format!(
                        "审计完成：尝试 {} 次，用时 {} ms，{}（PIN 不写入日志）",
                        outcome.tried,
                        outcome.elapsed_ms,
                        if outcome.found.is_some() {
                            "已找到候选 PIN"
                        } else {
                            "未找到"
                        }
                    );
                    self.audit = Some(outcome);
                    self.audit_visible = false;
                    self.progress = None;
                    self.audit_total = None;
                }
                TaskUpdate::Failed(error) => {
                    self.status = format!("审计失败：{error}");
                    self.progress = None;
                    self.audit_total = None;
                }
            }
        }
        if finished {
            self.task = None;
        }
    }

    pub fn is_busy(&self) -> bool {
        self.task
            .as_ref()
            .map(|t| !t.is_finished())
            .unwrap_or(false)
    }

    /// 审计结果展示：默认掩码，只有显式切换后才显示明文。
    ///
    /// 返回值用 [`Zeroizing`] 持有，避免明文 PIN 以普通 `String` 在内存中滞留。
    pub fn audit_found_display(&self) -> Option<Zeroizing<String>> {
        let found = self.audit.as_ref()?.found.as_ref()?;
        Some(Zeroizing::new(if self.audit_visible {
            found.value().to_owned()
        } else {
            found.masked()
        }))
    }

    /// 跨设备迁移：源 JSON + 目标备份 + 目标 PIN → patched.bin/.uf2。
    ///
    /// 绝不写回设备；输出由 core 保证 0600 且拒绝符号链接。
    pub fn migrate(&mut self) -> Result<(), String> {
        let source_path = self.source_json_path.trim();
        if source_path.is_empty() {
            return Err("请填写源提取 JSON 路径".to_owned());
        }
        let target_path = self.target_backup_path.trim();
        if target_path.is_empty() {
            return Err("请填写目标备份路径".to_owned());
        }
        if self.target_pin.is_empty() {
            return Err("请输入目标设备 PIN".to_owned());
        }
        let document = ExtractDocument::read(Path::new(source_path)).map_err(|e| e.to_string())?;
        let source = SourceBundle::from_json(&document).map_err(|e| e.to_string())?;
        let target = secure_io::read_file(Path::new(target_path)).map_err(|e| e.to_string())?;
        let options = ImportOptions {
            only: ImportOnly::All,
            oath_access_code: if self.oath_access_code.is_empty() {
                None
            } else {
                Some(SecretString::new(self.oath_access_code.value()))
            },
        };
        let outcome = import_credentials(
            &source,
            &target,
            self.target_pin.value().as_bytes(),
            &options,
        )
        .map_err(|e| e.to_string())?;

        let output_dir = if self.migration_output_dir.trim().is_empty() {
            Path::new(target_path)
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        } else {
            PathBuf::from(self.migration_output_dir.trim())
        };
        std::fs::create_dir_all(&output_dir).map_err(|e| e.to_string())?;
        let bin = output_dir.join("patched.bin");
        let uf2 = output_dir.join("patched.uf2");
        write_patched_outputs(&outcome, &bin, Some(&uf2)).map_err(|e| e.to_string())?;
        self.target_pin.clear();
        self.oath_access_code.clear();
        self.status = format!(
            "迁移完成：resident {} 个，OATH 导入 {} 个（跳过 {} 个）；已写出 {} 与 {}，未写回设备",
            outcome.resident.len(),
            outcome.oath_imported.len(),
            outcome.oath_skipped.len(),
            bin.display(),
            uf2.display()
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------

pub fn ui(state: &mut OfflineWorkspace, ui: &mut egui::Ui) {
    use crate::widgets;

    state.poll();

    // 共享输入：所有离线操作都围绕同一个备份文件。
    widgets::toolbar(ui, |ui| {
        ui.label("备份文件");
        ui.add(
            egui::TextEdit::singleline(&mut state.backup_path)
                .hint_text("/path/to/backup.bin")
                .desired_width(320.0),
        );
        ui.label("UID 覆盖");
        ui.add(
            egui::TextEdit::singleline(&mut state.uid_override)
                .hint_text("可选，16 位 hex")
                .desired_width(140.0),
        );
    });
    ui.add_space(8.0);

    // 1. 结构查看。
    widgets::card_icon(
        ui,
        "offline-structure",
        IconKind::Search,
        "结构查看",
        |ui| {
            ui.horizontal(|ui| {
                if ui.button("读取结构").clicked() {
                    if let Err(error) = state.load_structure() {
                        state.status = error;
                    }
                }
                ui.label(egui::RichText::new("只读，无需 PIN。").weak());
            });
            match &state.structure {
                Some(structure) => {
                    widgets::kv_grid(ui, "offline-structure-grid", &structure.rows());
                    let t = widgets::current_tokens(ui);
                    for warning in &structure.warnings {
                        ui.horizontal(|ui| {
                            crate::icons::icon(ui, IconKind::Warning, 14.0, t.warning);
                            ui.colored_label(t.warning, warning);
                        });
                    }
                }
                None => {
                    widgets::empty_state(ui, "🧱", "尚未读取结构摘要");
                }
            }
        },
    );

    ui.add_space(8.0);

    // 2. PIN 校验与提取（只显示元数据）。
    widgets::card_icon(
        ui,
        "offline-extract",
        IconKind::Lock,
        "PIN 校验与提取",
        |ui| {
            super::secret_field(ui, "PIN", &mut state.pin, "备份对应设备的 PIN");
            ui.horizontal(|ui| {
                if ui.button("提取凭据元数据").clicked() {
                    if let Err(error) = state.extract() {
                        state.status = error;
                    }
                }
                ui.label(
                    egui::RichText::new("只显示元数据；secret/私钥不会进入界面或日志。").weak(),
                );
            });
            if let Some(extracted) = &state.extracted {
                ui.add_space(4.0);
                widgets::badge_dot(
                    ui,
                    &format!("resident：{} 个", extracted.resident.len()),
                    BadgeTone::Info,
                );
                for row in &extracted.resident {
                    ui.label(format!("  {row}"));
                }
                widgets::badge_dot(
                    ui,
                    &format!("OATH：{} 个", extracted.oath.len()),
                    BadgeTone::Neutral,
                );
                for row in &extracted.oath {
                    ui.label(format!("  {row}"));
                }
                let t = widgets::current_tokens(ui);
                for warning in &extracted.warnings {
                    ui.horizontal(|ui| {
                        crate::icons::icon(ui, IconKind::Warning, 14.0, t.warning);
                        ui.colored_label(t.warning, warning);
                    });
                }
            }
        },
    );

    ui.add_space(8.0);

    // 3. 跨设备迁移（离线，不写回设备）。
    widgets::card_icon(
        ui,
        "offline-migrate",
        IconKind::Export,
        "跨设备迁移（离线）",
        |ui| {
            ui.horizontal(|ui| {
                ui.label("源 JSON");
                ui.add(
                    egui::TextEdit::singleline(&mut state.source_json_path)
                        .hint_text("picokey-flash-extract/1")
                        .desired_width(260.0),
                );
                ui.label("目标备份");
                ui.add(
                    egui::TextEdit::singleline(&mut state.target_backup_path)
                        .hint_text("/path/to/target.bin")
                        .desired_width(240.0),
                );
            });
            widgets::danger_card(
                ui,
                "offline-migrate-warning",
                "敏感输出：不会写回设备",
                |ui| {
                    ui.label(
                        "迁移会写出包含凭据的 patched.bin / patched.uf2（权限 0600）；\
                     请妥善保管输出文件，不要上传或分享。",
                    );
                },
            );
            ui.horizontal(|ui| {
                super::secret_field(ui, "目标 PIN", &mut state.target_pin, "目标设备 PIN");
                super::secret_field(ui, "OATH access code", &mut state.oath_access_code, "可选");
                ui.label("输出目录");
                ui.add(
                    egui::TextEdit::singleline(&mut state.migration_output_dir)
                        .hint_text("默认=目标备份目录")
                        .desired_width(200.0),
                );
                if ui.button("生成 patched 备份").clicked() {
                    if let Err(error) = state.migrate() {
                        state.status = error;
                    }
                }
            });
        },
    );

    ui.add_space(8.0);

    // 4. PIN 审计：危险操作，统一用危险区样式。
    widgets::danger_card(
        ui,
        "offline-audit",
        "PIN 审计（仅限自有备份）",
        |ui| {
            ui.label(ConfirmKind::OfflineAudit.warning());
            if state.progress.is_some() {
                widgets::badge_dot(ui, "审计进行中", BadgeTone::Warning);
            } else if state.audit.is_some() {
                widgets::badge_dot(ui, "审计完成", BadgeTone::Success);
            }
            ui.horizontal(|ui| {
                ui.label("起点");
                ui.add(egui::TextEdit::singleline(&mut state.audit_start).desired_width(110.0));
                ui.label("终点");
                ui.add(egui::TextEdit::singleline(&mut state.audit_end).desired_width(110.0));
                ui.label("线程");
                ui.add(egui::DragValue::new(&mut state.audit_threads).range(1..=256));
                if ui
                    .add_enabled(!state.is_busy(), egui::Button::new("开始审计…"))
                    .clicked()
                {
                    state.request_audit();
                }
                if state.is_busy() {
                    ui.spinner();
                }
            });
            if let Some(progress) = &state.progress {
                widgets::progress_bar(ui, progress);
            }
            if let Some(display) = state.audit_found_display() {
                ui.horizontal(|ui| {
                    widgets::badge_dot(ui, "已找到候选", BadgeTone::Warning);
                    ui.label("候选 PIN：");
                    ui.label(egui::RichText::new(display.as_str()).monospace());
                    if ui
                        .button(if state.audit_visible {
                            "隐藏"
                        } else {
                            "显示"
                        })
                        .clicked()
                    {
                        state.audit_visible = !state.audit_visible;
                    }
                });
            } else if let Some(audit) = &state.audit {
                ui.label(format!(
                    "未找到候选 PIN（尝试 {} 次，用时 {} ms）",
                    audit.tried, audit.elapsed_ms
                ));
            }
        },
    );

    if !state.status.is_empty() {
        ui.add_space(6.0);
        ui.label(&state.status);
    }

    if let Some(confirmed) = super::confirm_modal(ui.ctx(), &mut state.confirm) {
        match state.read_backup() {
            Ok(data) => {
                if let Err(error) = state.handle_confirmed_audit(data, confirmed) {
                    state.status = error;
                }
            }
            Err(error) => state.status = error,
        }
    }
}
