//! 自绘线性矢量图标（Lucide/Feather 风格）。
//!
//! 全部图标用 egui [`Painter`] 的基本图元绘制：纯 Rust、无新依赖、随尺寸缩放，
//! 颜色由调用方传入（选中态用强调色、普通态用次要文字色）。
//!
//! 每个图标都在 24×24 的逻辑网格上设计（安全区 2..22），再按目标矩形等比映射；
//! 线宽按目标尺寸分档（14→1.0、16→1.25、20→1.5、24→1.75，更大尺寸按比例），
//! 端点与拐角用实心小圆补成圆头，保证 16/20/24 三种尺寸视觉重量一致。

use egui::{
    Color32, CornerRadius, Painter, Pos2, Rect, Response, Sense, Shape, Stroke, StrokeKind, Ui,
};

/// 常用图标尺寸（逻辑像素），对应设计规格第 4 节。
pub const ICON_NAV: f32 = 16.0;
/// 行内图标（表格、按钮内）。
pub const ICON_INLINE: f32 = 14.0;
/// 页面标题、指标卡图标。
pub const ICON_TITLE: f32 = 20.0;
/// 图标按钮内图标。
pub const ICON_BUTTON: f32 = 14.0;
/// 空状态图标。
pub const ICON_EMPTY: f32 = 32.0;

/// 图标种类。顺序稳定，[`IconKind::all`] 按此顺序返回全部图标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IconKind {
    Dashboard,
    Device,
    Shield,
    Passkey,
    Oath,
    Led,
    Backup,
    Offline,
    Log,
    Help,
    Refresh,
    Sun,
    Moon,
    Copy,
    Check,
    Warning,
    Danger,
    ChevronDown,
    ChevronRight,
    Usb,
    Lock,
    Pin,
    Export,
    Search,
    Trash,
    Plus,
    ChevronUp,
    ChevronLeft,
    Settings,
    Info,
    Eye,
    EyeOff,
    Filter,
    Sort,
    Upload,
    Download,
    CheckCircle,
    WarningCircle,
}

/// 全部图标（与 [`IconKind`] 变体一一对应）。
static ALL_ICONS: [IconKind; 38] = [
    IconKind::Dashboard,
    IconKind::Device,
    IconKind::Shield,
    IconKind::Passkey,
    IconKind::Oath,
    IconKind::Led,
    IconKind::Backup,
    IconKind::Offline,
    IconKind::Log,
    IconKind::Help,
    IconKind::Refresh,
    IconKind::Sun,
    IconKind::Moon,
    IconKind::Copy,
    IconKind::Check,
    IconKind::Warning,
    IconKind::Danger,
    IconKind::ChevronDown,
    IconKind::ChevronRight,
    IconKind::Usb,
    IconKind::Lock,
    IconKind::Pin,
    IconKind::Export,
    IconKind::Search,
    IconKind::Trash,
    IconKind::Plus,
    IconKind::ChevronUp,
    IconKind::ChevronLeft,
    IconKind::Settings,
    IconKind::Info,
    IconKind::Eye,
    IconKind::EyeOff,
    IconKind::Filter,
    IconKind::Sort,
    IconKind::Upload,
    IconKind::Download,
    IconKind::CheckCircle,
    IconKind::WarningCircle,
];

impl IconKind {
    /// 全部图标（顺序稳定，便于遍历、测试与图标预览）。
    pub fn all() -> &'static [IconKind] {
        &ALL_ICONS
    }

    /// 中文名称（唯一，可直接用于提示与测试）。
    pub fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "仪表盘",
            Self::Device => "设备",
            Self::Shield => "安全",
            Self::Passkey => "Passkey",
            Self::Oath => "OATH",
            Self::Led => "LED",
            Self::Backup => "备份",
            Self::Offline => "离线工具",
            Self::Log => "日志",
            Self::Help => "帮助",
            Self::Refresh => "刷新",
            Self::Sun => "浅色主题",
            Self::Moon => "深色主题",
            Self::Copy => "复制",
            Self::Check => "完成",
            Self::Warning => "警告",
            Self::Danger => "危险",
            Self::ChevronDown => "展开",
            Self::ChevronRight => "前往",
            Self::Usb => "USB",
            Self::Lock => "锁",
            Self::Pin => "固定",
            Self::Export => "导出",
            Self::Search => "搜索",
            Self::Trash => "删除",
            Self::Plus => "新建",
            Self::ChevronUp => "收起",
            Self::ChevronLeft => "返回",
            Self::Settings => "设置",
            Self::Info => "信息",
            Self::Eye => "显示",
            Self::EyeOff => "隐藏",
            Self::Filter => "过滤",
            Self::Sort => "排序",
            Self::Upload => "上传",
            Self::Download => "下载",
            Self::CheckCircle => "成功",
            Self::WarningCircle => "错误",
        }
    }
}

/// 逻辑网格边长。
const GRID: f32 = 24.0;
/// 24×24 网格下的基准线宽。
const STROKE_GRID: f32 = 1.75;

/// 按目标尺寸计算线宽（逻辑像素，按 0.25 分档，最小 1.0）。
///
/// 基准公式 `1.75 × size / 24` 再就近取 0.25 档：
/// 14→1.0、16→1.25、20→1.5、24→1.75、32→2.25。
fn line_width(size: f32) -> f32 {
    let raw = (STROKE_GRID * size / GRID).max(1.0);
    (raw * 4.0).round() / 4.0
}

/// 在给定矩形中绘制图标（不分配 UI 空间），供自定义控件复用。
pub fn paint_icon(painter: &Painter, rect: Rect, kind: IconKind, color: Color32) {
    let pen = Pen::new(painter, rect, color);
    draw(&pen, kind);
}

/// 分配一个 `size × size` 的区域并绘制图标；返回该区域的响应。
pub fn icon(ui: &mut Ui, kind: IconKind, size: f32, color: Color32) -> Response {
    let response = ui.allocate_response(egui::vec2(size, size), Sense::hover());
    paint_icon(ui.painter(), response.rect, kind, color);
    response
}

// ---------------------------------------------------------------------------
// 绘制辅助
// ---------------------------------------------------------------------------

/// 把 24×24 逻辑坐标映射到目标矩形的小画笔。
struct Pen<'a> {
    painter: &'a Painter,
    rect: Rect,
    scale: f32,
    color: Color32,
    width: f32,
}

impl<'a> Pen<'a> {
    fn new(painter: &'a Painter, rect: Rect, color: Color32) -> Self {
        let size = rect.width().min(rect.height());
        Self {
            painter,
            rect,
            scale: size / GRID,
            color,
            width: line_width(size),
        }
    }

    /// 逻辑坐标 → 屏幕坐标。
    fn point(&self, x: f32, y: f32) -> Pos2 {
        self.rect.min + egui::vec2(x, y) * self.scale
    }

    fn stroke(&self) -> Stroke {
        Stroke::new(self.width, self.color)
    }

    fn path_stroke(&self) -> egui::epaint::PathStroke {
        egui::epaint::PathStroke::new(self.width, self.color)
    }

    /// 圆头端点/圆角拐角：在点上补一个半径等于半线宽的实心圆。
    fn cap(&self, p: Pos2) {
        self.painter.circle_filled(p, self.width / 2.0, self.color);
    }

    fn line(&self, a: (f32, f32), b: (f32, f32)) {
        let a = self.point(a.0, a.1);
        let b = self.point(b.0, b.1);
        self.painter.line_segment([a, b], self.stroke());
        self.cap(a);
        self.cap(b);
    }

    fn polyline(&self, points: &[(f32, f32)]) {
        if points.len() < 2 {
            return;
        }
        let points: Vec<Pos2> = points.iter().map(|&(x, y)| self.point(x, y)).collect();
        self.painter
            .add(Shape::line(points.clone(), self.path_stroke()));
        for p in points {
            self.cap(p);
        }
    }

    fn closed(&self, points: &[(f32, f32)]) {
        if points.len() < 2 {
            return;
        }
        let points: Vec<Pos2> = points.iter().map(|&(x, y)| self.point(x, y)).collect();
        self.painter
            .add(Shape::closed_line(points.clone(), self.path_stroke()));
        for p in points {
            self.cap(p);
        }
    }

    fn circle(&self, cx: f32, cy: f32, r: f32) {
        self.painter
            .circle_stroke(self.point(cx, cy), r * self.scale, self.stroke());
    }

    fn disc(&self, cx: f32, cy: f32, r: f32) {
        self.painter
            .circle_filled(self.point(cx, cy), r * self.scale, self.color);
    }

    fn rect(&self, x0: f32, y0: f32, x1: f32, y1: f32, radius: u8) {
        let rect = Rect::from_min_max(self.point(x0, y0), self.point(x1, y1));
        let radius = (f32::from(radius) * self.scale).round().clamp(0.0, 255.0) as u8;
        self.painter.rect_stroke(
            rect,
            CornerRadius::same(radius),
            self.stroke(),
            StrokeKind::Middle,
        );
    }

    /// 圆弧采样点（角度制，屏幕坐标：0° 向右、90° 向下）。
    fn arc_points(&self, cx: f32, cy: f32, r: f32, start: f32, end: f32) -> Vec<(f32, f32)> {
        let sweep = end - start;
        let steps = ((sweep.abs() / 12.0).ceil() as usize).max(2);
        (0..=steps)
            .map(|i| {
                let angle = (start + sweep * i as f32 / steps as f32).to_radians();
                (cx + r * angle.cos(), cy + r * angle.sin())
            })
            .collect()
    }

    fn arc(&self, cx: f32, cy: f32, r: f32, start: f32, end: f32) {
        self.polyline(&self.arc_points(cx, cy, r, start, end));
    }

    /// 以 `tip` 为尖端、`dir` 为指向画一个箭头（两条回折线）。
    fn arrow_head(&self, tip: (f32, f32), dir: (f32, f32), len: f32, spread: f32) {
        let norm = (dir.0 * dir.0 + dir.1 * dir.1).sqrt().max(f32::EPSILON);
        let (dx, dy) = (dir.0 / norm, dir.1 / norm);
        let (px, py) = (-dy, dx);
        let base = (tip.0 - dx * len, tip.1 - dy * len);
        self.line(tip, (base.0 + px * spread, base.1 + py * spread));
        self.line(tip, (base.0 - px * spread, base.1 - py * spread));
    }
}

// ---------------------------------------------------------------------------
// 复用的图标几何
// ---------------------------------------------------------------------------

/// 下载/导入：向下箭头入托盘。
fn draw_download(pen: &Pen<'_>) {
    pen.line((12.0, 3.0), (12.0, 13.5));
    pen.polyline(&[(7.5, 9.0), (12.0, 13.5), (16.5, 9.0)]);
    pen.polyline(&[(4.5, 16.5), (4.5, 20.5), (19.5, 20.5), (19.5, 16.5)]);
}

/// 上传/导出：向上箭头出托盘。
fn draw_upload(pen: &Pen<'_>) {
    pen.line((12.0, 14.0), (12.0, 3.5));
    pen.polyline(&[(7.5, 8.0), (12.0, 3.5), (16.5, 8.0)]);
    pen.polyline(&[(4.5, 16.5), (4.5, 20.5), (19.5, 20.5), (19.5, 16.5)]);
}

// ---------------------------------------------------------------------------
// 图标图形
// ---------------------------------------------------------------------------

fn draw(pen: &Pen<'_>, kind: IconKind) {
    match kind {
        IconKind::Dashboard => {
            // 四宫格。
            for (x, y) in [(4.0, 4.0), (13.5, 4.0), (4.0, 13.5), (13.5, 13.5)] {
                pen.rect(x, y, x + 6.5, y + 6.5, 2);
            }
        }
        IconKind::Device => {
            // 芯片：方形本体 + 三边引脚 + 中心点。
            pen.rect(7.0, 7.0, 17.0, 17.0, 2);
            for x in [9.5, 12.0, 14.5] {
                pen.line((x, 7.0), (x, 3.5));
                pen.line((x, 17.0), (x, 20.5));
            }
            for y in [9.5, 12.0, 14.5] {
                pen.line((7.0, y), (3.5, y));
                pen.line((17.0, y), (20.5, y));
            }
            pen.disc(12.0, 12.0, 1.2);
        }
        IconKind::Shield => {
            // 盾牌 + 内部对勾。
            pen.closed(&[
                (12.0, 3.0),
                (19.0, 6.2),
                (19.0, 11.0),
                (12.0, 21.0),
                (5.0, 11.0),
                (5.0, 6.2),
            ]);
            pen.polyline(&[(8.6, 11.4), (11.0, 13.8), (15.4, 9.0)]);
        }
        IconKind::Passkey => {
            // 钥匙：环形手柄 + 斜杆 + 两个齿。
            pen.circle(8.0, 16.0, 3.6);
            pen.line((10.6, 13.4), (19.5, 4.5));
            pen.line((14.0, 10.0), (16.2, 12.2));
            pen.line((16.8, 7.2), (19.0, 9.4));
        }
        IconKind::Oath => {
            // 时钟 + 时针/分针。
            pen.circle(12.0, 12.0, 8.2);
            pen.line((12.0, 12.0), (12.0, 6.8));
            pen.line((12.0, 12.0), (16.2, 14.0));
        }
        IconKind::Led => {
            // 灯泡：玻璃圆 + 灯颈 + 两道底座。
            pen.circle(12.0, 9.0, 5.0);
            pen.line((9.4, 13.2), (9.4, 15.5));
            pen.line((14.6, 13.2), (14.6, 15.5));
            pen.line((8.9, 15.5), (15.1, 15.5));
            pen.line((10.0, 18.0), (14.0, 18.0));
            pen.line((10.8, 20.5), (13.2, 20.5));
        }
        IconKind::Backup | IconKind::Download => draw_download(pen),
        IconKind::Offline => {
            // 扳手：开口头（圆弧留缺口）+ 斜手柄。
            pen.arc(15.5, 8.5, 4.5, 30.0, 250.0);
            pen.line((12.3, 11.7), (4.0, 20.0));
        }
        IconKind::Log => {
            // 列表：圆点 + 三条长短不一的横线。
            for (y, end) in [(6.5, 20.0), (12.0, 20.0), (17.5, 16.0)] {
                pen.disc(5.0, y, 1.0);
                pen.line((8.5, y), (end, y));
            }
        }
        IconKind::Help => {
            // 圆 + 问号曲线 + 圆点。
            pen.circle(12.0, 12.0, 8.5);
            pen.polyline(&[
                (8.8, 9.2),
                (9.2, 7.4),
                (10.7, 6.2),
                (12.6, 6.1),
                (14.2, 7.1),
                (14.7, 8.7),
                (14.2, 10.2),
                (13.0, 11.4),
                (12.0, 13.6),
            ]);
            pen.disc(12.0, 16.8, 1.0);
        }
        IconKind::Refresh => {
            // 环形箭头：缺口在右上方，箭头沿切线指向缺口。
            pen.arc(12.0, 12.0, 6.8, 40.0, 320.0);
            pen.arrow_head((17.2, 7.6), (0.64, 0.77), 3.5, 2.2);
        }
        IconKind::Sun => {
            pen.circle(12.0, 12.0, 4.4);
            for i in 0..8 {
                let angle = (i as f32 * 45.0).to_radians();
                let (sin, cos) = angle.sin_cos();
                pen.line(
                    (12.0 + cos * 7.0, 12.0 + sin * 7.0),
                    (12.0 + cos * 9.4, 12.0 + sin * 9.4),
                );
            }
        }
        IconKind::Moon => {
            // 新月：外弧（大圆）+ 内弧（小圆）拼成闭合路径。
            let mut points = pen.arc_points(11.0, 12.0, 7.5, 55.0, 305.0);
            points.extend(pen.arc_points(16.5, 12.0, 6.2, 258.9, 101.1));
            pen.closed(&points);
        }
        IconKind::Copy => {
            // 双矩形。
            pen.rect(8.5, 3.5, 20.5, 15.5, 2);
            pen.rect(3.5, 8.5, 15.5, 20.5, 2);
        }
        IconKind::Check => {
            pen.polyline(&[(4.5, 12.5), (9.5, 17.5), (19.5, 6.5)]);
        }
        IconKind::Warning => {
            // 三角感叹号。
            pen.closed(&[(12.0, 3.2), (21.0, 20.0), (3.0, 20.0)]);
            pen.line((12.0, 9.0), (12.0, 14.0));
            pen.disc(12.0, 17.0, 1.0);
        }
        IconKind::Danger => {
            // 圆叉。
            pen.circle(12.0, 12.0, 8.5);
            pen.line((8.7, 8.7), (15.3, 15.3));
            pen.line((15.3, 8.7), (8.7, 15.3));
        }
        IconKind::ChevronDown => {
            pen.polyline(&[(6.0, 9.0), (12.0, 15.0), (18.0, 9.0)]);
        }
        IconKind::ChevronRight => {
            pen.polyline(&[(9.0, 6.0), (15.0, 12.0), (9.0, 18.0)]);
        }
        IconKind::Usb => {
            // USB 三叉戟：底部圆点、主干、顶部箭头、左右分支。
            pen.disc(12.0, 20.0, 1.6);
            pen.line((12.0, 20.0), (12.0, 4.0));
            pen.polyline(&[(10.4, 6.0), (12.0, 3.8), (13.6, 6.0)]);
            pen.polyline(&[(12.0, 14.0), (8.0, 10.0), (8.0, 8.0)]);
            pen.disc(8.0, 6.8, 1.3);
            pen.polyline(&[(12.0, 11.0), (16.0, 7.0), (16.0, 5.8)]);
            pen.disc(16.0, 4.6, 1.3);
        }
        IconKind::Lock => {
            // 锁体 + 半圆锁梁 + 钥匙孔。
            pen.rect(4.5, 10.5, 19.5, 20.5, 2);
            pen.arc(12.0, 10.5, 4.2, 180.0, 360.0);
            pen.disc(12.0, 15.5, 1.2);
            pen.line((12.0, 16.7), (12.0, 18.2));
        }
        IconKind::Pin => {
            // 图钉：顶帽 + 收窄的身 + 底座 + 针。
            pen.rect(7.5, 3.5, 16.5, 6.0, 2);
            pen.polyline(&[(10.0, 6.0), (8.5, 12.5)]);
            pen.polyline(&[(14.0, 6.0), (15.5, 12.5)]);
            pen.line((8.0, 12.5), (16.0, 12.5));
            pen.line((12.0, 12.5), (12.0, 20.5));
        }
        IconKind::Export | IconKind::Upload => draw_upload(pen),
        IconKind::Search => {
            pen.circle(10.5, 10.5, 6.5);
            pen.line((15.2, 15.2), (20.5, 20.5));
        }
        IconKind::Trash => {
            // 垃圾桶：盖、提手、桶身与两条内线。
            pen.line((3.5, 6.5), (20.5, 6.5));
            pen.polyline(&[(9.0, 6.5), (9.0, 3.5), (15.0, 3.5), (15.0, 6.5)]);
            pen.polyline(&[(6.0, 6.5), (7.0, 20.5), (17.0, 20.5), (18.0, 6.5)]);
            pen.line((10.0, 10.0), (10.0, 17.0));
            pen.line((14.0, 10.0), (14.0, 17.0));
        }
        IconKind::Plus => {
            pen.line((12.0, 4.0), (12.0, 20.0));
            pen.line((4.0, 12.0), (20.0, 12.0));
        }
        IconKind::ChevronUp => {
            pen.polyline(&[(6.0, 15.0), (12.0, 9.0), (18.0, 15.0)]);
        }
        IconKind::ChevronLeft => {
            pen.polyline(&[(15.0, 6.0), (9.0, 12.0), (15.0, 18.0)]);
        }
        IconKind::Settings => {
            // 齿轮：内圆 + 外圆 + 6 个齿（每齿 = 径向短杆 + 切向帽）。
            pen.circle(12.0, 12.0, 3.0);
            pen.circle(12.0, 12.0, 7.0);
            for i in 0..6 {
                let angle = (i as f32 * 60.0 + 30.0).to_radians();
                let (sin, cos) = angle.sin_cos();
                pen.line(
                    (12.0 + cos * 6.4, 12.0 + sin * 6.4),
                    (12.0 + cos * 9.0, 12.0 + sin * 9.0),
                );
                let (tx, ty) = (-sin * 1.4, cos * 1.4);
                let tip = (12.0 + cos * 9.0, 12.0 + sin * 9.0);
                pen.line((tip.0 - tx, tip.1 - ty), (tip.0 + tx, tip.1 + ty));
            }
        }
        IconKind::Info => {
            pen.circle(12.0, 12.0, 8.5);
            pen.line((12.0, 10.5), (12.0, 16.0));
            pen.disc(12.0, 7.5, 1.0);
        }
        IconKind::Eye => {
            // 眼形：上下两段圆弧交于 (3.46,12)/(20.54,12) + 瞳孔。
            pen.arc(12.0, 16.8, 9.8, 209.3, 330.7);
            pen.arc(12.0, 7.2, 9.8, 29.3, 150.7);
            pen.circle(12.0, 12.0, 2.8);
        }
        IconKind::EyeOff => {
            // 眼形在斜线穿过处断开（上弧约 295°、下弧约 115°）+ 斜线。
            pen.arc(12.0, 16.8, 9.8, 209.3, 285.7);
            pen.arc(12.0, 16.8, 9.8, 303.7, 330.7);
            pen.arc(12.0, 7.2, 9.8, 29.3, 105.7);
            pen.arc(12.0, 7.2, 9.8, 123.7, 150.7);
            pen.circle(12.0, 12.0, 2.8);
            pen.line((4.0, 20.0), (20.0, 4.0));
        }
        IconKind::Filter => {
            // 漏斗。
            pen.closed(&[
                (3.5, 5.0),
                (20.5, 5.0),
                (14.0, 12.5),
                (14.0, 19.0),
                (10.0, 20.5),
                (10.0, 12.5),
            ]);
        }
        IconKind::Sort => {
            // 左列向上、右列向下。
            pen.line((8.0, 20.0), (8.0, 4.0));
            pen.polyline(&[(5.8, 6.2), (8.0, 4.0), (10.2, 6.2)]);
            pen.line((16.0, 4.0), (16.0, 20.0));
            pen.polyline(&[(13.8, 17.8), (16.0, 20.0), (18.2, 17.8)]);
        }
        IconKind::CheckCircle => {
            pen.circle(12.0, 12.0, 8.5);
            pen.polyline(&[(7.5, 12.2), (10.6, 15.2), (16.5, 8.6)]);
        }
        IconKind::WarningCircle => {
            pen.circle(12.0, 12.0, 8.5);
            pen.line((12.0, 7.5), (12.0, 13.0));
            pen.disc(12.0, 16.5, 1.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 在 headless Context 中绘制一个图标，返回产生的 Shape 数量。
    ///
    /// 复用同一个 Context 连续出帧；每帧都清空纹理增量（epaint 的 Drop 断言要求）。
    fn render(ctx: &egui::Context, kind: IconKind, size: f32) -> usize {
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            icon(ui, kind, size, Color32::WHITE);
        });
        output.textures_delta.clear();
        output.shapes.len()
    }

    #[test]
    fn all_icons_draw_at_all_sizes() {
        let ctx = egui::Context::default();
        for &kind in IconKind::all() {
            for size in [ICON_INLINE, ICON_NAV, ICON_TITLE, 24.0, ICON_EMPTY] {
                let shapes = render(&ctx, kind, size);
                assert!(shapes > 0, "{} @ {size} 没有产生任何 Shape", kind.label());
            }
        }
    }

    #[test]
    fn all_lists_every_kind_once() {
        let unique: std::collections::HashSet<IconKind> = IconKind::all().iter().copied().collect();
        assert_eq!(unique.len(), IconKind::all().len());
        assert_eq!(IconKind::all().len(), 38);
        assert_eq!(IconKind::all().first(), Some(&IconKind::Dashboard));
        assert_eq!(IconKind::all().last(), Some(&IconKind::WarningCircle));
    }

    #[test]
    fn all_includes_v2_additions() {
        let all = IconKind::all();
        for kind in [
            IconKind::ChevronUp,
            IconKind::ChevronLeft,
            IconKind::Settings,
            IconKind::Info,
            IconKind::Eye,
            IconKind::EyeOff,
            IconKind::Filter,
            IconKind::Sort,
            IconKind::Upload,
            IconKind::Download,
            IconKind::CheckCircle,
            IconKind::WarningCircle,
        ] {
            assert!(all.contains(&kind), "缺少新图标：{}", kind.label());
        }
    }

    #[test]
    fn labels_unique() {
        let mut seen = std::collections::HashSet::new();
        for &kind in IconKind::all() {
            assert!(seen.insert(kind.label()), "重复标签：{}", kind.label());
        }
        assert_eq!(seen.len(), IconKind::all().len());
        assert_eq!(IconKind::Dashboard.label(), "仪表盘");
    }

    #[test]
    fn line_width_matches_size_tiers() {
        // 规格 7.1：14→1.0、16→1.25、20→1.5、24→1.75。
        assert_eq!(line_width(ICON_INLINE), 1.0);
        assert_eq!(line_width(ICON_NAV), 1.25);
        assert_eq!(line_width(ICON_TITLE), 1.5);
        assert_eq!(line_width(24.0), 1.75);
        // 最小可见线宽 1.0。
        assert_eq!(line_width(8.0), 1.0);
        assert_eq!(line_width(1.0), 1.0);
        // 更大尺寸按比例分档。
        assert_eq!(line_width(ICON_EMPTY), 2.25);
        // 单调不减。
        let mut previous = 0.0;
        for size in [8.0, 12.0, 14.0, 16.0, 18.0, 20.0, 24.0, 32.0, 48.0] {
            let width = line_width(size);
            assert!(width >= previous, "线宽应随尺寸单调不减：{size}");
            previous = width;
        }
    }

    #[test]
    fn icon_response_has_requested_size() {
        let ctx = egui::Context::default();
        let mut size = egui::Vec2::ZERO;
        let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
            let response = icon(ui, IconKind::Search, 20.0, Color32::WHITE);
            size = response.rect.size();
        });
        output.textures_delta.clear();
        assert_eq!(size, egui::vec2(20.0, 20.0));
    }
}
