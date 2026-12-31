#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{self, Color32, Margin, Pos2, Rect, RichText, Rounding, Stroke, Vec2};
use printpdf::{IndirectFontRef, Mm, PdfDocument};
use rust_xlsxwriter::{Format, Workbook};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sysinfo::Networks;

// ---------- 主題配色常數 ----------
const BG_COLOR: Color32 = Color32::from_rgb(244, 246, 249);
const CARD_BG: Color32 = Color32::WHITE;
const BORDER_COLOR: Color32 = Color32::from_rgb(226, 232, 240);
const INPUT_BORDER: Color32 = Color32::from_rgb(148, 163, 184); // 明顯的輸入框邊框色
const PRIMARY: Color32 = Color32::from_rgb(37, 99, 235); // 科技藍
const TEXT_MAIN: Color32 = Color32::from_rgb(30, 41, 59);
const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139);
const SUCCESS_COLOR: Color32 = Color32::from_rgb(22, 163, 74); // 綠色
const WARN_COLOR: Color32 = Color32::from_rgb(217, 119, 6); // 琥珀橘
const DANGER_COLOR: Color32 = Color32::from_rgb(220, 38, 38); // 紅色
const TERMINAL_BG: Color32 = Color32::from_rgb(15, 23, 42);
const TERMINAL_TEXT: Color32 = Color32::from_rgb(226, 232, 240);

// ---------- Windows 隱藏子行程黑窗工具 ----------
fn new_cmd(program: &str) -> Command {
    let mut cmd = Command::new(program);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

#[derive(PartialEq, Clone, Copy)]
enum Tab {
    Overview,
    HealthCheck,
    SpeedTest,
    Traceroute,
    LanScan,
    DnsDiag,
    PingMonitor,
    NetstatTools,
    About,
}

#[derive(Clone, PartialEq)]
enum SpeedSite {
    Cloudflare,
    Fast,
    Speedtest,
    Ntu,
    Tanet,
}

impl SpeedSite {
    fn label(&self) -> &str {
        match self {
            SpeedSite::Cloudflare => "Cloudflare 測速",
            SpeedSite::Fast => "FAST.com (Netflix)",
            SpeedSite::Speedtest => "Speedtest.net (Ookla)",
            SpeedSite::Ntu => "台大測速 (NTU)",
            SpeedSite::Tanet => "TANet 網路品質量測系統",
        }
    }

    fn desc(&self) -> &str {
        match self {
            SpeedSite::Cloudflare => "支援本軟體內建直接下載測速與延遲分析",
            SpeedSite::Fast => "Netflix 全球網路速度測試 (網頁版 / 延遲檢測)",
            SpeedSite::Speedtest => "Ookla 全球節點測速 (網頁版 / 延遲檢測)",
            SpeedSite::Ntu => "speed5.ntu.edu.tw 臺灣大學測速站",
            SpeedSite::Tanet => "臺灣學術網路品質量測系統",
        }
    }

    fn url(&self) -> &str {
        match self {
            SpeedSite::Cloudflare => "https://speed.cloudflare.com/zh-tw",
            SpeedSite::Fast => "https://fast.com/zh/tw/",
            SpeedSite::Speedtest => "https://www.speedtest.net/zh-Hant",
            SpeedSite::Ntu => "http://speed5.ntu.edu.tw/speed5/",
            SpeedSite::Tanet => "https://sp.tanet.edu.tw/",
        }
    }

    fn host(&self) -> &str {
        match self {
            SpeedSite::Cloudflare => "speed.cloudflare.com",
            SpeedSite::Fast => "fast.com",
            SpeedSite::Speedtest => "www.speedtest.net",
            SpeedSite::Ntu => "speed5.ntu.edu.tw",
            SpeedSite::Tanet => "sp.tanet.edu.tw",
        }
    }
}

#[derive(Clone)]
struct HealthStep {
    name: String,
    ok: Option<bool>,
    detail: String,
}

#[derive(Clone)]
struct TraceHop {
    hop: usize,
    ip: String,
    rtt_ms: f32,
    is_bottleneck: bool,
}

#[derive(Clone)]
struct LanHost {
    ip: String,
    hostname: String,
    os_guess: String,
    mac: String,
    services: Vec<String>,
    open_ports: Vec<u16>,
}

#[derive(Clone)]
struct DnsResult {
    server_name: String,
    server_ip: String,
    rtt_ms: f64,
    answer: String,
    ok: bool,
}

#[derive(Clone)]
struct PingSample {
    rtt_ms: Option<f32>, // None 代表封包遺失
}

#[derive(Clone)]
struct NetstatRow {
    proto: String,
    local_addr: String,
    foreign_addr: String,
    state: String,
    pid: String,
    process_name: String,
}

struct NetToolApp {
    active_tab: Tab,
    // 1. 本機概況
    networks: Networks,
    last_refresh: Instant,
    ip_config_cache: String,
    // 2. 網路健檢
    health_steps: Arc<Mutex<Vec<HealthStep>>>,
    is_checking_health: Arc<Mutex<bool>>,
    // 3. 網路測速
    selected_site: SpeedSite,
    speed_status: Arc<Mutex<String>>,
    is_testing_speed: Arc<Mutex<bool>>,
    // 4. 節點偵測
    trace_target: String,
    trace_results: Arc<Mutex<Vec<TraceHop>>>,
    trace_status: Arc<Mutex<String>>,
    is_tracing: Arc<Mutex<bool>>,
    // 5. 區網掃描
    scan_prefix: String,
    scan_start: u8,
    scan_end: u8,
    scan_results: Arc<Mutex<Vec<LanHost>>>,
    scan_status: Arc<Mutex<String>>,
    is_scanning: Arc<Mutex<bool>>,
    export_msg: String,
    lan_action_msg: String,
    // 6. DNS 診斷
    dns_domain: String,
    dns_results: Arc<Mutex<Vec<DnsResult>>>,
    dns_status: Arc<Mutex<String>>,
    is_querying_dns: Arc<Mutex<bool>>,
    // 7. 持續性 Ping 監控
    ping_target: String,
    ping_threshold_ms: f32,
    ping_running: Arc<Mutex<bool>>,
    ping_samples: Arc<Mutex<Vec<PingSample>>>,
    ping_alerts: Arc<Mutex<Vec<String>>>,
    // 8. 連線監控 & 進階工具
    netstat_rows: Arc<Mutex<Vec<NetstatRow>>>,
    netstat_filter: String,
    netstat_action_msg: String,
    netstat_export_msg: String,
    arp_conflict_report: Arc<Mutex<String>>,
    mtu_target: String,
    mtu_result: Arc<Mutex<String>>,
    is_testing_mtu: Arc<Mutex<bool>>,
}

impl Default for NetToolApp {
    fn default() -> Self {
        let ip_config_cache =
            get_ip_config_summary().unwrap_or_else(|e| format!("讀取失敗：{}", e));
        Self {
            active_tab: Tab::Overview,
            networks: Networks::new_with_refreshed_list(),
            last_refresh: Instant::now(),
            ip_config_cache,
            health_steps: Arc::new(Mutex::new(Vec::new())),
            is_checking_health: Arc::new(Mutex::new(false)),
            selected_site: SpeedSite::Cloudflare,
            speed_status: Arc::new(Mutex::new(
                "請選擇上方的測速平台，並點擊「執行測速 / 延遲檢測」".to_string(),
            )),
            is_testing_speed: Arc::new(Mutex::new(false)),
            trace_target: "8.8.8.8".to_string(),
            trace_results: Arc::new(Mutex::new(Vec::new())),
            trace_status: Arc::new(Mutex::new(
                "輸入目標網址或 IP（如 8.8.8.8、www.google.com）後開始偵測".to_string(),
            )),
            is_tracing: Arc::new(Mutex::new(false)),
            scan_prefix: "192.168.1".to_string(),
            scan_start: 1,
            scan_end: 254,
            scan_results: Arc::new(Mutex::new(Vec::new())),
            scan_status: Arc::new(Mutex::new(
                "設定欲掃描的 IP 網段與範圍後，點擊開始快速掃瞄".to_string(),
            )),
            is_scanning: Arc::new(Mutex::new(false)),
            export_msg: String::new(),
            lan_action_msg: String::new(),
            dns_domain: "www.google.com".to_string(),
            dns_results: Arc::new(Mutex::new(Vec::new())),
            dns_status: Arc::new(Mutex::new(
                "輸入網域名稱後，將同時比對多個 DNS 伺服器的解析速度與結果".to_string(),
            )),
            is_querying_dns: Arc::new(Mutex::new(false)),
            ping_target: "8.8.8.8".to_string(),
            ping_threshold_ms: 100.0,
            ping_running: Arc::new(Mutex::new(false)),
            ping_samples: Arc::new(Mutex::new(Vec::new())),
            ping_alerts: Arc::new(Mutex::new(Vec::new())),
            netstat_rows: Arc::new(Mutex::new(Vec::new())),
            netstat_filter: String::new(),
            netstat_action_msg: String::new(),
            netstat_export_msg: String::new(),
            arp_conflict_report: Arc::new(Mutex::new(
                "點擊「檢查 IP 衝突」以分析本機 ARP 快取表".to_string(),
            )),
            mtu_target: "8.8.8.8".to_string(),
            mtu_result: Arc::new(Mutex::new("尚未測試 MTU".to_string())),
            is_testing_mtu: Arc::new(Mutex::new(false)),
        }
    }
}

fn setup_chinese_fonts_and_style(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    let font_paths = [
        "C:\\Windows\\Fonts\\msjh.ttc",       // Windows 微軟正黑體
        "/System/Library/Fonts/PingFang.ttc", // macOS 蘋方體
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", // Linux Noto Sans CJK
    ];

    for path in font_paths {
        if let Ok(font_data) = std::fs::read(path) {
            fonts
                .font_data
                .insert("cjk_font".to_owned(), egui::FontData::from_owned(font_data));
            fonts
                .families
                .get_mut(&egui::FontFamily::Proportional)
                .unwrap()
                .insert(0, "cjk_font".to_owned());
            fonts
                .families
                .get_mut(&egui::FontFamily::Monospace)
                .unwrap()
                .insert(0, "cjk_font".to_owned());
            ctx.set_fonts(fonts);
            break;
        }
    }

    let mut visuals = egui::Visuals::light();
    visuals.panel_fill = BG_COLOR;
    visuals.window_fill = CARD_BG;
    visuals.extreme_bg_color = Color32::WHITE; // 輸入框底色設為純白
    visuals.override_text_color = Some(TEXT_MAIN);

    let rounding = Rounding::same(8.0);
    visuals.widgets.inactive.rounding = rounding;
    visuals.widgets.hovered.rounding = rounding;
    visuals.widgets.active.rounding = rounding;
    visuals.widgets.noninteractive.rounding = rounding;

    visuals.widgets.inactive.bg_fill = Color32::from_rgb(241, 245, 249);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.2_f32, INPUT_BORDER);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(226, 232, 240);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.5_f32, PRIMARY);
    visuals.widgets.active.bg_stroke = Stroke::new(1.8_f32, PRIMARY);
    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.button_padding = Vec2::new(12.0, 7.0);
    style.spacing.item_spacing = Vec2::new(8.0, 8.0);
    ctx.set_style(style);
}

// ---------- 共用 UI 元件 ----------

fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(CARD_BG)
        .rounding(Rounding::same(12.0))
        .stroke(Stroke::new(1.0_f32, BORDER_COLOR))
        .inner_margin(Margin::same(18.0))
}

/// 統一的明顯輸入框元件（白底、清晰邊框、聚焦變藍、與同行文字垂直置中對齊）
fn styled_text_edit(
    ui: &mut egui::Ui,
    text: &mut String,
    width: f32,
    height: f32,
    hint: &str,
) -> egui::Response {
    let id = ui.make_persistent_id(hint);
    let has_focus = ui.memory(|m| m.has_focus(id));
    let stroke = if has_focus {
        Stroke::new(2.0_f32, PRIMARY)
    } else {
        Stroke::new(1.2_f32, INPUT_BORDER)
    };

    ui.allocate_ui_with_layout(
        Vec2::new(width, height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            egui::Frame::none()
                .fill(Color32::WHITE)
                .stroke(stroke)
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::symmetric(10.0, 0.0))
                .show(ui, |ui| {
                    let inner_h = (height - 4.0).max(20.0);
                    let inner_w = (width - 20.0).max(40.0);
                    let edit = egui::TextEdit::singleline(text)
                        .id(id)
                        .frame(false)
                        .hint_text(RichText::new(hint).color(Color32::from_rgb(148, 163, 184)))
                        .desired_width(inner_w)
                        .vertical_align(egui::Align::Center)
                        .font(egui::TextStyle::Body);
                    ui.add_sized([inner_w, inner_h], edit)
                })
                .inner
        },
    )
    .inner
}

fn colored_button(ui: &mut egui::Ui, label: &str, bg: Color32, min_size: Vec2) -> egui::Response {
    let btn = egui::Button::new(
        RichText::new(label)
            .size(14.5)
            .strong()
            .color(Color32::WHITE),
    )
    .fill(bg)
    .stroke(Stroke::NONE)
    .rounding(Rounding::same(8.0))
    .min_size(min_size);
    let resp = ui.add(btn);
    if resp.hovered() && resp.enabled() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn primary_button(ui: &mut egui::Ui, label: &str, min_size: Vec2) -> egui::Response {
    colored_button(ui, label, PRIMARY, min_size)
}

fn secondary_button(ui: &mut egui::Ui, label: &str, min_size: Vec2) -> egui::Response {
    let btn = egui::Button::new(RichText::new(label).size(14.0).color(TEXT_MAIN))
        .fill(CARD_BG)
        .stroke(Stroke::new(1.2_f32, Color32::from_rgb(203, 213, 225)))
        .rounding(Rounding::same(8.0))
        .min_size(min_size);
    let resp = ui.add(btn);
    if resp.hovered() && resp.enabled() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

fn tab_button(ui: &mut egui::Ui, active: bool, label: &str) -> egui::Response {
    let (bg, fg, stroke) = if active {
        (PRIMARY, Color32::WHITE, Stroke::NONE)
    } else {
        (
            Color32::TRANSPARENT,
            TEXT_MAIN,
            Stroke::new(1.0_f32, Color32::TRANSPARENT),
        )
    };
    let btn = egui::Button::new(RichText::new(label).size(14.0).strong().color(fg))
        .fill(bg)
        .stroke(stroke)
        .rounding(Rounding::same(8.0))
        .min_size(Vec2::new(84.0, 34.0));
    let resp = ui.add(btn);
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

impl eframe::App for NetToolApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.last_refresh.elapsed() >= Duration::from_secs(1) {
            self.networks.refresh();
            self.last_refresh = Instant::now();
            ctx.request_repaint();
        }

        // 頂部導覽列（支援 9 個分頁自動換行）
        egui::TopBottomPanel::top("top_bar")
            .frame(
                egui::Frame::none()
                    .fill(CARD_BG)
                    .stroke(Stroke::new(1.0_f32, BORDER_COLOR))
                    .inner_margin(Margin::symmetric(18.0, 10.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("Wei的網路小工具")
                            .size(19.0)
                            .strong()
                            .color(PRIMARY),
                    );
                    ui.add_space(12.0);

                    let tabs = [
                        (Tab::Overview, "本機概況"),
                        (Tab::HealthCheck, "網路健檢"),
                        (Tab::SpeedTest, "網路測速"),
                        (Tab::Traceroute, "網路節點偵測"),
                        (Tab::LanScan, "區域網路掃瞄"),
                        (Tab::DnsDiag, "DNS 診斷"),
                        (Tab::PingMonitor, "Ping 監控"),
                        (Tab::NetstatTools, "連線與工具"),
                        (Tab::About, "程式設計"),
                    ];
                    for (t, label) in tabs {
                        if tab_button(ui, self.active_tab == t, label).clicked() {
                            self.active_tab = t;
                        }
                    }
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(BG_COLOR)
                    .inner_margin(Margin::same(20.0)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| match self.active_tab {
                    Tab::Overview => self.ui_overview(ui),
                    Tab::HealthCheck => self.ui_health_check(ui, ctx),
                    Tab::SpeedTest => self.ui_speed_test(ui, ctx),
                    Tab::Traceroute => self.ui_traceroute(ui, ctx),
                    Tab::LanScan => self.ui_lan_scan(ui, ctx),
                    Tab::DnsDiag => self.ui_dns_diag(ui, ctx),
                    Tab::PingMonitor => self.ui_ping_monitor(ui, ctx),
                    Tab::NetstatTools => self.ui_netstat_tools(ui, ctx),
                    Tab::About => self.ui_about(ui),
                });
            });
    }
}

impl NetToolApp {
    // ---------- 分頁 1：本機概況 ----------
    fn ui_overview(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("本機網路介面與連線狀況").size(22.0).strong());
                ui.label(
                    RichText::new("即時檢視本機網卡流量、MAC 位址與詳細 IP 組態")
                        .size(13.5)
                        .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if primary_button(ui, "↻ 立即重新整理", Vec2::new(150.0, 38.0)).clicked() {
                    self.networks.refresh_list();
                    self.ip_config_cache =
                        get_ip_config_summary().unwrap_or_else(|e| format!("讀取失敗：{}", e));
                }
            });
        });
        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("活躍網路介面").size(16.0).strong());
            ui.add_space(8.0);

            egui::Grid::new("nic_grid")
                .striped(true)
                .spacing([36.0, 12.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("介面名稱").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("MAC 位址").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("累計接收").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("累計傳送").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("連線狀態").strong().color(TEXT_MUTED));
                    ui.end_row();

                    for (name, data) in &self.networks {
                        let is_active = data.total_received() > 0 || data.total_transmitted() > 0;
                        ui.label(RichText::new(name).size(14.5).strong());
                        ui.label(
                            RichText::new(data.mac_address().to_string())
                                .monospace()
                                .size(14.0),
                        );
                        ui.label(
                            RichText::new(format!(
                                "{:.2} MB",
                                data.total_received() as f64 / 1_048_576.0
                            ))
                            .size(14.0),
                        );
                        ui.label(
                            RichText::new(format!(
                                "{:.2} MB",
                                data.total_transmitted() as f64 / 1_048_576.0
                            ))
                            .size(14.0),
                        );
                        if is_active {
                            ui.label(RichText::new("● 活躍中").color(SUCCESS_COLOR).strong());
                        } else {
                            ui.label(RichText::new("○ 閒置").color(TEXT_MUTED));
                        }
                        ui.end_row();
                    }
                });
        });

        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("詳細 IP 設定 (系統組態)").size(16.0).strong());
            ui.add_space(8.0);

            egui::Frame::none()
                .fill(TERMINAL_BG)
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::same(16.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    egui::ScrollArea::both()
                        .max_height(320.0)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(
                                RichText::new(&self.ip_config_cache)
                                    .monospace()
                                    .size(13.5)
                                    .color(TERMINAL_TEXT),
                            );
                        });
                });
        });
    }

    // ---------- 分頁 2：一鍵網路健檢 ----------
    fn ui_health_check(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(RichText::new("一鍵網路健檢 (障礙層級定位)").size(22.0).strong());
                ui.label(
                    RichText::new(
                        "依序檢測 本機 IP → 內網閘道 → 外網 IP → DNS 解析 → HTTPS 網頁，快速找出斷線位置",
                    )
                    .size(13.5)
                    .color(TEXT_MUTED),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let checking = *self.is_checking_health.lock().unwrap();
                let (label, color) = if checking {
                    ("健檢中…", SUCCESS_COLOR)
                } else {
                    ("🩺 開始一鍵健檢", PRIMARY)
                };
                let resp = colored_button(ui, label, color, Vec2::new(170.0, 40.0));
                if resp.clicked() && !checking {
                    let steps = Arc::clone(&self.health_steps);
                    let flag = Arc::clone(&self.is_checking_health);
                    let ctx_clone = ctx.clone();

                    *flag.lock().unwrap() = true;
                    *steps.lock().unwrap() = vec![
                        HealthStep {
                            name: "1. 本機網卡合法 IP 檢查".to_string(),
                            ok: None,
                            detail: "檢測中...".to_string(),
                        },
                        HealthStep {
                            name: "2. 預設閘道 (Gateway) 連線".to_string(),
                            ok: None,
                            detail: "等待中...".to_string(),
                        },
                        HealthStep {
                            name: "3. 外網 IP 連線 (8.8.8.8)".to_string(),
                            ok: None,
                            detail: "等待中...".to_string(),
                        },
                        HealthStep {
                            name: "4. DNS 網域解析 (www.google.com)".to_string(),
                            ok: None,
                            detail: "等待中...".to_string(),
                        },
                        HealthStep {
                            name: "5. HTTPS 網頁存取測試".to_string(),
                            ok: None,
                            detail: "等待中...".to_string(),
                        },
                    ];

                    std::thread::spawn(move || {
                        run_health_check(steps, ctx_clone.clone());
                        *flag.lock().unwrap() = false;
                        ctx_clone.request_repaint();
                    });
                }
            });
        });

        ui.add_space(14.0);

        let steps = self.health_steps.lock().unwrap().clone();
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if steps.is_empty() {
                ui.label(
                    RichText::new("尚未執行健檢，請點擊右上角「開始一鍵健檢」").color(TEXT_MUTED),
                );
            } else {
                for step in steps {
                    let (badge, color, bg) = match step.ok {
                        Some(true) => ("● 正常", SUCCESS_COLOR, Color32::from_rgb(240, 253, 244)),
                        Some(false) => ("✖ 異常", DANGER_COLOR, Color32::from_rgb(254, 242, 242)),
                        None => ("◐ 檢測中", WARN_COLOR, Color32::from_rgb(255, 251, 235)),
                    };
                    egui::Frame::none()
                        .fill(bg)
                        .rounding(Rounding::same(8.0))
                        .stroke(Stroke::new(1.0_f32, color))
                        .inner_margin(Margin::symmetric(16.0, 12.0))
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(badge).size(15.0).strong().color(color));
                                ui.add_space(12.0);
                                ui.vertical(|ui| {
                                    ui.label(RichText::new(&step.name).size(15.0).strong());
                                    ui.label(
                                        RichText::new(&step.detail).size(13.5).color(TEXT_MUTED),
                                    );
                                });
                            });
                        });
                    ui.add_space(6.0);
                }
            }
        });
    }

    // ---------- 分頁 3：網路測速 ----------
    fn ui_speed_test(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(RichText::new("網路速度與延遲測試").size(22.0).strong());
        ui.label(
            RichText::new("選擇任一測速平台進行即時檢測，或一鍵開啟該網站完整測速介面")
                .size(13.5)
                .color(TEXT_MUTED),
        );
        ui.add_space(14.0);

        let sites = [
            SpeedSite::Cloudflare,
            SpeedSite::Fast,
            SpeedSite::Speedtest,
            SpeedSite::Ntu,
            SpeedSite::Tanet,
        ];

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("1. 選擇測速平台").size(16.0).strong());
            ui.add_space(10.0);

            for site in sites {
                let selected = self.selected_site == site;
                let (bg, border, title_color) = if selected {
                    (Color32::from_rgb(239, 246, 255), PRIMARY, PRIMARY)
                } else {
                    (Color32::from_rgb(248, 250, 252), BORDER_COLOR, TEXT_MAIN)
                };

                let frame = egui::Frame::none()
                    .fill(bg)
                    .stroke(Stroke::new(
                        if selected { 1.8_f32 } else { 1.0_f32 },
                        border,
                    ))
                    .rounding(Rounding::same(10.0))
                    .inner_margin(Margin::symmetric(16.0, 10.0));

                let resp = frame
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            let indicator = if selected { "◉" } else { "○" };
                            ui.label(RichText::new(indicator).size(18.0).color(title_color));
                            ui.add_space(6.0);
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(site.label())
                                        .size(15.0)
                                        .strong()
                                        .color(title_color),
                                );
                                ui.label(RichText::new(site.desc()).size(13.0).color(TEXT_MUTED));
                            });
                        });
                    })
                    .response
                    .interact(egui::Sense::click());

                if resp.hovered() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
                if resp.clicked() {
                    self.selected_site = site;
                }
                ui.add_space(4.0);
            }

            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let testing = *self.is_testing_speed.lock().unwrap();
                let (btn_label, btn_color) = if testing {
                    ("測速中…", SUCCESS_COLOR)
                } else {
                    ("▶ 執行測速 / 延遲檢測", PRIMARY)
                };
                let resp = colored_button(ui, btn_label, btn_color, Vec2::new(220.0, 42.0));
                if resp.clicked() && !testing {
                    let site = self.selected_site.clone();
                    let status = Arc::clone(&self.speed_status);
                    let flag = Arc::clone(&self.is_testing_speed);
                    let ctx_clone = ctx.clone();

                    *flag.lock().unwrap() = true;
                    *status.lock().unwrap() = format!("正在檢測 {} ...", site.label());

                    std::thread::spawn(move || {
                        let result = run_speed_or_latency_test(&site);
                        *status.lock().unwrap() = result;
                        *flag.lock().unwrap() = false;
                        ctx_clone.request_repaint();
                    });
                }

                if secondary_button(ui, "↗ 在瀏覽器中開啟該測速網站", Vec2::new(240.0, 42.0))
                    .clicked()
                {
                    let _ = open::that(self.selected_site.url());
                }
            });
        });

        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("2. 檢測結果").size(16.0).strong());
            ui.add_space(8.0);
            let status_text = self.speed_status.lock().unwrap().clone();
            egui::Frame::none()
                .fill(Color32::from_rgb(248, 250, 252))
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::same(16.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(status_text).size(15.0).color(TEXT_MAIN));
                });
        });
    }

    // ---------- 分頁 4：網路節點偵測 (Traceroute) ----------
    fn ui_traceroute(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(RichText::new("網路節點偵測與瓶頸分析").size(22.0).strong());
        ui.label(
            RichText::new("追蹤連線經過的每個路由器節點，自動標記可能導致塞車的高延遲躍升點")
                .size(13.5)
                .color(TEXT_MUTED),
        );
        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 40.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.label(RichText::new("目標網站 / IP：").size(15.0).strong());
                    styled_text_edit(
                        ui,
                        &mut self.trace_target,
                        280.0,
                        36.0,
                        "例如 8.8.8.8 或 www.google.com",
                    );

                    let tracing = *self.is_tracing.lock().unwrap();
                    let (btn_label, btn_color) = if tracing {
                        ("偵測中…", SUCCESS_COLOR)
                    } else {
                        ("🔍 開始偵測", PRIMARY)
                    };

                    let resp = colored_button(ui, btn_label, btn_color, Vec2::new(150.0, 36.0));
                    if resp.clicked() && !tracing {
                        let target = self.trace_target.trim().to_string();
                        let results = Arc::clone(&self.trace_results);
                        let status = Arc::clone(&self.trace_status);
                        let flag = Arc::clone(&self.is_tracing);
                        let ctx_clone = ctx.clone();

                        *flag.lock().unwrap() = true;
                        results.lock().unwrap().clear();
                        *status.lock().unwrap() =
                            format!("正在追蹤至 {} 的路由節點 (約需 10-30 秒)...", target);

                        std::thread::spawn(move || {
                            let hops = run_traceroute(&target);
                            let bottleneck = hops.iter().find(|h| h.is_bottleneck);
                            let msg = if let Some(b) = bottleneck {
                                format!(
                                    "偵測完成！共 {} 個節點。⚠ 主要塞車點：Hop {} ({})，反應時間 {:.1} ms",
                                    hops.len(), b.hop, b.ip, b.rtt_ms
                                )
                            } else if hops.is_empty() {
                                "未取得節點資訊，請確認目標名稱或系統權限。".to_string()
                            } else {
                                format!(
                                    "偵測完成！共 {} 個節點，未偵測到明顯的單點塞車。",
                                    hops.len()
                                )
                            };
                            *results.lock().unwrap() = hops;
                            *status.lock().unwrap() = msg;
                            *flag.lock().unwrap() = false;
                            ctx_clone.request_repaint();
                        });
                    }
                },
            );
            ui.add_space(8.0);
            let status_text = self.trace_status.lock().unwrap().clone();
            ui.label(RichText::new(status_text).size(14.0).color(TEXT_MUTED));
        });

        ui.add_space(14.0);

        let hops = self.trace_results.lock().unwrap().clone();
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if hops.is_empty() {
                ui.label(RichText::new("尚無偵測資料，請點擊上方「開始偵測」").color(TEXT_MUTED));
            } else {
                egui::Grid::new("trace_grid")
                    .striped(true)
                    .spacing([30.0, 10.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("順序").strong().color(TEXT_MUTED));
                        ui.label(RichText::new("節點 IP").strong().color(TEXT_MUTED));
                        ui.label(RichText::new("反應時間 (ms)").strong().color(TEXT_MUTED));
                        ui.label(RichText::new("狀態評估").strong().color(TEXT_MUTED));
                        ui.end_row();

                        let max_rtt = hops.iter().map(|h| h.rtt_ms).fold(10.0_f32, f32::max);
                        for h in hops {
                            ui.label(RichText::new(format!("#{}", h.hop)).strong());
                            ui.label(RichText::new(&h.ip).monospace().size(14.0));
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!("{:>5.1} ms", h.rtt_ms)).monospace(),
                                );
                                let ratio = (h.rtt_ms / max_rtt).clamp(0.0, 1.0);
                                let bar_color = if h.is_bottleneck {
                                    DANGER_COLOR
                                } else {
                                    PRIMARY
                                };
                                ui.add(
                                    egui::ProgressBar::new(ratio)
                                        .desired_width(100.0)
                                        .desired_height(8.0)
                                        .fill(bar_color),
                                );
                            });
                            if h.is_bottleneck {
                                ui.label(
                                    RichText::new("⚠ 主要塞車節點").color(DANGER_COLOR).strong(),
                                );
                            } else {
                                ui.label(RichText::new("● 正常").color(SUCCESS_COLOR));
                            }
                            ui.end_row();
                        }
                    });
            }
        });
    }

    // ---------- 分頁 5：區域網路掃瞄（含 WoL 與快捷連線） ----------
    fn ui_lan_scan(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(
            RichText::new("區域網路 IP、電腦名稱、OS 與服務掃瞄")
                .size(22.0)
                .strong(),
        );
        ui.label(
            RichText::new(
                "分批溫和掃描網段設備（降低防毒誤報），支援匯出 Excel / CSV / PDF 與一鍵 WoL",
            )
            .size(13.5)
            .color(TEXT_MUTED),
        );
        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 40.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.label(RichText::new("網段前綴：").size(15.0).strong());
                    styled_text_edit(ui, &mut self.scan_prefix, 150.0, 36.0, "例如 192.168.1");
                    ui.label(RichText::new("起始：").size(15.0));
                    ui.add(egui::DragValue::new(&mut self.scan_start).range(1..=254));
                    ui.label(RichText::new("結束：").size(15.0));
                    ui.add(egui::DragValue::new(&mut self.scan_end).range(1..=254));

                    ui.add_space(8.0);
                    let scanning = *self.is_scanning.lock().unwrap();
                    let (btn_label, btn_color) = if scanning {
                        ("快速掃瞄中…", SUCCESS_COLOR)
                    } else {
                        ("⚡ 開始快速掃瞄", PRIMARY)
                    };

                    let resp = colored_button(ui, btn_label, btn_color, Vec2::new(170.0, 36.0));
                    if resp.clicked() && !scanning {
                        let prefix = self.scan_prefix.trim().to_string();
                        let start = self.scan_start.min(self.scan_end);
                        let end = self.scan_start.max(self.scan_end);
                        let results = Arc::clone(&self.scan_results);
                        let status = Arc::clone(&self.scan_status);
                        let flag = Arc::clone(&self.is_scanning);
                        let ctx_clone = ctx.clone();

                        self.export_msg.clear();
                        self.lan_action_msg.clear();
                        *flag.lock().unwrap() = true;
                        results.lock().unwrap().clear();
                        *status.lock().unwrap() = format!(
                            "正在分批掃瞄 {}.{}-{} (含名稱與 OS 偵測)...",
                            prefix, start, end
                        );

                        std::thread::spawn(move || {
                            let found = run_lan_scan(&prefix, start, end);
                            *status.lock().unwrap() =
                                format!("掃瞄完成！共發現 {} 台上線設備。", found.len());
                            *results.lock().unwrap() = found;
                            *flag.lock().unwrap() = false;
                            ctx_clone.request_repaint();
                        });
                    }
                },
            );

            ui.add_space(8.0);
            let status_text = self.scan_status.lock().unwrap().clone();
            ui.label(RichText::new(status_text).size(14.0).color(TEXT_MUTED));

            let hosts_for_export = self.scan_results.lock().unwrap().clone();
            if !hosts_for_export.is_empty() {
                ui.add_space(8.0);
                ui.separator();
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("匯出掃瞄結果：").size(14.0).strong());
                    if secondary_button(ui, "📄 匯出 .xlsx", Vec2::new(120.0, 32.0)).clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name("區域網路掃瞄結果.xlsx")
                            .add_filter("Excel 活頁簿", &["xlsx"])
                            .save_file()
                        {
                            self.export_msg = match export_to_xlsx(&hosts_for_export, &path) {
                                Ok(_) => format!("✅ 已匯出 Excel：{}", path.display()),
                                Err(e) => format!("❌ 匯出失敗：{}", e),
                            };
                        }
                    }
                    if secondary_button(ui, "📊 匯出 .csv", Vec2::new(115.0, 32.0)).clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name("區域網路掃瞄結果.csv")
                            .add_filter("CSV 逗號分隔檔", &["csv"])
                            .save_file()
                        {
                            self.export_msg = match export_to_csv(&hosts_for_export, &path) {
                                Ok(_) => format!("✅ 已匯出 CSV：{}", path.display()),
                                Err(e) => format!("❌ 匯出失敗：{}", e),
                            };
                        }
                    }
                    if secondary_button(ui, "📑 匯出 .pdf", Vec2::new(115.0, 32.0)).clicked() {
                        if let Some(path) = rfd::FileDialog::new()
                            .set_file_name("區域網路掃瞄結果.pdf")
                            .add_filter("PDF 文件", &["pdf"])
                            .save_file()
                        {
                            self.export_msg = match export_to_pdf(&hosts_for_export, &path) {
                                Ok(_) => format!("✅ 已匯出 PDF：{}", path.display()),
                                Err(e) => format!("❌ 匯出失敗：{}", e),
                            };
                        }
                    }
                });
                if !self.export_msg.is_empty() {
                    let color = if self.export_msg.starts_with('✅') {
                        SUCCESS_COLOR
                    } else {
                        DANGER_COLOR
                    };
                    ui.label(RichText::new(&self.export_msg).size(13.0).color(color));
                }
                if !self.lan_action_msg.is_empty() {
                    ui.label(
                        RichText::new(&self.lan_action_msg)
                            .size(13.0)
                            .color(PRIMARY),
                    );
                }
            }
        });

        ui.add_space(14.0);

        let hosts = self.scan_results.lock().unwrap().clone();
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if hosts.is_empty() {
                ui.label(
                    RichText::new("尚無掃描結果，請設定網段範圍後點擊「開始快速掃瞄」")
                        .color(TEXT_MUTED),
                );
            } else {
                egui::ScrollArea::horizontal().show(ui, |ui| {
                    egui::Grid::new("lan_grid")
                        .striped(true)
                        .spacing([20.0, 10.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("IP 位址").strong().color(TEXT_MUTED));
                            ui.label(RichText::new("電腦名稱").strong().color(TEXT_MUTED));
                            ui.label(RichText::new("作業系統 (推估)").strong().color(TEXT_MUTED));
                            ui.label(RichText::new("MAC 位址").strong().color(TEXT_MUTED));
                            ui.label(RichText::new("開放服務").strong().color(TEXT_MUTED));
                            ui.label(RichText::new("快捷操作").strong().color(TEXT_MUTED));
                            ui.end_row();

                            for host in hosts {
                                ui.label(RichText::new(&host.ip).monospace().strong().size(13.5));
                                ui.label(RichText::new(&host.hostname).size(13.0));
                                ui.label(RichText::new(&host.os_guess).size(13.0));
                                ui.label(RichText::new(&host.mac).monospace().size(13.0));
                                if host.services.is_empty() {
                                    ui.label(
                                        RichText::new("無常見服務").color(TEXT_MUTED).size(13.0),
                                    );
                                } else {
                                    ui.label(
                                        RichText::new(host.services.join(" • "))
                                            .color(PRIMARY)
                                            .size(13.0),
                                    );
                                }
                                ui.horizontal(|ui| {
                                    if (host.open_ports.contains(&80)
                                        || host.open_ports.contains(&443))
                                        && ui.small_button("🌐 網頁").clicked()
                                    {
                                        let scheme = if host.open_ports.contains(&443) {
                                            "https"
                                        } else {
                                            "http"
                                        };
                                        let _ = open::that(format!("{}://{}", scheme, host.ip));
                                    }
                                    if host.open_ports.contains(&3389)
                                        && ui.small_button("🖥 RDP").clicked()
                                    {
                                        let _ =
                                            new_cmd("mstsc").arg(format!("/v:{}", host.ip)).spawn();
                                    }
                                    if host.open_ports.contains(&445)
                                        && ui.small_button("📁 芳鄰").clicked()
                                    {
                                        let _ = new_cmd("explorer")
                                            .arg(format!("\\\\{}", host.ip))
                                            .spawn();
                                    }
                                    if !host.mac.starts_with("未知")
                                        && ui.small_button("⚡ WoL").clicked()
                                    {
                                        self.lan_action_msg = match send_wol(&host.mac) {
                                            Ok(_) => format!(
                                                "已發送 WoL 魔術封包至 {} ({})",
                                                host.ip, host.mac
                                            ),
                                            Err(e) => format!("WoL 發送失敗：{}", e),
                                        };
                                    }
                                });
                                ui.end_row();
                            }
                        });
                });
            }
        });
    }

    // ---------- 分頁 6：DNS 診斷與比較 ----------
    fn ui_dns_diag(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(RichText::new("DNS 診斷與多伺服器比較").size(22.0).strong());
        ui.label(
            RichText::new("同時向本機預設 DNS、Google、Cloudflare 與 HiNet 查詢同一個網域，比較解析結果與回應速度")
                .size(13.5)
                .color(TEXT_MUTED),
        );
        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 40.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.label(RichText::new("查詢網域：").size(15.0).strong());
                    styled_text_edit(ui, &mut self.dns_domain, 260.0, 36.0, "例如 www.google.com");

                    let querying = *self.is_querying_dns.lock().unwrap();
                    let (btn_label, btn_color) = if querying {
                        ("查詢中…", SUCCESS_COLOR)
                    } else {
                        ("🔎 開始比對查詢", PRIMARY)
                    };
                    let resp = colored_button(ui, btn_label, btn_color, Vec2::new(160.0, 36.0));
                    if resp.clicked() && !querying {
                        let domain = self.dns_domain.trim().to_string();
                        let results = Arc::clone(&self.dns_results);
                        let status = Arc::clone(&self.dns_status);
                        let flag = Arc::clone(&self.is_querying_dns);
                        let ctx_clone = ctx.clone();

                        *flag.lock().unwrap() = true;
                        results.lock().unwrap().clear();
                        *status.lock().unwrap() = format!("正在查詢 {} 的 DNS 紀錄...", domain);

                        std::thread::spawn(move || {
                            let res = run_dns_comparison(&domain);
                            *results.lock().unwrap() = res;
                            *status.lock().unwrap() =
                                format!("完成 {} 的 DNS 多伺服器比對。", domain);
                            *flag.lock().unwrap() = false;
                            ctx_clone.request_repaint();
                        });
                    }

                    if secondary_button(ui, "🧹 清除本機 DNS 快取", Vec2::new(180.0, 36.0))
                        .clicked()
                    {
                        let out = if cfg!(target_os = "windows") {
                            new_cmd("ipconfig").arg("/flushdns").output()
                        } else {
                            new_cmd("sudo")
                                .args(["dscacheutil", "-flushcache"])
                                .output()
                        };
                        let msg = match out {
                            Ok(o) => decode_cmd_output(&o.stdout).replace('\n', " "),
                            Err(e) => format!("執行失敗：{}", e),
                        };
                        *self.dns_status.lock().unwrap() = format!("清除快取結果：{}", msg.trim());
                    }
                },
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new(self.dns_status.lock().unwrap().as_str())
                    .size(13.5)
                    .color(TEXT_MUTED),
            );
        });

        ui.add_space(14.0);

        let rows = self.dns_results.lock().unwrap().clone();
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            if rows.is_empty() {
                ui.label(
                    RichText::new("尚無查詢結果，請輸入網域並點擊「開始比對查詢」")
                        .color(TEXT_MUTED),
                );
            } else {
                egui::Grid::new("dns_grid")
                    .striped(true)
                    .spacing([28.0, 12.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("DNS 伺服器").strong().color(TEXT_MUTED));
                        ui.label(RichText::new("伺服器 IP").strong().color(TEXT_MUTED));
                        ui.label(RichText::new("耗時 (ms)").strong().color(TEXT_MUTED));
                        ui.label(RichText::new("狀態").strong().color(TEXT_MUTED));
                        ui.label(RichText::new("解析結果 (IP)").strong().color(TEXT_MUTED));
                        ui.end_row();

                        for r in rows {
                            ui.label(RichText::new(&r.server_name).strong());
                            ui.label(RichText::new(&r.server_ip).monospace());
                            ui.label(RichText::new(format!("{:.1} ms", r.rtt_ms)).monospace());
                            if r.ok {
                                ui.label(RichText::new("● 成功").color(SUCCESS_COLOR).strong());
                            } else {
                                ui.label(RichText::new("✖ 失敗").color(DANGER_COLOR).strong());
                            }
                            ui.label(RichText::new(&r.answer).monospace().size(13.5));
                            ui.end_row();
                        }
                    });
            }
        });
    }

    // ---------- 分頁 7：持續性 Ping 監控與即時折線圖 ----------
    fn ui_ping_monitor(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(
            RichText::new("持續性 Ping 監控與封包遺失率")
                .size(22.0)
                .strong(),
        );
        ui.label(
            RichText::new("即時追蹤延遲變化、抖動 (Jitter) 與掉包率，適合排查間歇性斷線與卡頓")
                .size(13.5)
                .color(TEXT_MUTED),
        );
        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 40.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.label(RichText::new("監控目標：").size(15.0).strong());
                    styled_text_edit(ui, &mut self.ping_target, 200.0, 36.0, "例如 8.8.8.8");
                    ui.label(RichText::new("異常門檻 (ms)：").size(14.0));
                    ui.add(egui::DragValue::new(&mut self.ping_threshold_ms).range(10.0..=2000.0));

                    ui.add_space(8.0);
                    let running = *self.ping_running.lock().unwrap();
                    let (btn_label, btn_color) = if running {
                        ("⏹ 停止監控", DANGER_COLOR)
                    } else {
                        ("▶ 開始監控", SUCCESS_COLOR)
                    };
                    if colored_button(ui, btn_label, btn_color, Vec2::new(140.0, 36.0)).clicked() {
                        if running {
                            *self.ping_running.lock().unwrap() = false;
                        } else {
                            let target = self.ping_target.trim().to_string();
                            let threshold = self.ping_threshold_ms;
                            let running_flag = Arc::clone(&self.ping_running);
                            let samples = Arc::clone(&self.ping_samples);
                            let alerts = Arc::clone(&self.ping_alerts);
                            let ctx_clone = ctx.clone();

                            *running_flag.lock().unwrap() = true;
                            samples.lock().unwrap().clear();
                            alerts.lock().unwrap().clear();

                            std::thread::spawn(move || {
                                let mut count = 0usize;
                                while *running_flag.lock().unwrap() {
                                    count += 1;
                                    let rtt = ping_once_ms(&target);
                                    {
                                        let mut s = samples.lock().unwrap();
                                        s.push(PingSample { rtt_ms: rtt });
                                        if s.len() > 60 {
                                            s.remove(0);
                                        }
                                    }
                                    if let Some(ms) = rtt {
                                        if ms > threshold {
                                            alerts.lock().unwrap().insert(
                                                0,
                                                format!(
                                                    "第 #{} 次：延遲過高 ({:.1} ms > {:.0} ms)",
                                                    count, ms, threshold
                                                ),
                                            );
                                        }
                                    } else {
                                        alerts.lock().unwrap().insert(
                                            0,
                                            format!(
                                                "第 #{} 次：封包遺失 (Request timed out)",
                                                count
                                            ),
                                        );
                                    }
                                    ctx_clone.request_repaint();
                                    std::thread::sleep(Duration::from_millis(800));
                                }
                            });
                        }
                    }

                    if secondary_button(ui, "清除紀錄", Vec2::new(100.0, 36.0)).clicked() {
                        self.ping_samples.lock().unwrap().clear();
                        self.ping_alerts.lock().unwrap().clear();
                    }
                },
            );
        });

        ui.add_space(14.0);

        let samples = self.ping_samples.lock().unwrap().clone();
        let total = samples.len();
        let ok_vals: Vec<f32> = samples.iter().filter_map(|s| s.rtt_ms).collect();
        let lost = total.saturating_sub(ok_vals.len());
        let loss_pct = if total > 0 {
            (lost as f32 / total as f32) * 100.0
        } else {
            0.0
        };
        let min_ms = ok_vals.iter().copied().fold(f32::INFINITY, f32::min);
        let max_ms = ok_vals.iter().copied().fold(0.0_f32, f32::max);
        let avg_ms = if !ok_vals.is_empty() {
            ok_vals.iter().sum::<f32>() / ok_vals.len() as f32
        } else {
            0.0
        };
        let jitter = if ok_vals.len() >= 2 {
            let sum_diff: f32 = ok_vals.windows(2).map(|w| (w[1] - w[0]).abs()).sum();
            sum_diff / (ok_vals.len() - 1) as f32
        } else {
            0.0
        };

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("樣本數：{}", total)).strong());
                ui.add_space(16.0);
                ui.label(
                    RichText::new(format!(
                        "最小：{:.1} ms",
                        if min_ms.is_finite() { min_ms } else { 0.0 }
                    ))
                    .color(SUCCESS_COLOR)
                    .strong(),
                );
                ui.add_space(16.0);
                ui.label(
                    RichText::new(format!("平均：{:.1} ms", avg_ms))
                        .color(PRIMARY)
                        .strong(),
                );
                ui.add_space(16.0);
                ui.label(
                    RichText::new(format!("最大：{:.1} ms", max_ms))
                        .color(WARN_COLOR)
                        .strong(),
                );
                ui.add_space(16.0);
                ui.label(RichText::new(format!("抖動：{:.1} ms", jitter)).strong());
                ui.add_space(16.0);
                let loss_color = if loss_pct > 0.0 {
                    DANGER_COLOR
                } else {
                    SUCCESS_COLOR
                };
                ui.label(
                    RichText::new(format!("遺失率：{:.1}%", loss_pct))
                        .color(loss_color)
                        .strong(),
                );
            });

            ui.add_space(12.0);

            let desired = Vec2::new(ui.available_width(), 190.0);
            let (rect, _resp) = ui.allocate_exact_size(desired, egui::Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, Rounding::same(8.0), Color32::from_rgb(248, 250, 252));
            painter.rect_stroke(
                rect,
                Rounding::same(8.0),
                Stroke::new(1.0_f32, BORDER_COLOR),
            );

            if samples.len() >= 2 {
                let y_max = max_ms.max(self.ping_threshold_ms).max(50.0) * 1.15;
                let pad = 16.0;
                let plot = Rect::from_min_max(
                    Pos2::new(rect.left() + pad, rect.top() + pad),
                    Pos2::new(rect.right() - pad, rect.bottom() - pad),
                );
                let n = samples.len() as f32;
                let mut prev: Option<Pos2> = None;

                for (i, s) in samples.iter().enumerate() {
                    let x = plot.left() + (i as f32 / (n - 1.0).max(1.0)) * plot.width();
                    if let Some(ms) = s.rtt_ms {
                        let ratio = (ms / y_max).clamp(0.0, 1.0);
                        let y = plot.bottom() - ratio * plot.height();
                        let pt = Pos2::new(x, y);
                        if let Some(p) = prev {
                            painter.line_segment([p, pt], Stroke::new(2.2_f32, PRIMARY));
                        }
                        let dot_color = if ms > self.ping_threshold_ms {
                            DANGER_COLOR
                        } else {
                            PRIMARY
                        };
                        painter.circle_filled(pt, 3.0, dot_color);
                        prev = Some(pt);
                    } else {
                        painter.line_segment(
                            [Pos2::new(x, plot.top()), Pos2::new(x, plot.bottom())],
                            Stroke::new(2.0_f32, DANGER_COLOR),
                        );
                        prev = None;
                    }
                }
            } else {
                painter.text(
                    rect.center(),
                    egui::Align2::CENTER_CENTER,
                    "點擊「開始監控」以繪製即時延遲曲線",
                    egui::FontId::proportional(14.0),
                    TEXT_MUTED,
                );
            }
        });

        ui.add_space(14.0);

        let alerts = self.ping_alerts.lock().unwrap().clone();
        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("異常紀錄 (掉包 / 超過延遲門檻)")
                    .size(15.5)
                    .strong(),
            );
            ui.add_space(6.0);
            if alerts.is_empty() {
                ui.label(RichText::new("目前無異常紀錄").color(TEXT_MUTED));
            } else {
                egui::ScrollArea::vertical()
                    .max_height(140.0)
                    .show(ui, |ui| {
                        for a in alerts.iter().take(30) {
                            ui.label(RichText::new(a).color(DANGER_COLOR).size(13.5));
                        }
                    });
            }
        });
    }

    // ---------- 分頁 8：連線監控 (Netstat) & ARP / MTU 工具 ----------
    fn ui_netstat_tools(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(
            RichText::new("本機連線監控與進階診斷工具")
                .size(22.0)
                .strong(),
        );
        ui.label(
            RichText::new("包含 Netstat 視覺化、程式名稱反查、單一連線斷線／結束程式、報表匯出、ARP 衝突偵測與 MTU 測試")
                .size(13.5)
                .color(TEXT_MUTED),
        );
        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 40.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.label(RichText::new("ARP IP 衝突偵測").size(15.5).strong());
                    if primary_button(ui, "🛡 檢查 IP 衝突", Vec2::new(150.0, 34.0)).clicked()
                    {
                        let report = check_arp_conflicts();
                        *self.arp_conflict_report.lock().unwrap() = report;
                    }
                },
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(self.arp_conflict_report.lock().unwrap().as_str())
                    .size(13.5)
                    .color(TEXT_MUTED),
            );

            ui.add_space(10.0);
            ui.separator();
            ui.add_space(10.0);

            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 40.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.label(RichText::new("MTU 測試目標：").size(15.0).strong());
                    styled_text_edit(ui, &mut self.mtu_target, 180.0, 34.0, "例如 8.8.8.8");
                    let testing = *self.is_testing_mtu.lock().unwrap();
                    let (btn_label, btn_color) = if testing {
                        ("測試中…", SUCCESS_COLOR)
                    } else {
                        ("📏 偵測最佳 MTU", PRIMARY)
                    };
                    let resp = colored_button(ui, btn_label, btn_color, Vec2::new(160.0, 34.0));
                    if resp.clicked() && !testing {
                        let target = self.mtu_target.trim().to_string();
                        let res = Arc::clone(&self.mtu_result);
                        let flag = Arc::clone(&self.is_testing_mtu);
                        let ctx_clone = ctx.clone();

                        *flag.lock().unwrap() = true;
                        *res.lock().unwrap() = format!("正在對 {} 進行 MTU 探測...", target);
                        std::thread::spawn(move || {
                            let msg = detect_mtu(&target);
                            *res.lock().unwrap() = msg;
                            *flag.lock().unwrap() = false;
                            ctx_clone.request_repaint();
                        });
                    }
                },
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new(self.mtu_result.lock().unwrap().as_str())
                    .size(13.5)
                    .color(TEXT_MUTED),
            );
        });

        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.allocate_ui_with_layout(
                Vec2::new(ui.available_width(), 40.0),
                egui::Layout::left_to_right(egui::Align::Center),
                |ui| {
                    ui.label(
                        RichText::new("本機連接埠與連線監控 (Netstat)")
                            .size(16.0)
                            .strong(),
                    );
                    ui.add_space(12.0);
                    if primary_button(ui, "↻ 重新整理連線", Vec2::new(150.0, 34.0)).clicked()
                    {
                        *self.netstat_rows.lock().unwrap() = read_netstat();
                        self.netstat_action_msg.clear();
                        self.netstat_export_msg.clear();
                    }
                    ui.add_space(12.0);
                    ui.label(RichText::new("篩選：").size(14.5).strong());
                    styled_text_edit(
                        ui,
                        &mut self.netstat_filter,
                        220.0,
                        34.0,
                        "協定 / IP / PID / 程式名稱",
                    );

                    ui.add_space(4.0);
                    let quick_filters = [
                        ("全部", ""),
                        ("ESTABLISHED", "ESTABLISHED"),
                        ("LISTENING", "LISTENING"),
                        ("TIME_WAIT", "TIME_WAIT"),
                    ];
                    for (label, value) in quick_filters {
                        let is_active = self.netstat_filter.trim().eq_ignore_ascii_case(value);
                        let resp = if is_active {
                            primary_button(ui, label, Vec2::new(0.0, 32.0))
                        } else {
                            secondary_button(ui, label, Vec2::new(0.0, 32.0))
                        };
                        if resp.clicked() {
                            self.netstat_filter = value.to_string();
                        }
                    }
                },
            );

            if !self.netstat_action_msg.is_empty() {
                ui.add_space(6.0);
                let msg_color = if self.netstat_action_msg.starts_with('✅') {
                    SUCCESS_COLOR
                } else {
                    WARN_COLOR
                };
                ui.label(
                    RichText::new(&self.netstat_action_msg)
                        .size(13.5)
                        .color(msg_color),
                );
            }

            let rows = self.netstat_rows.lock().unwrap().clone();
            let filter = self.netstat_filter.trim().to_lowercase();
            let filtered: Vec<NetstatRow> = rows
                .into_iter()
                .filter(|r| {
                    filter.is_empty()
                        || r.proto.to_lowercase().contains(&filter)
                        || r.local_addr.to_lowercase().contains(&filter)
                        || r.foreign_addr.to_lowercase().contains(&filter)
                        || r.state.to_lowercase().contains(&filter)
                        || r.pid.contains(&filter)
                        || r.process_name.to_lowercase().contains(&filter)
                })
                .collect();

            if !filtered.is_empty() {
                ui.add_space(6.0);
                ui.allocate_ui_with_layout(
                    Vec2::new(ui.available_width(), 40.0),
                    egui::Layout::left_to_right(egui::Align::Center),
                    |ui| {
                        ui.label(
                            RichText::new(format!("匯出目前篩選結果 ({} 筆)：", filtered.len()))
                                .size(13.5)
                                .strong(),
                        );
                        if secondary_button(ui, "📄 匯出 .xlsx", Vec2::new(115.0, 30.0)).clicked()
                        {
                            if let Some(path) = rfd::FileDialog::new()
                                .set_file_name("Netstat連線監控報告.xlsx")
                                .add_filter("Excel 活頁簿", &["xlsx"])
                                .save_file()
                            {
                                self.netstat_export_msg =
                                    match export_netstat_to_xlsx(&filtered, &path) {
                                        Ok(_) => format!("✅ 已匯出 Excel：{}", path.display()),
                                        Err(e) => format!("❌ 匯出失敗：{}", e),
                                    };
                            }
                        }
                        if secondary_button(ui, "📊 匯出 .csv", Vec2::new(110.0, 30.0)).clicked()
                        {
                            if let Some(path) = rfd::FileDialog::new()
                                .set_file_name("Netstat連線監控報告.csv")
                                .add_filter("CSV 逗號分隔檔", &["csv"])
                                .save_file()
                            {
                                self.netstat_export_msg =
                                    match export_netstat_to_csv(&filtered, &path) {
                                        Ok(_) => format!("✅ 已匯出 CSV：{}", path.display()),
                                        Err(e) => format!("❌ 匯出失敗：{}", e),
                                    };
                            }
                        }
                        if secondary_button(ui, "📑 匯出 .pdf", Vec2::new(110.0, 30.0)).clicked()
                        {
                            if let Some(path) = rfd::FileDialog::new()
                                .set_file_name("Netstat連線監控報告.pdf")
                                .add_filter("PDF 文件", &["pdf"])
                                .save_file()
                            {
                                self.netstat_export_msg =
                                    match export_netstat_to_pdf(&filtered, &path) {
                                        Ok(_) => format!("✅ 已匯出 PDF：{}", path.display()),
                                        Err(e) => format!("❌ 匯出失敗：{}", e),
                                    };
                            }
                        }
                    },
                );
                if !self.netstat_export_msg.is_empty() {
                    let color = if self.netstat_export_msg.starts_with('✅') {
                        SUCCESS_COLOR
                    } else {
                        DANGER_COLOR
                    };
                    ui.label(
                        RichText::new(&self.netstat_export_msg)
                            .size(13.0)
                            .color(color),
                    );
                }
            }

            ui.add_space(10.0);

            if filtered.is_empty() && self.netstat_rows.lock().unwrap().is_empty() {
                ui.label(
                    RichText::new("點擊「重新整理連線」以載入本機目前的 TCP / UDP 連線")
                        .color(TEXT_MUTED),
                );
            } else {
                let mut need_refresh = false;
                egui::ScrollArea::both().max_height(360.0).show(ui, |ui| {
                    egui::Grid::new("netstat_grid")
                        .striped(true)
                        .spacing([18.0, 8.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new("協定").strong().color(TEXT_MUTED));
                            ui.label(RichText::new("本機位址").strong().color(TEXT_MUTED));
                            ui.label(RichText::new("外部位址").strong().color(TEXT_MUTED));
                            ui.label(RichText::new("狀態").strong().color(TEXT_MUTED));
                            ui.label(RichText::new("PID").strong().color(TEXT_MUTED));
                            ui.label(RichText::new("程式名稱").strong().color(TEXT_MUTED));
                            ui.label(RichText::new("操作").strong().color(TEXT_MUTED));
                            ui.end_row();

                            for r in filtered.iter().take(200) {
                                ui.label(RichText::new(&r.proto).monospace());
                                ui.label(RichText::new(&r.local_addr).monospace());
                                ui.label(RichText::new(&r.foreign_addr).monospace());
                                ui.label(RichText::new(&r.state));
                                ui.label(RichText::new(&r.pid).monospace());
                                ui.label(RichText::new(&r.process_name).color(PRIMARY));

                                ui.horizontal(|ui| {
                                    #[cfg(target_os = "windows")]
                                    if r.proto.eq_ignore_ascii_case("TCP")
                                        && r.state == "ESTABLISHED"
                                        && ui.small_button("✂ 斷線").clicked()
                                    {
                                        self.netstat_action_msg = match kill_single_tcp_connection(
                                            &r.local_addr,
                                            &r.foreign_addr,
                                        ) {
                                            Ok(_) => format!(
                                                "✅ 已切斷連線 {} -> {}",
                                                r.local_addr, r.foreign_addr
                                            ),
                                            Err(e) => format!("⚠ 斷線失敗：{}", e),
                                        };
                                        need_refresh = true;
                                    }

                                    let is_protected = is_protected_process(&r.process_name);
                                    if r.pid != "0" && r.pid != "-" && !is_protected {
                                        if ui.small_button("✖ 結束程式").clicked() {
                                            let out = if cfg!(target_os = "windows") {
                                                new_cmd("taskkill")
                                                    .args(["/F", "/PID", &r.pid])
                                                    .output()
                                            } else {
                                                new_cmd("kill").args(["-9", &r.pid]).output()
                                            };
                                            self.netstat_action_msg = match out {
                                                Ok(o) if o.status.success() => format!(
                                                    "✅ 已結束 PID {} ({})",
                                                    r.pid, r.process_name
                                                ),
                                                Ok(o) => format!(
                                                    "⚠ 無法結束：{}",
                                                    decode_cmd_output(&o.stderr).trim()
                                                ),
                                                Err(e) => format!("⚠ 執行失敗：{}", e),
                                            };
                                            need_refresh = true;
                                        }
                                    } else if is_protected {
                                        ui.label(
                                            RichText::new("系統保護").size(12.0).color(TEXT_MUTED),
                                        );
                                    }
                                });
                                ui.end_row();
                            }
                        });
                });

                if need_refresh {
                    *self.netstat_rows.lock().unwrap() = read_netstat();
                }
            }
        });
    }

    // ---------- 分頁 9：程式設計與授權聲明 ----------
    fn ui_about(&self, ui: &mut egui::Ui) {
        ui.label(RichText::new("程式設計與授權聲明").size(22.0).strong());
        ui.add_space(14.0);

        card_frame().show(ui, |ui| {
            ui.set_width(ui.available_width());

            ui.label(
                RichText::new("程式設計：新北市立正德國民中學 林明緯")
                    .size(19.0)
                    .strong()
                    .color(PRIMARY),
            );
            ui.add_space(4.0);
            ui.label(
                RichText::new("程式版本：0.2.1")
                    .size(16.0)
                    .strong()
                    .color(SUCCESS_COLOR),
            );

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(14.0);

            ui.label(
                RichText::new("開源授權條款 (MIT License)")
                    .size(16.5)
                    .strong(),
            );
            ui.add_space(8.0);
            ui.label(
                RichText::new("Copyright © 2026 林明緯 (Wei-jdjh)")
                    .size(15.5)
                    .strong()
                    .color(WARN_COLOR),
            );
            ui.add_space(12.0);

            ui.label(
                RichText::new("本軟體採用寬鬆的 MIT 授權條款 (MIT License) 釋出。").size(14.5),
            );
            ui.add_space(8.0);

            let terms = [
                "1. 允許事項：任何人皆可免費使用、複製、修改、合併、發布及散布本軟體與其原始碼（含個人與商業用途）。",
                "2. 唯一條件：在所有副本或實質部分中，必須保留上述著作權聲明與本授權聲明。",
                "3. 免責聲明：本軟體依「現況」提供，不附帶任何明示或默示保證；作者不對使用本軟體所生之任何損害負賠償責任。",
            ];
            for term in terms {
                ui.label(RichText::new(term).size(14.0).color(TEXT_MAIN));
                ui.add_space(4.0);
            }
        });
    }
}

// ---------- 編碼解碼工具 ----------

fn decode_cmd_output(bytes: &[u8]) -> String {
    if cfg!(target_os = "windows") {
        let (cow, _, _) = encoding_rs::BIG5.decode(bytes);
        cow.into_owned()
    } else {
        String::from_utf8_lossy(bytes).to_string()
    }
}

// ---------- 後端邏輯 ----------

fn is_protected_process(name: &str) -> bool {
    let lower = name.to_lowercase();
    matches!(
        lower.as_str(),
        "system"
            | "system idle process"
            | "svchost.exe"
            | "explorer.exe"
            | "csrss.exe"
            | "wininit.exe"
            | "services.exe"
            | "lsass.exe"
            | "smss.exe"
    )
}

#[cfg(target_os = "windows")]
fn kill_single_tcp_connection(local_addr: &str, foreign_addr: &str) -> Result<(), String> {
    #[repr(C)]
    struct MibTcpRow {
        dw_state: u32,
        dw_local_addr: u32,
        dw_local_port: u32,
        dw_remote_addr: u32,
        dw_remote_port: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn SetTcpEntry(p_tcp_row: *mut MibTcpRow) -> u32;
    }

    let local: SocketAddr = local_addr
        .parse()
        .map_err(|_| "僅支援 IPv4 連線".to_string())?;
    let remote: SocketAddr = foreign_addr
        .parse()
        .map_err(|_| "僅支援 IPv4 連線".to_string())?;

    let (SocketAddr::V4(l4), SocketAddr::V4(r4)) = (local, remote) else {
        return Err("僅支援 IPv4 連線".to_string());
    };

    let mut row = MibTcpRow {
        dw_state: 12, // MIB_TCP_STATE_DELETE_TCB
        dw_local_addr: u32::from_ne_bytes(l4.ip().octets()),
        dw_local_port: (l4.port().to_be() as u32),
        dw_remote_addr: u32::from_ne_bytes(r4.ip().octets()),
        dw_remote_port: (r4.port().to_be() as u32),
    };

    let ret = unsafe { SetTcpEntry(&mut row) };
    if ret == 0 {
        Ok(())
    } else if ret == 317 || ret == 5 {
        Err("權限不足，請右鍵「以系統管理員身分執行」本程式".to_string())
    } else {
        Err(format!("SetTcpEntry 失敗 (錯誤碼: {})", ret))
    }
}

fn get_ip_config_summary() -> Result<String, std::io::Error> {
    let output = if cfg!(target_os = "windows") {
        new_cmd("ipconfig").arg("/all").output()?
    } else {
        new_cmd("ifconfig").output()?
    };
    Ok(decode_cmd_output(&output.stdout))
}

fn find_default_gateway() -> Option<String> {
    let ipconfig = get_ip_config_summary().ok()?;
    let re_ip = regex::Regex::new(r"(\d{1,3}(?:\.\d{1,3}){3})").unwrap();
    for line in ipconfig.lines() {
        if line.contains("預設閘道") || line.contains("Default Gateway") {
            for cap in re_ip.find_iter(line) {
                let ip = cap.as_str();
                if ip != "0.0.0.0" && !ip.starts_with("127.") {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

fn ping_once_ms(target: &str) -> Option<f32> {
    let output = if cfg!(target_os = "windows") {
        new_cmd("ping")
            .args(["-n", "2", "-w", "1500", target])
            .output()
            .ok()?
    } else {
        new_cmd("ping")
            .args(["-c", "2", "-W", "1", target])
            .output()
            .ok()?
    };
    let text = decode_cmd_output(&output.stdout);
    let re_ms = regex::Regex::new(r"(?i)(?:時間|time)[<=](\d+(?:\.\d+)?)\s*ms").unwrap();
    if let Some(cap) = re_ms.captures(&text) {
        cap[1].parse::<f32>().ok()
    } else if text.contains("TTL=") || text.contains("ttl=") {
        Some(1.0)
    } else {
        None
    }
}

fn run_health_check(steps: Arc<Mutex<Vec<HealthStep>>>, ctx: egui::Context) {
    // 1. 本機 IP
    let local_ok = get_ip_config_summary()
        .map(|s| {
            let re = regex::Regex::new(r"IPv4[^:]*:\s*(\d{1,3}(?:\.\d{1,3}){3})").unwrap();
            let ips: Vec<String> = re
                .captures_iter(&s)
                .map(|c| c[1].to_string())
                .filter(|ip| !ip.starts_with("169.254.") && !ip.starts_with("127."))
                .collect();
            if ips.is_empty() {
                (
                    false,
                    "未偵測到有效的 IPv4 位址（可能僅有 APIPA 169.254.x.x）".to_string(),
                )
            } else {
                (true, format!("取得有效 IPv4：{}", ips.join(", ")))
            }
        })
        .unwrap_or((false, "無法讀取本機網路設定".to_string()));
    steps.lock().unwrap()[0].ok = Some(local_ok.0);
    steps.lock().unwrap()[0].detail = local_ok.1;
    ctx.request_repaint();

    // 2. 預設閘道
    let mut gw_failed = false;
    let gw_ip = find_default_gateway();
    if let Some(gw) = &gw_ip {
        if let Some(ms) = ping_once_ms(gw) {
            steps.lock().unwrap()[1].ok = Some(true);
            steps.lock().unwrap()[1].detail = format!("閘道 {} 回應正常 ({:.1} ms)", gw, ms);
        } else {
            gw_failed = true;
            steps.lock().unwrap()[1].ok = Some(false);
            steps.lock().unwrap()[1].detail =
                format!("無法 Ping 通預設閘道 {}（等待後續外網檢測確認）", gw);
        }
    } else {
        steps.lock().unwrap()[1].ok = Some(false);
        steps.lock().unwrap()[1].detail = "未設定預設閘道".to_string();
    }
    ctx.request_repaint();

    // 3. 外網 IP (8.8.8.8)
    let wan_ok = if let Some(ms) = ping_once_ms("8.8.8.8") {
        steps.lock().unwrap()[2].ok = Some(true);
        steps.lock().unwrap()[2].detail = format!("外網 8.8.8.8 連線正常 ({:.1} ms)", ms);
        true
    } else {
        steps.lock().unwrap()[2].ok = Some(false);
        steps.lock().unwrap()[2].detail =
            "無法連通外網 8.8.8.8（可能是 ISP 斷線或防火牆阻擋）".to_string();
        false
    };
    ctx.request_repaint();

    // 4. DNS 解析
    let dns_ok = std::net::ToSocketAddrs::to_socket_addrs(&("www.google.com", 443))
        .map(|mut addrs| addrs.next().map(|a| a.ip().to_string()))
        .ok()
        .flatten();
    if let Some(ip) = dns_ok {
        steps.lock().unwrap()[3].ok = Some(true);
        steps.lock().unwrap()[3].detail = format!("www.google.com 解析成功 -> {}", ip);
    } else {
        steps.lock().unwrap()[3].ok = Some(false);
        steps.lock().unwrap()[3].detail =
            "DNS 解析失敗，請前往「DNS 診斷」分頁檢查伺服器狀態".to_string();
    }
    ctx.request_repaint();

    // 5. HTTPS 網頁存取
    let rt = tokio::runtime::Runtime::new().unwrap();
    let http_res = rt.block_on(async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .build()
            .unwrap();
        client.get("https://www.google.com").send().await
    });
    let https_ok = match http_res {
        Ok(resp) => {
            steps.lock().unwrap()[4].ok = Some(true);
            steps.lock().unwrap()[4].detail = format!("HTTPS 連線成功 (HTTP {})", resp.status());
            true
        }
        Err(e) => {
            steps.lock().unwrap()[4].ok = Some(false);
            steps.lock().unwrap()[4].detail = format!("HTTPS 連線失敗：{}", e);
            false
        }
    };

    // 若閘道未回應 Ping，但外網 8.8.8.8 或 HTTPS 正常，將閘道狀態修正為正常並加註說明
    if gw_failed && (wan_ok || https_ok) {
        if let Some(gw) = gw_ip {
            let mut s = steps.lock().unwrap();
            s[1].ok = Some(true);
            s[1].detail = format!(
                "閘道 {} 未回應 Ping（可能設備阻擋或限速 ICMP），但外網連線正常",
                gw
            );
        }
    }
    ctx.request_repaint();
}

fn run_dns_comparison(domain: &str) -> Vec<DnsResult> {
    let servers = [
        ("本機預設 DNS", ""),
        ("Google Public DNS", "8.8.8.8"),
        ("Cloudflare DNS", "1.1.1.1"),
        ("中華電信 HiNet DNS", "168.95.1.1"),
    ];
    let re_ip = regex::Regex::new(r"(\d{1,3}(?:\.\d{1,3}){3})").unwrap();

    servers
        .iter()
        .map(|(name, server_ip)| {
            let start = Instant::now();
            let output = if server_ip.is_empty() {
                new_cmd("nslookup").arg(domain).output()
            } else {
                new_cmd("nslookup").args([domain, server_ip]).output()
            };
            let rtt_ms = start.elapsed().as_secs_f64() * 1000.0;

            match output {
                Ok(out) => {
                    let text = decode_cmd_output(&out.stdout);
                    let mut ips = Vec::new();
                    let mut after_name = false;
                    for line in text.lines() {
                        if line.contains("名稱") || line.contains("Name") {
                            after_name = true;
                        }
                        if after_name {
                            for cap in re_ip.find_iter(line) {
                                let ip = cap.as_str();
                                if ip != *server_ip && !ips.contains(&ip.to_string()) {
                                    ips.push(ip.to_string());
                                }
                            }
                        }
                    }
                    if ips.is_empty() {
                        DnsResult {
                            server_name: name.to_string(),
                            server_ip: if server_ip.is_empty() {
                                "預設".to_string()
                            } else {
                                server_ip.to_string()
                            },
                            rtt_ms,
                            answer: "未解析出 IP / 逾時".to_string(),
                            ok: false,
                        }
                    } else {
                        DnsResult {
                            server_name: name.to_string(),
                            server_ip: if server_ip.is_empty() {
                                "預設".to_string()
                            } else {
                                server_ip.to_string()
                            },
                            rtt_ms,
                            answer: ips.join(", "),
                            ok: true,
                        }
                    }
                }
                Err(e) => DnsResult {
                    server_name: name.to_string(),
                    server_ip: server_ip.to_string(),
                    rtt_ms,
                    answer: format!("執行失敗：{}", e),
                    ok: false,
                },
            }
        })
        .collect()
}

fn check_arp_conflicts() -> String {
    let Ok(out) = new_cmd("arp").arg("-a").output() else {
        return "無法執行 arp -a 指令".to_string();
    };
    let text = decode_cmd_output(&out.stdout);
    let re_ip = regex::Regex::new(r"(\d{1,3}(?:\.\d{1,3}){3})").unwrap();
    let re_mac = regex::Regex::new(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}").unwrap();

    let mut ip_to_macs: HashMap<String, HashSet<String>> = HashMap::new();
    for line in text.lines() {
        if let (Some(ip), Some(mac)) = (re_ip.find(line), re_mac.find(line)) {
            let mac_str = mac.as_str().to_lowercase();
            if mac_str == "ff-ff-ff-ff-ff-ff" || mac_str == "ff:ff:ff:ff:ff:ff" {
                continue;
            }
            ip_to_macs
                .entry(ip.as_str().to_string())
                .or_default()
                .insert(mac_str);
        }
    }

    let conflicts: Vec<String> = ip_to_macs
        .iter()
        .filter(|(_, macs)| macs.len() > 1)
        .map(|(ip, macs)| {
            let list: Vec<&String> = macs.iter().collect();
            format!("IP {} 對應到多個 MAC: {:?}", ip, list)
        })
        .collect();

    if conflicts.is_empty() {
        format!(
            "✅ 目前本機 ARP 表共有 {} 筆有效記錄，未發現 IP 衝突。",
            ip_to_macs.len()
        )
    } else {
        format!("⚠ 偵測到疑似 IP 衝突：\n{}", conflicts.join("\n"))
    }
}

fn detect_mtu(target: &str) -> String {
    let sizes = [1472, 1464, 1452, 1432, 1400, 1360, 1280];
    for &payload in &sizes {
        let out = if cfg!(target_os = "windows") {
            new_cmd("ping")
                .args([
                    "-n",
                    "1",
                    "-w",
                    "500",
                    "-f",
                    "-l",
                    &payload.to_string(),
                    target,
                ])
                .output()
        } else {
            new_cmd("ping")
                .args([
                    "-c",
                    "1",
                    "-W",
                    "1",
                    "-M",
                    "do",
                    "-s",
                    &payload.to_string(),
                    target,
                ])
                .output()
        };
        if let Ok(o) = out {
            let text = decode_cmd_output(&o.stdout);
            if text.contains("TTL=") || text.contains("ttl=") {
                return format!(
                    "✅ 測試完成！封包最大資料量為 {} bytes，建議最佳 MTU = {}（含 28 bytes IP/ICMP 標頭）",
                    payload,
                    payload + 28
                );
            }
        }
    }
    "⚠ 所有測試大小皆未能順利通過（可能目標阻擋 ICMP 或網路異常）".to_string()
}

fn read_netstat() -> Vec<NetstatRow> {
    // 透過 sysinfo 0.31.4 建立 PID -> 程式名稱 的對照表
    let mut sys = sysinfo::System::new();
    sys.refresh_processes(sysinfo::ProcessesToUpdate::All);
    let pid_map: HashMap<String, String> = sys
        .processes()
        .iter()
        .map(|(pid, proc_)| {
            (
                pid.as_u32().to_string(),
                proc_.name().to_string_lossy().to_string(),
            )
        })
        .collect();

    let out = if cfg!(target_os = "windows") {
        new_cmd("netstat").args(["-ano"]).output()
    } else {
        new_cmd("netstat").args(["-an"]).output()
    };
    let mut rows = Vec::new();
    let Ok(o) = out else {
        return rows;
    };
    let text = decode_cmd_output(&o.stdout);

    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4
            && (parts[0] == "TCP"
                || parts[0] == "UDP"
                || parts[0].starts_with("tcp")
                || parts[0].starts_with("udp"))
        {
            let proto = parts[0].to_string();
            let local_addr = parts[1].to_string();
            let foreign_addr = parts[2].to_string();
            let (state, pid) = if parts[0].eq_ignore_ascii_case("UDP") {
                (
                    "-".to_string(),
                    parts.get(3).copied().unwrap_or("-").to_string(),
                )
            } else {
                (
                    parts[3].to_string(),
                    parts.get(4).copied().unwrap_or("-").to_string(),
                )
            };
            let process_name = if pid == "0" {
                "System Idle Process".to_string()
            } else {
                pid_map
                    .get(&pid)
                    .cloned()
                    .unwrap_or_else(|| "未知 / 已結束".to_string())
            };
            rows.push(NetstatRow {
                proto,
                local_addr,
                foreign_addr,
                state,
                pid,
                process_name,
            });
        }
    }
    rows
}

fn send_wol(mac_str: &str) -> Result<(), String> {
    let hex: String = mac_str.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() != 12 {
        return Err("MAC 位址格式無效".to_string());
    }
    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    let mut packet = [0xFFu8; 102];
    for i in 0..16 {
        packet[6 + i * 6..6 + (i + 1) * 6].copy_from_slice(&mac);
    }
    let socket = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    socket.set_broadcast(true).map_err(|e| e.to_string())?;
    socket
        .send_to(&packet, "255.255.255.255:9")
        .map_err(|e| e.to_string())?;
    Ok(())
}

fn run_speed_or_latency_test(site: &SpeedSite) -> String {
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap();

        if *site == SpeedSite::Cloudflare {
            let start = Instant::now();
            match client
                .get("https://speed.cloudflare.com/__down?bytes=10000000")
                .send()
                .await
            {
                Ok(resp) => {
                    if let Ok(bytes) = resp.bytes().await {
                        let secs = start.elapsed().as_secs_f64();
                        let mbps = (bytes.len() as f64 * 8.0) / secs / 1_000_000.0;
                        return format!(
                            "Cloudflare 內建下載測速完成\n\n下載檔案大小：{:.2} MB\n測速耗時：{:.2} 秒\n預估下載速度：{:.2} Mbps",
                            bytes.len() as f64 / 1_000_000.0,
                            secs,
                            mbps
                        );
                    }
                }
                Err(e) => return format!("Cloudflare 測速失敗：{}", e),
            }
        }

        let start = Instant::now();
        match client.get(site.url()).send().await {
            Ok(resp) => {
                let rtt = start.elapsed().as_secs_f64() * 1000.0;
                format!(
                    "{} ({})\n\nHTTP 狀態：{}\n伺服器連線延遲：{:.1} ms\n\n提示：此平台使用動態網頁測速引擎，請點擊「在瀏覽器中開啟該測速網站」以取得完整雙向頻寬報告。",
                    site.label(),
                    site.host(),
                    resp.status(),
                    rtt
                )
            }
            Err(e) => format!("無法連線至 {}：{}", site.label(), e),
        }
    })
}

fn run_traceroute(target: &str) -> Vec<TraceHop> {
    let output = if cfg!(target_os = "windows") {
        new_cmd("tracert").args(["-d", "-h", "20", target]).output()
    } else {
        new_cmd("traceroute")
            .args(["-n", "-m", "20", target])
            .output()
    };

    let mut hops = Vec::new();
    let Ok(out) = output else {
        return hops;
    };
    let text = decode_cmd_output(&out.stdout);

    let re_ip = regex::Regex::new(r"(\d{1,3}(?:\.\d{1,3}){3})").unwrap();
    let re_ms = regex::Regex::new(r"(\d+(?:\.\d+)?)\s*ms").unwrap();

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || !trimmed.chars().next().unwrap_or(' ').is_ascii_digit() {
            continue;
        }
        if let Some(ip_cap) = re_ip.captures(trimmed) {
            let ip = ip_cap[1].to_string();
            let rtt_ms = re_ms
                .captures_iter(trimmed)
                .filter_map(|c| c[1].parse::<f32>().ok())
                .fold(0.0_f32, f32::max);
            hops.push(TraceHop {
                hop: hops.len() + 1,
                ip,
                rtt_ms,
                is_bottleneck: false,
            });
        } else if idx > 0 && trimmed.contains('*') {
            hops.push(TraceHop {
                hop: hops.len() + 1,
                ip: "* (逾時未回應)".to_string(),
                rtt_ms: 0.0,
                is_bottleneck: false,
            });
        }
    }

    let mut max_jump = 0.0_f32;
    let mut bottleneck_idx = None;
    for i in 1..hops.len() {
        if hops[i].rtt_ms > 0.0 && hops[i - 1].rtt_ms > 0.0 {
            let jump = hops[i].rtt_ms - hops[i - 1].rtt_ms;
            if jump > max_jump && jump > 20.0 {
                max_jump = jump;
                bottleneck_idx = Some(i);
            }
        }
    }
    if let Some(i) = bottleneck_idx {
        hops[i].is_bottleneck = true;
    }
    hops
}

fn ping_hostname_and_ttl(ip: &str) -> (String, Option<u8>) {
    let output = if cfg!(target_os = "windows") {
        new_cmd("ping")
            .args(["-a", "-n", "1", "-w", "200", ip])
            .output()
    } else {
        new_cmd("ping").args(["-c", "1", "-W", "1", ip]).output()
    };

    let Ok(out) = output else {
        return ("未知".to_string(), None);
    };
    let text = decode_cmd_output(&out.stdout);

    let re_ttl = regex::Regex::new(r"(?i)ttl=(\d+)").unwrap();
    let ttl = re_ttl.captures(&text).and_then(|c| c[1].parse::<u8>().ok());

    let mut hostname = "未知".to_string();
    if let Some(first_line) = text.lines().find(|l| !l.trim().is_empty()) {
        let re_host = regex::Regex::new(r"(?i)Ping(?:ing)?\s+([^\s\[]+)\s+\[").unwrap();
        if let Some(cap) = re_host.captures(first_line) {
            let name = cap[1].trim();
            if name != ip {
                hostname = name.to_string();
            }
        }
    }

    (hostname, ttl)
}

fn guess_os(ttl: Option<u8>, open_ports: &[u16]) -> String {
    let has_smb = open_ports.contains(&445);
    let has_rdp = open_ports.contains(&3389);
    let has_ssh = open_ports.contains(&22);

    if has_rdp || has_smb {
        return "Windows".to_string();
    }
    if let Some(t) = ttl {
        if t <= 64 {
            return if has_ssh {
                "Linux / macOS".to_string()
            } else {
                "Linux / 網通或行動設備".to_string()
            };
        } else if t <= 128 {
            return "Windows".to_string();
        } else {
            return "網路設備 (Router/Switch)".to_string();
        }
    }
    if has_ssh {
        "Linux / Unix / 網通設備".to_string()
    } else if open_ports.contains(&80) || open_ports.contains(&443) {
        "網通 / 嵌入式設備 (Web)".to_string()
    } else {
        "未知".to_string()
    }
}

fn run_lan_scan(prefix: &str, start: u8, end: u8) -> Vec<LanHost> {
    let common_ports: &[(u16, &str)] = &[
        (21, "FTP"),
        (22, "SSH/sFTP"),
        (23, "Telnet"),
        (80, "HTTP"),
        (443, "HTTPS"),
        (445, "SMB"),
        (3389, "RDP"),
        (8080, "HTTP-Alt"),
    ];

    let arp_table = read_arp_table();
    let ips: Vec<u8> = (start..=end).collect();
    let mut all_hosts = Vec::new();

    // 改為每批最多 16 個執行緒，避免瞬間爆發大量連線被防毒誤判為 Port Scan 攻擊
    for chunk in ips.chunks(16) {
        let mut handles = Vec::new();
        for &i in chunk {
            let ip_str = format!("{}.{}", prefix, i);
            let mac = arp_table
                .get(&ip_str)
                .cloned()
                .unwrap_or_else(|| "未知 (需同網段ARP)".to_string());

            let handle = std::thread::spawn(move || {
                let mut open_services = Vec::new();
                let mut open_ports = Vec::new();
                if let Ok(ipv4) = ip_str.parse::<Ipv4Addr>() {
                    for &(port, name) in common_ports {
                        let addr = SocketAddr::new(IpAddr::V4(ipv4), port);
                        if TcpStream::connect_timeout(&addr, Duration::from_millis(120)).is_ok() {
                            open_services.push(format!("{} ({})", name, port));
                            open_ports.push(port);
                        }
                    }
                }

                if !open_services.is_empty() || !mac.starts_with("未知") {
                    let (hostname, ttl) = ping_hostname_and_ttl(&ip_str);
                    let os_guess = guess_os(ttl, &open_ports);
                    Some(LanHost {
                        ip: ip_str,
                        hostname,
                        os_guess,
                        mac,
                        services: open_services,
                        open_ports,
                    })
                } else {
                    None
                }
            });
            handles.push(handle);
        }

        for h in handles {
            if let Ok(Some(host)) = h.join() {
                all_hosts.push(host);
            }
        }
        // 每批之間稍作停頓，降低網路防護與防毒行為監控的警報率
        std::thread::sleep(Duration::from_millis(30));
    }

    all_hosts
}

fn read_arp_table() -> HashMap<String, String> {
    let mut map = HashMap::new();
    if let Ok(out) = new_cmd("arp").arg("-a").output() {
        let text = decode_cmd_output(&out.stdout);
        let re_ip = regex::Regex::new(r"(\d{1,3}(?:\.\d{1,3}){3})").unwrap();
        let re_mac = regex::Regex::new(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}").unwrap();
        for line in text.lines() {
            if let (Some(ip), Some(mac)) = (re_ip.find(line), re_mac.find(line)) {
                map.insert(ip.as_str().to_string(), mac.as_str().to_string());
            }
        }
    }
    map
}

// ---------- 匯出功能 (.csv / .xlsx / .pdf) ----------

fn export_to_csv(hosts: &[LanHost], path: &std::path::Path) -> Result<(), String> {
    let mut file = File::create(path).map_err(|e| e.to_string())?;
    file.write_all(&[0xEF, 0xBB, 0xBF])
        .map_err(|e| e.to_string())?;
    writeln!(
        file,
        "IP 位址,電腦名稱,作業系統 (推估),MAC 位址,開放的常見服務"
    )
    .map_err(|e| e.to_string())?;

    for h in hosts {
        writeln!(
            file,
            "\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"",
            h.ip,
            h.hostname,
            h.os_guess,
            h.mac,
            h.services.join(" / ")
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn export_to_xlsx(hosts: &[LanHost], path: &std::path::Path) -> Result<(), String> {
    let mut workbook = Workbook::new();
    let worksheet = workbook.add_worksheet();
    let header_format = Format::new().set_bold();
    let headers = [
        "IP 位址",
        "電腦名稱",
        "作業系統 (推估)",
        "MAC 位址",
        "開放的常見服務",
    ];
    for (col, h) in headers.iter().enumerate() {
        worksheet
            .write_string_with_format(0, col as u16, *h, &header_format)
            .map_err(|e| e.to_string())?;
    }
    for (row_idx, h) in hosts.iter().enumerate() {
        let r = (row_idx + 1) as u32;
        worksheet
            .write_string(r, 0, &h.ip)
            .map_err(|e| e.to_string())?;
        worksheet
            .write_string(r, 1, &h.hostname)
            .map_err(|e| e.to_string())?;
        worksheet
            .write_string(r, 2, &h.os_guess)
            .map_err(|e| e.to_string())?;
        worksheet
            .write_string(r, 3, &h.mac)
            .map_err(|e| e.to_string())?;
        worksheet
            .write_string(r, 4, h.services.join(" / "))
            .map_err(|e| e.to_string())?;
    }
    worksheet.autofit();
    workbook.save(path).map_err(|e| e.to_string())?;
    Ok(())
}

fn load_pdf_font(doc: &printpdf::PdfDocumentReference) -> Result<IndirectFontRef, String> {
    let font_paths = [
        "C:\\Windows\\Fonts\\msjh.ttc",
        "C:\\Windows\\Fonts\\kaiu.ttf",
        "/System/Library/Fonts/PingFang.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
    ];
    for path in font_paths {
        if let Ok(data) = std::fs::read(path) {
            if let Ok(font) = doc.add_external_font(std::io::Cursor::new(data)) {
                return Ok(font);
            }
        }
    }
    Err("找不到可用的系統中文字型".to_string())
}

fn export_to_pdf(hosts: &[LanHost], path: &std::path::Path) -> Result<(), String> {
    let (doc, page1, layer1) =
        PdfDocument::new("區域網路掃瞄結果", Mm(297.0), Mm(210.0), "Layer 1");
    let font = load_pdf_font(&doc)?;

    let mut current_layer = doc.get_page(page1).get_layer(layer1);
    current_layer.use_text(
        "區域網路掃瞄報告 (Wei的網路小工具)",
        16.0,
        Mm(15.0),
        Mm(195.0),
        &font,
    );

    let header_line = format!(
        "{:<16} | {:<18} | {:<20} | {:<18} | {}",
        "IP 位址", "電腦名稱", "作業系統", "MAC 位址", "開放服務"
    );
    current_layer.use_text(&header_line, 9.5, Mm(15.0), Mm(183.0), &font);

    let mut y = 175.0_f32;
    for h in hosts {
        if y < 18.0 {
            let (page, layer) = doc.add_page(Mm(297.0), Mm(210.0), "Layer 1");
            current_layer = doc.get_page(page).get_layer(layer);
            y = 192.0;
        }
        let line = format!(
            "{:<16} | {:<18} | {:<20} | {:<18} | {}",
            h.ip,
            h.hostname,
            h.os_guess,
            h.mac,
            h.services.join(", ")
        );
        current_layer.use_text(&line, 8.5, Mm(15.0), Mm(y), &font);
        y -= 7.0;
    }

    let file = File::create(path).map_err(|e| e.to_string())?;
    doc.save(&mut BufWriter::new(file))
        .map_err(|e| e.to_string())?;
    Ok(())
}

// ---------- Netstat 報告匯出 (.csv / .xlsx / .pdf) ----------

fn export_netstat_to_csv(rows: &[NetstatRow], path: &std::path::Path) -> Result<(), String> {
    let mut file = File::create(path).map_err(|e| e.to_string())?;
    // 寫入 UTF-8 BOM，讓 Excel 開啟中文不亂碼
    file.write_all(&[0xEF, 0xBB, 0xBF])
        .map_err(|e| e.to_string())?;
    writeln!(file, "協定,本機位址,外部位址,狀態,PID,程式名稱").map_err(|e| e.to_string())?;

    for r in rows {
        writeln!(
            file,
            "\"{}\",\"{}\",\"{}\",\"{}\",\"{}\",\"{}\"",
            r.proto, r.local_addr, r.foreign_addr, r.state, r.pid, r.process_name
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn export_netstat_to_xlsx(rows: &[NetstatRow], path: &std::path::Path) -> Result<(), String> {
    let mut workbook = Workbook::new();
    let worksheet = workbook.add_worksheet();
    let header_format = Format::new().set_bold();
    let headers = ["協定", "本機位址", "外部位址", "狀態", "PID", "程式名稱"];
    for (col, h) in headers.iter().enumerate() {
        worksheet
            .write_string_with_format(0, col as u16, *h, &header_format)
            .map_err(|e| e.to_string())?;
    }
    for (row_idx, r_data) in rows.iter().enumerate() {
        let r = (row_idx + 1) as u32;
        worksheet
            .write_string(r, 0, &r_data.proto)
            .map_err(|e| e.to_string())?;
        worksheet
            .write_string(r, 1, &r_data.local_addr)
            .map_err(|e| e.to_string())?;
        worksheet
            .write_string(r, 2, &r_data.foreign_addr)
            .map_err(|e| e.to_string())?;
        worksheet
            .write_string(r, 3, &r_data.state)
            .map_err(|e| e.to_string())?;
        worksheet
            .write_string(r, 4, &r_data.pid)
            .map_err(|e| e.to_string())?;
        worksheet
            .write_string(r, 5, &r_data.process_name)
            .map_err(|e| e.to_string())?;
    }
    worksheet.autofit();
    workbook.save(path).map_err(|e| e.to_string())?;
    Ok(())
}

fn export_netstat_to_pdf(rows: &[NetstatRow], path: &std::path::Path) -> Result<(), String> {
    let (doc, page1, layer1) =
        PdfDocument::new("Netstat 連線監控報告", Mm(297.0), Mm(210.0), "Layer 1");
    let font = load_pdf_font(&doc)?;

    let mut current_layer = doc.get_page(page1).get_layer(layer1);
    current_layer.use_text(
        "本機連接埠與連線監控報告 - Netstat (Wei的網路小工具)",
        16.0,
        Mm(15.0),
        Mm(195.0),
        &font,
    );

    let header_line = format!(
        "{:<6} | {:<24} | {:<24} | {:<13} | {:<7} | {}",
        "協定", "本機位址", "外部位址", "狀態", "PID", "程式名稱"
    );
    current_layer.use_text(&header_line, 9.0, Mm(15.0), Mm(183.0), &font);

    let mut y = 175.0_f32;
    for r in rows {
        if y < 18.0 {
            let (page, layer) = doc.add_page(Mm(297.0), Mm(210.0), "Layer 1");
            current_layer = doc.get_page(page).get_layer(layer);
            y = 192.0;
        }
        let line = format!(
            "{:<6} | {:<24} | {:<24} | {:<13} | {:<7} | {}",
            r.proto, r.local_addr, r.foreign_addr, r.state, r.pid, r.process_name
        );
        current_layer.use_text(&line, 8.0, Mm(15.0), Mm(y), &font);
        y -= 6.5;
    }

    let file = File::create(path).map_err(|e| e.to_string())?;
    doc.save(&mut BufWriter::new(file))
        .map_err(|e| e.to_string())?;
    Ok(())
}

// ---------- 載入視窗與工作列圖示 ----------

fn load_app_icon() -> egui::IconData {
    let icon_bytes = include_bytes!("../net_swiss_knife.ico");
    let img = image::load_from_memory(icon_bytes)
        .expect("無法載入 net_swiss_knife.ico")
        .into_rgba8();
    let (width, height) = img.dimensions();
    egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 740.0])
            .with_min_inner_size([900.0, 580.0])
            .with_icon(load_app_icon()),
        ..Default::default()
    };

    eframe::run_native(
        "Wei的網路小工具",
        options,
        Box::new(|cc| {
            setup_chinese_fonts_and_style(&cc.egui_ctx);
            Ok(Box::new(NetToolApp::default()))
        }),
    )
}
