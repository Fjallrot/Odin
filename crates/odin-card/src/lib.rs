use anyhow::Result;
use egui::{Color32, CornerRadius, FontId, Frame, Margin, RichText, Stroke, Vec2};
use odin_core::ipc::{ApprovalDecision, IpcRequest, IpcResponse};
use odin_core::policy::{ActionKind, ApprovalRequest, LeaseScope, RiskLevel};
use odin_core::transport;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const CARD_WIDTH: f32 = 388.0;

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SystemAccent {
    Graphite,
    Red,
    Orange,
    Yellow,
    Green,
    Blue,
    Purple,
    Pink,
    Custom(u8, u8, u8),
}

impl SystemAccent {
    /// Reads the user's platform accent color (macOS Appearance or Windows DWM Registry).
    fn detect() -> Self {
        #[cfg(target_os = "macos")]
        {
            if let Ok(out) = std::process::Command::new("defaults")
                .args(["read", "-g", "AppleAccentColor"])
                .output()
            {
                if out.status.success() {
                    let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
                    return match val.as_str() {
                        "-1" => SystemAccent::Graphite,
                        "0" => SystemAccent::Red,
                        "1" => SystemAccent::Orange,
                        "2" => SystemAccent::Yellow,
                        "3" => SystemAccent::Green,
                        "4" => SystemAccent::Blue,
                        "5" => SystemAccent::Purple,
                        "6" => SystemAccent::Pink,
                        _ => SystemAccent::Blue,
                    };
                }
            }
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            if let Ok(out) = std::process::Command::new("reg")
                .args([
                    "query",
                    r"HKCU\Software\Microsoft\Windows\DWM",
                    "/v",
                    "AccentColor",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                if out.status.success() {
                    let stdout = String::from_utf8_lossy(&out.stdout);
                    if let Some(hex) = stdout
                        .split_whitespace()
                        .find(|tok| tok.starts_with("0x") || tok.starts_with("0X"))
                    {
                        if let Ok(abgr) = u32::from_str_radix(&hex[2..], 16) {
                            let r = (abgr & 0xFF) as u8;
                            let g = ((abgr >> 8) & 0xFF) as u8;
                            let b = ((abgr >> 16) & 0xFF) as u8;
                            return SystemAccent::Custom(r, g, b);
                        }
                    }
                }
            }
        }
        SystemAccent::Blue
    }

    /// Platform system accent color adapted for Light vs Dark mode.
    fn color(self, dark: bool) -> Color32 {
        match (self, dark) {
            (SystemAccent::Custom(r, g, b), _) => Color32::from_rgb(r, g, b),
            (SystemAccent::Graphite, false) => Color32::from_rgb(120, 120, 128),
            (SystemAccent::Graphite, true) => Color32::from_rgb(152, 152, 157),
            (SystemAccent::Red, false) => Color32::from_rgb(255, 59, 48),
            (SystemAccent::Red, true) => Color32::from_rgb(255, 69, 58),
            (SystemAccent::Orange, false) => Color32::from_rgb(245, 130, 0),
            (SystemAccent::Orange, true) => Color32::from_rgb(255, 159, 10),
            (SystemAccent::Yellow, false) => Color32::from_rgb(218, 165, 0),
            (SystemAccent::Yellow, true) => Color32::from_rgb(255, 214, 10),
            (SystemAccent::Green, false) => Color32::from_rgb(40, 167, 69),
            (SystemAccent::Green, true) => Color32::from_rgb(48, 209, 88),
            (SystemAccent::Blue, false) => Color32::from_rgb(0, 122, 255),
            (SystemAccent::Blue, true) => Color32::from_rgb(10, 132, 255),
            (SystemAccent::Purple, false) => Color32::from_rgb(175, 82, 222),
            (SystemAccent::Purple, true) => Color32::from_rgb(191, 90, 242),
            (SystemAccent::Pink, false) => Color32::from_rgb(255, 45, 85),
            (SystemAccent::Pink, true) => Color32::from_rgb(255, 55, 95),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PlatformPalette {
    dark: bool,
    card_bg: Color32,
    surface_bg: Color32,
    surface_border: Color32,
    text_primary: Color32,
    text_secondary: Color32,
    text_muted: Color32,
    btn_secondary_bg: Color32,
    btn_secondary_hover: Color32,
    btn_secondary_active: Color32,
    btn_secondary_border: Color32,
    accent: Color32,
    accent_fg: Color32,
    accent_soft_bg: Color32,
    deny_bg: Color32,
    deny_fg: Color32,
    diff_add: Color32,
    diff_del: Color32,
    cmd_text: Color32,
    input_bg: Color32,
}

impl PlatformPalette {
    fn from_mode(dark: bool, system_accent: SystemAccent) -> Self {
        let accent = system_accent.color(dark);
        let accent_fg = contrasting_text(accent);

        if dark {
            Self {
                dark: true,
                card_bg: Color32::from_rgba_unmultiplied(38, 38, 40, 240),
                surface_bg: Color32::from_rgb(28, 28, 30),
                surface_border: Color32::from_rgba_unmultiplied(255, 255, 255, 28),
                text_primary: Color32::from_rgb(245, 245, 247),
                text_secondary: Color32::from_rgb(209, 209, 214),
                text_muted: Color32::from_rgb(142, 142, 147),
                btn_secondary_bg: Color32::from_rgb(56, 56, 60),
                btn_secondary_hover: Color32::from_rgb(72, 72, 76),
                btn_secondary_active: Color32::from_rgb(84, 84, 88),
                btn_secondary_border: Color32::from_rgba_unmultiplied(255, 255, 255, 32),
                accent,
                accent_fg,
                accent_soft_bg: blend(Color32::from_rgb(38, 38, 40), accent, 0.16),
                deny_bg: Color32::from_rgb(185, 38, 38),
                deny_fg: Color32::WHITE,
                diff_add: Color32::from_rgb(52, 211, 153),
                diff_del: Color32::from_rgb(248, 113, 113),
                cmd_text: Color32::from_rgb(253, 224, 71),
                input_bg: Color32::from_rgb(28, 28, 30),
            }
        } else {
            Self {
                dark: false,
                card_bg: Color32::from_rgba_unmultiplied(246, 246, 247, 245),
                surface_bg: Color32::from_rgb(235, 235, 238),
                surface_border: Color32::from_rgba_unmultiplied(0, 0, 0, 24),
                text_primary: Color32::from_rgb(28, 28, 30),
                text_secondary: Color32::from_rgb(60, 60, 67),
                text_muted: Color32::from_rgb(110, 110, 115),
                btn_secondary_bg: Color32::from_rgb(229, 229, 234),
                btn_secondary_hover: Color32::from_rgb(214, 214, 220),
                btn_secondary_active: Color32::from_rgb(199, 199, 204),
                btn_secondary_border: Color32::from_rgba_unmultiplied(0, 0, 0, 26),
                accent,
                accent_fg,
                accent_soft_bg: blend(Color32::from_rgb(246, 246, 247), accent, 0.12),
                deny_bg: Color32::from_rgb(220, 38, 38),
                deny_fg: Color32::WHITE,
                diff_add: Color32::from_rgb(21, 128, 61),
                diff_del: Color32::from_rgb(185, 28, 28),
                cmd_text: Color32::from_rgb(161, 98, 7),
                input_bg: Color32::WHITE,
            }
        }
    }

    fn risk_color(&self, risk: RiskLevel) -> Color32 {
        match (risk, self.dark) {
            (RiskLevel::Low, _) => self.accent,
            (RiskLevel::Medium, true) => Color32::from_rgb(245, 158, 11),
            (RiskLevel::Medium, false) => Color32::from_rgb(217, 119, 6),
            (RiskLevel::High, true) => Color32::from_rgb(251, 113, 133),
            (RiskLevel::High, false) => Color32::from_rgb(225, 29, 72),
            (RiskLevel::Critical, true) => Color32::from_rgb(239, 68, 68),
            (RiskLevel::Critical, false) => Color32::from_rgb(220, 38, 38),
        }
    }

    fn border_color(&self, risk: RiskLevel) -> (f32, Color32) {
        match risk {
            // Subtle native hairline border so normal cards blend cleanly into macOS
            RiskLevel::Low | RiskLevel::Medium => (1.0_f32, self.surface_border),
            // Clear visual ring only for High/Critical safety warnings
            RiskLevel::High | RiskLevel::Critical => (1.5_f32, self.risk_color(risk)),
        }
    }
}

fn contrasting_text(bg: Color32) -> Color32 {
    let luma = 0.299 * bg.r() as f32 + 0.587 * bg.g() as f32 + 0.114 * bg.b() as f32;
    if luma > 165.0 {
        Color32::from_rgb(18, 22, 31)
    } else {
        Color32::WHITE
    }
}

fn blend(base: Color32, tint: Color32, alpha: f32) -> Color32 {
    let inv = 1.0 - alpha;
    Color32::from_rgb(
        (base.r() as f32 * inv + tint.r() as f32 * alpha) as u8,
        (base.g() as f32 * inv + tint.g() as f32 * alpha) as u8,
        (base.b() as f32 * inv + tint.b() as f32 * alpha) as u8,
    )
}

fn detect_initial_dark_mode() -> bool {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("defaults")
            .args(["read", "-g", "AppleInterfaceStyle"])
            .output()
        {
            return out.status.success()
                && String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .eq_ignore_ascii_case("Dark");
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(out) = std::process::Command::new("reg")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
                "/v",
                "AppsUseLightTheme",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            if out.status.success() {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if stdout.contains("0x1") {
                    return false;
                }
                if stdout.contains("0x0") {
                    return true;
                }
            }
        }
    }
    true
}

/// Displays a compact, noticeable, always-on-top floating Ask-First card in the top-right corner
/// of the screen, styled to match the user's platform theme and accent color.
pub fn run_floating_card(socket_path: &Path, request_id: &str) -> Result<()> {
    let req = fetch_pending_approval(socket_path, request_id)?;
    if let Some(decision) = show_card_window(req, Some(socket_path.to_path_buf()))? {
        submit_decision(socket_path, request_id, decision)?;
    }
    Ok(())
}

/// Runs a standalone preview card (no daemon needed) so the user can inspect the look & feel.
pub fn run_demo_card() -> Result<ApprovalDecision> {
    let demo = ApprovalRequest {
        request_id: "demo".to_string(),
        action: ActionKind::Edit,
        risk: RiskLevel::Medium,
        title: "Edit file outside Focused Folder".to_string(),
        reason: "Outside your Focused Folder (Edit file)".to_string(),
        target_path: PathBuf::from("/Users/home/Documents/notes/roadmap.md"),
        suggested_folder: PathBuf::from("/Users/home/Documents/notes"),
        command: None,
        preview: Some(
            "- status: draft\n+ status: ready for launch\n+ owner: Odin Guardrails".to_string(),
        ),
        allow_redacted_option: false,
        created_at: chrono::Utc::now(),
    };
    Ok(show_card_window(demo, None)?.unwrap_or(ApprovalDecision::Deny {
        reason: Some("Dismissed by user".to_string()),
    }))
}

fn fetch_pending_approval(socket_path: &Path, request_id: &str) -> Result<ApprovalRequest> {
    let payload = serde_json::to_string(&IpcRequest::GetPendingApproval {
        request_id: request_id.to_string(),
    })?;
    let line = transport::sync_exchange(socket_path, &payload)?;
    let resp: IpcResponse = serde_json::from_str(&line)?;
    match resp {
        IpcResponse::PendingApproval { request } => Ok(request),
        IpcResponse::Error { message } => anyhow::bail!(message),
        other => anyhow::bail!("unexpected daemon response: {other:?}"),
    }
}

fn submit_decision(
    socket_path: &Path,
    request_id: &str,
    decision: ApprovalDecision,
) -> Result<()> {
    let payload = serde_json::to_string(&IpcRequest::SubmitDecision {
        request_id: request_id.to_string(),
        decision,
    })?;
    let _ = transport::sync_exchange(socket_path, &payload)?;
    Ok(())
}

fn show_card_window(
    request: ApprovalRequest,
    watch_socket: Option<PathBuf>,
) -> Result<Option<ApprovalDecision>> {
    let has_preview = request.preview.is_some() || request.command.is_some();
    let height = if has_preview { 326.0 } else { 228.0 };

    let chosen: Arc<Mutex<Option<ApprovalDecision>>> = Arc::new(Mutex::new(None));
    let chosen_clone = chosen.clone();
    let resolved_externally = Arc::new(AtomicBool::new(false));
    let resolved_clone = resolved_externally.clone();
    let watcher_alive = Arc::new(AtomicBool::new(true));
    let watcher_alive_clone = watcher_alive.clone();
    let initial_dark = detect_initial_dark_mode();
    let system_accent = SystemAccent::detect();

    let viewport = egui::ViewportBuilder::default()
        .with_title("Odin — Ask First")
        .with_inner_size([CARD_WIDTH, height])
        .with_min_inner_size([CARD_WIDTH, 200.0])
        .with_decorations(false)
        .with_transparent(true)
        .with_resizable(false)
        .with_always_on_top()
        .with_active(true);

    let mut native_options = eframe::NativeOptions {
        viewport,
        centered: false,
        ..Default::default()
    };

    // On macOS, run as an Accessory app so NO Dock icon ever appears when a floating card pops up.
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        native_options.event_loop_builder = Some(Box::new(|builder| {
            builder.with_activation_policy(ActivationPolicy::Accessory);
        }));
    }

    eframe::run_native(
        "Odin Ask-First",
        native_options,
        Box::new(move |cc| {
            let dark = match cc.egui_ctx.system_theme() {
                Some(egui::Theme::Dark) => true,
                Some(egui::Theme::Light) => false,
                None => initial_dark,
            };
            let palette = PlatformPalette::from_mode(dark, system_accent);
            configure_theme(&cc.egui_ctx, palette);

            if let Some(sock) = watch_socket {
                let req_id = request.request_id.clone();
                let flag = resolved_clone.clone();
                let alive = watcher_alive_clone.clone();
                let repaint_ctx = cc.egui_ctx.clone();
                std::thread::spawn(move || {
                    while alive.load(Ordering::Relaxed) {
                        std::thread::sleep(std::time::Duration::from_millis(1200));
                        if !alive.load(Ordering::Relaxed) {
                            break;
                        }
                        if fetch_pending_approval(&sock, &req_id).is_err() {
                            flag.store(true, Ordering::Relaxed);
                            repaint_ctx.request_repaint();
                            break;
                        }
                    }
                });
            }

            Ok(Box::new(OdinCardApp {
                selected_folder: request.suggested_folder.clone(),
                request,
                deny_note: String::new(),
                positioned: false,
                system_accent,
                current_dark: dark,
                chosen: chosen_clone,
                resolved_externally: resolved_clone,
            }))
        }),
    )
    .map_err(|e| anyhow::anyhow!("failed to launch Odin floating card: {e}"))?;

    watcher_alive.store(false, Ordering::Relaxed);

    if resolved_externally.load(Ordering::Relaxed) {
        return Ok(None);
    }

    let result = chosen
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
        .unwrap_or(ApprovalDecision::Deny {
            reason: Some("Dismissed by user".to_string()),
        });

    Ok(Some(result))
}

fn configure_theme(ctx: &egui::Context, p: PlatformPalette) {
    let mut visuals = if p.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    visuals.window_fill = Color32::TRANSPARENT;
    visuals.panel_fill = Color32::TRANSPARENT;
    visuals.extreme_bg_color = p.input_bg;
    visuals.selection.bg_fill = p.accent;
    visuals.selection.stroke = Stroke::new(1.0_f32, p.accent_fg);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.inactive.bg_fill = p.btn_secondary_bg;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, p.text_primary);
    visuals.widgets.hovered.bg_fill = p.btn_secondary_hover;
    visuals.widgets.active.bg_fill = p.btn_secondary_active;
    ctx.set_visuals(visuals);
}

struct OdinCardApp {
    request: ApprovalRequest,
    selected_folder: PathBuf,
    deny_note: String,
    positioned: bool,
    system_accent: SystemAccent,
    current_dark: bool,
    chosen: Arc<Mutex<Option<ApprovalDecision>>>,
    resolved_externally: Arc<AtomicBool>,
}

impl OdinCardApp {
    fn finish(&mut self, ctx: &egui::Context, decision: ApprovalDecision) {
        if let Ok(mut guard) = self.chosen.lock() {
            *guard = Some(decision);
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }

    fn suggested_lease_scope(&self) -> LeaseScope {
        match self.request.action {
            ActionKind::Read | ActionKind::List | ActionKind::Search | ActionKind::Pair => {
                LeaseScope::ReadOnly
            }
            ActionKind::Write | ActionKind::Edit => LeaseScope::ReadWrite,
            ActionKind::Delete => LeaseScope::FullNoShell,
            ActionKind::Shell => LeaseScope::ShellOnly,
        }
    }
}

impl eframe::App for OdinCardApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.resolved_externally.load(Ordering::Relaxed) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        // React immediately if the user toggles OS Light/Dark mode while the card is visible
        if let Some(sys_theme) = ctx.system_theme() {
            let is_dark = matches!(sys_theme, egui::Theme::Dark);
            if is_dark != self.current_dark {
                self.current_dark = is_dark;
                let p = PlatformPalette::from_mode(self.current_dark, self.system_accent);
                configure_theme(ctx, p);
            }
        }

        // Position neatly in the top-right corner of the primary screen on first frame
        if !self.positioned {
            if let Some(monitor_size) = ctx.input(|i| i.viewport().monitor_size) {
                let x = (monitor_size.x - CARD_WIDTH - 16.0).max(16.0);
                let y = 42.0;
                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(egui::pos2(x, y)));
                self.positioned = true;
            }
        }

        // Escape always denies safely
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            let note = self.deny_note.trim().to_string();
            self.finish(
                ctx,
                ApprovalDecision::Deny {
                    reason: if note.is_empty() { None } else { Some(note) },
                },
            );
            return;
        }

        let p = PlatformPalette::from_mode(self.current_dark, self.system_accent);
        let risk_color = p.risk_color(self.request.risk);
        let (border_width, border_color) = p.border_color(self.request.risk);
        let badge_bg = blend(p.card_bg, risk_color, if p.dark { 0.20 } else { 0.13 });

        egui::CentralPanel::default()
            .frame(Frame::NONE)
            .show(ctx, |ui| {
                Frame::NONE
                    .fill(p.card_bg)
                    .corner_radius(CornerRadius::same(12))
                    .stroke(Stroke::new(border_width, border_color))
                    .inner_margin(Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width(CARD_WIDTH - 32.0);

                        // Top header bar (draggable)
                        let header_resp = ui
                            .horizontal(|ui| {
                                ui.label(
                                    RichText::new("◉ ODIN")
                                        .font(FontId::proportional(12.5))
                                        .strong()
                                        .color(p.accent),
                                );
                                Frame::NONE
                                    .fill(badge_bg)
                                    .corner_radius(CornerRadius::same(6))
                                    .inner_margin(Margin::symmetric(6, 2))
                                    .show(ui, |ui| {
                                        ui.label(
                                            RichText::new(self.request.risk.label())
                                                .font(FontId::proportional(10.0))
                                                .strong()
                                                .color(risk_color),
                                        );
                                    });
                                ui.label(
                                    RichText::new(self.request.action.label())
                                        .font(FontId::proportional(12.0))
                                        .color(p.text_secondary),
                                );

                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("✕")
                                                        .size(11.0)
                                                        .color(p.text_muted),
                                                )
                                                .frame(false),
                                            )
                                            .on_hover_text("Deny (Esc)")
                                            .clicked()
                                        {
                                            self.finish(
                                                ctx,
                                                ApprovalDecision::Deny { reason: None },
                                            );
                                        }
                                    },
                                );
                            })
                            .response;

                        if header_resp.interact(egui::Sense::drag()).dragged() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                        }

                        ui.add_space(6.0);

                        // Reason line
                        ui.label(
                            RichText::new(&self.request.reason)
                                .font(FontId::proportional(12.5))
                                .strong()
                                .color(p.text_primary),
                        );

                        // Compact target path
                        let full_path = self.request.target_path.display().to_string();
                        let display_path = compact_path(&full_path, 48);
                        ui.label(
                            RichText::new(display_path)
                                .font(FontId::monospace(11.0))
                                .color(p.text_muted),
                        )
                        .on_hover_text(&full_path);

                        // Command or diff preview box
                        if self.request.command.is_some() || self.request.preview.is_some() {
                            ui.add_space(6.0);
                            Frame::NONE
                                .fill(p.surface_bg)
                                .corner_radius(CornerRadius::same(8))
                                .stroke(Stroke::new(1.0_f32, p.surface_border))
                                .inner_margin(Margin::symmetric(8, 6))
                                .show(ui, |ui| {
                                    egui::ScrollArea::vertical()
                                        .max_height(88.0)
                                        .show(ui, |ui| {
                                            ui.set_width(CARD_WIDTH - 54.0);
                                            if let Some(cmd) = &self.request.command {
                                                ui.label(
                                                    RichText::new(format!("$ {cmd}"))
                                                        .font(FontId::monospace(11.0))
                                                        .color(p.cmd_text),
                                                );
                                            }
                                            if let Some(preview) = &self.request.preview {
                                                for line in preview.lines() {
                                                    let color = if line.starts_with('+') {
                                                        p.diff_add
                                                    } else if line.starts_with('-') {
                                                        p.diff_del
                                                    } else {
                                                        p.text_secondary
                                                    };
                                                    ui.label(
                                                        RichText::new(line)
                                                            .font(FontId::monospace(10.5))
                                                            .color(color),
                                                    );
                                                }
                                            }
                                        });
                                });
                        }

                        ui.add_space(8.0);

                        // Optional quick note for Deny
                        ui.add(
                            egui::TextEdit::singleline(&mut self.deny_note)
                                .desired_width(CARD_WIDTH - 36.0)
                                .font(FontId::proportional(11.0))
                                .hint_text("Optional note to AI if denying…"),
                        );

                        ui.add_space(8.0);

                        // Primary action buttons
                        if self.request.action == ActionKind::Pair {
                            ui.horizontal(|ui| {
                                if styled_button(ui, "Approve Pairing", p.accent, p.accent_fg) {
                                    self.finish(ctx, ApprovalDecision::AllowOnce);
                                }
                                if styled_button(ui, "Deny", p.deny_bg, p.deny_fg) {
                                    let note = self.deny_note.trim().to_string();
                                    self.finish(
                                        ctx,
                                        ApprovalDecision::Deny {
                                            reason: if note.is_empty() {
                                                None
                                            } else {
                                                Some(note)
                                            },
                                        },
                                    );
                                }
                            });
                        } else if self.request.allow_redacted_option {
                            ui.horizontal(|ui| {
                                if styled_button(ui, "Allow Redacted", p.accent, p.accent_fg) {
                                    self.finish(ctx, ApprovalDecision::AllowRedactedOnce);
                                }
                                if styled_button(
                                    ui,
                                    "Allow Raw Once",
                                    p.btn_secondary_bg,
                                    p.text_primary,
                                ) {
                                    self.finish(ctx, ApprovalDecision::AllowOnce);
                                }
                                if styled_button(ui, "Deny", p.deny_bg, p.deny_fg) {
                                    let note = self.deny_note.trim().to_string();
                                    self.finish(
                                        ctx,
                                        ApprovalDecision::Deny {
                                            reason: if note.is_empty() {
                                                None
                                            } else {
                                                Some(note)
                                            },
                                        },
                                    );
                                }
                            });
                        } else if self.request.risk == RiskLevel::Critical {
                            ui.horizontal(|ui| {
                                if styled_button(ui, "Deny (Recommended)", p.deny_bg, p.deny_fg) {
                                    let note = self.deny_note.trim().to_string();
                                    self.finish(
                                        ctx,
                                        ApprovalDecision::Deny {
                                            reason: if note.is_empty() {
                                                None
                                            } else {
                                                Some(note)
                                            },
                                        },
                                    );
                                }
                                if styled_button(
                                    ui,
                                    "Allow Once",
                                    p.btn_secondary_bg,
                                    p.text_primary,
                                ) {
                                    self.finish(ctx, ApprovalDecision::AllowOnce);
                                }
                            });
                        } else {
                            let scope = self.suggested_lease_scope();
                            let folder = self.selected_folder.clone();

                            ui.horizontal(|ui| {
                                if styled_button(ui, "Allow Once", p.accent, p.accent_fg) {
                                    self.finish(ctx, ApprovalDecision::AllowOnce);
                                }
                                if styled_button(ui, "15m", p.btn_secondary_bg, p.text_primary) {
                                    self.finish(
                                        ctx,
                                        ApprovalDecision::AllowLease {
                                            minutes: 15,
                                            scope,
                                            folder: Some(folder.clone()),
                                        },
                                    );
                                }
                                if styled_button(ui, "1h", p.btn_secondary_bg, p.text_primary) {
                                    self.finish(
                                        ctx,
                                        ApprovalDecision::AllowLease {
                                            minutes: 60,
                                            scope,
                                            folder: Some(folder.clone()),
                                        },
                                    );
                                }
                                if styled_button(ui, "Deny", p.deny_bg, p.deny_fg) {
                                    let note = self.deny_note.trim().to_string();
                                    self.finish(
                                        ctx,
                                        ApprovalDecision::Deny {
                                            reason: if note.is_empty() {
                                                None
                                            } else {
                                                Some(note)
                                            },
                                        },
                                    );
                                }
                            });

                            ui.add_space(5.0);
                            let folder_name = self
                                .selected_folder
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or("folder")
                                .to_string();
                            let selected_display = self.selected_folder.display().to_string();
                            let mut picked_new_folder: Option<PathBuf> = None;

                            ui.horizontal(|ui| {
                                if folder_icon_button(ui, p)
                                    .on_hover_text(format!(
                                        "Choose a folder path (current: {selected_display})"
                                    ))
                                    .clicked()
                                {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
                                        egui::WindowLevel::Normal,
                                    ));
                                    let mut dialog = rfd::FileDialog::new()
                                        .set_title("Choose Odin Folder Scope");
                                    if self.selected_folder.is_dir() {
                                        dialog = dialog.set_directory(&self.selected_folder);
                                    }
                                    picked_new_folder = dialog.pick_folder();
                                    ctx.send_viewport_cmd(egui::ViewportCommand::WindowLevel(
                                        egui::WindowLevel::AlwaysOnTop,
                                    ));
                                }

                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new(format!("Focus folder: {folder_name}"))
                                                .size(11.0)
                                                .color(p.accent),
                                        )
                                        .fill(p.accent_soft_bg)
                                        .corner_radius(CornerRadius::same(6))
                                        .min_size(Vec2::new(0.0, 24.0)),
                                    )
                                    .on_hover_text(format!(
                                        "Give AI full access inside {selected_display} only"
                                    ))
                                    .clicked()
                                {
                                    self.finish(
                                        ctx,
                                        ApprovalDecision::FocusFolder {
                                            path: self.selected_folder.clone(),
                                        },
                                    );
                                }
                            });

                            if let Some(new_path) = picked_new_folder {
                                self.selected_folder = new_path;
                            }
                        }
                    });
            });
    }
}

fn folder_icon_button(ui: &mut egui::Ui, p: PlatformPalette) -> egui::Response {
    let size = Vec2::new(28.0, 24.0);
    let (rect, response) = ui.allocate_exact_size(size, egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        let bg = if response.is_pointer_button_down_on() {
            p.btn_secondary_active
        } else if response.hovered() {
            p.btn_secondary_hover
        } else {
            p.accent_soft_bg
        };
        let border = if response.hovered() {
            p.accent
        } else {
            p.btn_secondary_border
        };

        painter.rect(
            rect,
            CornerRadius::same(6),
            bg,
            Stroke::new(1.0_f32, border),
            egui::StrokeKind::Inside,
        );

        // Crisp vector folder silhouette tinted with the user's platform accent color
        let icon_color = p.accent;
        let c = rect.center();
        let tab = egui::Rect::from_min_max(
            egui::pos2(c.x - 7.0, c.y - 5.5),
            egui::pos2(c.x - 1.0, c.y - 2.5),
        );
        let body = egui::Rect::from_min_max(
            egui::pos2(c.x - 7.0, c.y - 3.5),
            egui::pos2(c.x + 7.0, c.y + 5.5),
        );
        painter.rect_filled(tab, CornerRadius::same(2), icon_color);
        painter.rect_filled(body, CornerRadius::same(2), icon_color);
        let flap = egui::Rect::from_min_max(
            egui::pos2(c.x - 5.5, c.y - 1.5),
            egui::pos2(c.x + 5.5, c.y - 0.5),
        );
        painter.rect_filled(flap, CornerRadius::ZERO, bg);
    }
    response
}

fn styled_button(ui: &mut egui::Ui, label: &str, fill: Color32, text_color: Color32) -> bool {
    ui.add(
        egui::Button::new(
            RichText::new(label)
                .font(FontId::proportional(11.5))
                .strong()
                .color(text_color),
        )
        .fill(fill)
        .corner_radius(CornerRadius::same(7))
        .min_size(Vec2::new(0.0, 26.0)),
    )
    .clicked()
}

fn compact_path(path: &str, max_chars: usize) -> String {
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= max_chars {
        return path.to_string();
    }
    let tail: String = chars[chars.len() - (max_chars - 1)..].iter().collect();
    format!("…{tail}")
}

/// Displays a compact floating Pairing Card with a scannable QR code, copyable `ODIN-XXX-YYY` key,
/// and live 2-minute countdown.
pub fn run_pair_qr_card(code: &str, pair_url: &str, expires_in_secs: u64) -> Result<()> {
    let qr = odin_core::qr::QrCode::encode(pair_url.as_bytes())?;
    let initial_dark = detect_initial_dark_mode();
    let system_accent = SystemAccent::detect();
    let width = 344.0;
    let height = 414.0;

    let viewport = egui::ViewportBuilder::default()
        .with_title("Odin — Pair / Link")
        .with_inner_size([width, height])
        .with_decorations(false)
        .with_transparent(true)
        .with_resizable(false)
        .with_always_on_top()
        .with_active(true);

    let mut native_options = eframe::NativeOptions {
        viewport,
        centered: false,
        ..Default::default()
    };

    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        native_options.event_loop_builder = Some(Box::new(|builder| {
            builder.with_activation_policy(ActivationPolicy::Accessory);
        }));
    }

    let code = code.to_string();
    let pair_url = pair_url.to_string();

    eframe::run_native(
        "Odin Pair QR",
        native_options,
        Box::new(move |cc| {
            let dark = match cc.egui_ctx.system_theme() {
                Some(egui::Theme::Dark) => true,
                Some(egui::Theme::Light) => false,
                None => initial_dark,
            };
            let palette = PlatformPalette::from_mode(dark, system_accent);
            configure_theme(&cc.egui_ctx, palette);
            Ok(Box::new(OdinPairQrApp {
                qr,
                code,
                pair_url,
                started_at: std::time::Instant::now(),
                expires_in_secs,
                copied_at: None,
                positioned: false,
                width,
                system_accent,
                current_dark: dark,
            }))
        }),
    )
    .map_err(|e| anyhow::anyhow!("failed to launch Odin pairing QR card: {e}"))?;

    Ok(())
}

struct OdinPairQrApp {
    qr: odin_core::qr::QrCode,
    code: String,
    pair_url: String,
    started_at: std::time::Instant,
    expires_in_secs: u64,
    copied_at: Option<std::time::Instant>,
    positioned: bool,
    width: f32,
    system_accent: SystemAccent,
    current_dark: bool,
}

impl eframe::App for OdinPairQrApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(sys_theme) = ctx.system_theme() {
            let is_dark = matches!(sys_theme, egui::Theme::Dark);
            if is_dark != self.current_dark {
                self.current_dark = is_dark;
                let p = PlatformPalette::from_mode(self.current_dark, self.system_accent);
                configure_theme(ctx, p);
            }
        }

        if !self.positioned {
            if let Some(monitor_size) = ctx.input(|i| i.viewport().monitor_size) {
                let x = (monitor_size.x - self.width - 16.0).max(16.0);
                let y = 42.0;
                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(egui::pos2(x, y)));
                self.positioned = true;
            }
        }

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        ctx.request_repaint_after(std::time::Duration::from_millis(500));

        let elapsed = self.started_at.elapsed().as_secs();
        let remaining = self.expires_in_secs.saturating_sub(elapsed);
        let p = PlatformPalette::from_mode(self.current_dark, self.system_accent);

        egui::CentralPanel::default()
            .frame(Frame::NONE)
            .show(ctx, |ui| {
                Frame::NONE
                    .fill(p.card_bg)
                    .corner_radius(CornerRadius::same(12))
                    .stroke(Stroke::new(1.0_f32, p.surface_border))
                    .inner_margin(Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width(self.width - 32.0);

                        let header_resp = ui
                            .horizontal(|ui| {
                                ui.label(
                                    RichText::new("◉ ODIN — PAIR / LINK")
                                        .font(FontId::proportional(12.0))
                                        .strong()
                                        .color(p.accent),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let (badge_txt, badge_col) = if remaining == 0 {
                                            ("EXPIRED".to_string(), p.deny_bg)
                                        } else {
                                            (
                                                format!("{}:{:02}", remaining / 60, remaining % 60),
                                                p.accent,
                                            )
                                        };
                                        Frame::NONE
                                            .fill(blend(
                                                p.card_bg,
                                                badge_col,
                                                if p.dark { 0.22 } else { 0.14 },
                                            ))
                                            .corner_radius(CornerRadius::same(5))
                                            .inner_margin(Margin::symmetric(6, 2))
                                            .show(ui, |ui| {
                                                ui.label(
                                                    RichText::new(badge_txt)
                                                        .font(FontId::monospace(10.5))
                                                        .strong()
                                                        .color(badge_col),
                                                );
                                            });
                                    },
                                );
                            })
                            .response;

                        if header_resp.interact(egui::Sense::drag()).drag_started() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                        }

                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(
                                "Scan with your phone, or paste this key into ChatGPT or another computer running Odin.",
                            )
                            .size(11.5)
                            .color(p.text_secondary),
                        );

                        ui.add_space(10.0);

                        // Centered crisp QR Code on pure-white quiet zone
                        ui.vertical_centered(|ui| {
                            let qr_px = 188.0_f32;
                            let quiet_px = 12.0_f32;
                            let box_px = qr_px + quiet_px * 2.0;
                            let (rect, _) =
                                ui.allocate_exact_size(Vec2::splat(box_px), egui::Sense::hover());
                            let painter = ui.painter();
                            painter.rect(
                                rect,
                                CornerRadius::same(10),
                                Color32::WHITE,
                                Stroke::new(1.0_f32, p.surface_border),
                                egui::StrokeKind::Inside,
                            );

                            let modules = self.qr.size();
                            let cell = (qr_px / modules as f32).floor().max(2.0);
                            let actual = cell * modules as f32;
                            let origin = egui::pos2(
                                rect.center().x - actual / 2.0,
                                rect.center().y - actual / 2.0,
                            );
                            for y in 0..modules {
                                for x in 0..modules {
                                    if self.qr.get(x, y) {
                                        let min = egui::pos2(
                                            origin.x + x as f32 * cell,
                                            origin.y + y as f32 * cell,
                                        );
                                        let max = egui::pos2(min.x + cell, min.y + cell);
                                        painter.rect_filled(
                                            egui::Rect::from_min_max(min, max),
                                            CornerRadius::ZERO,
                                            Color32::from_rgb(18, 18, 22),
                                        );
                                    }
                                }
                            }
                        });

                        ui.add_space(10.0);

                        // Big copyable key box
                        Frame::NONE
                            .fill(p.surface_bg)
                            .corner_radius(CornerRadius::same(8))
                            .stroke(Stroke::new(1.0_f32, p.surface_border))
                            .inner_margin(Margin::symmetric(10, 8))
                            .show(ui, |ui| {
                                ui.set_width(self.width - 54.0);
                                ui.vertical_centered(|ui| {
                                    let display_code = format_display_code(&self.code);
                                    ui.label(
                                        RichText::new(display_code)
                                            .font(FontId::monospace(25.0))
                                            .strong()
                                            .color(p.text_primary),
                                    );
                                    ui.label(
                                        RichText::new("Scan QR on phone · or enter 6-digit code")
                                            .size(10.5)
                                            .color(p.text_muted),
                                    );
                                });
                            });

                        ui.add_space(10.0);

                        let just_copied = self
                            .copied_at
                            .map(|t| t.elapsed() < std::time::Duration::from_secs(2))
                            .unwrap_or(false);

                        ui.horizontal(|ui| {
                            let copy_label = if just_copied { "Copied ✓" } else { "Copy Key" };
                            if styled_button(ui, copy_label, p.accent, p.accent_fg) {
                                ctx.copy_text(self.code.clone());
                                copy_to_system_clipboard(&self.code);
                                self.copied_at = Some(std::time::Instant::now());
                            }
                            if styled_button(ui, "Open Page", p.btn_secondary_bg, p.text_primary) {
                                open_url_in_browser(&self.pair_url);
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if styled_button(ui, "Done", p.btn_secondary_bg, p.text_primary)
                                    {
                                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                    }
                                },
                            );
                        });
                    });
            });
    }
}

/// Displays a compact floating "Link Another Computer" card so users never need a terminal
/// to link Mac ↔ Linux ↔ Windows devices.
pub fn run_link_device_card<F>(default_code: Option<String>, on_submit: F) -> Result<()>
where
    F: Fn(String, String) -> Result<String> + Send + Sync + 'static,
{
    let initial_dark = detect_initial_dark_mode();
    let system_accent = SystemAccent::detect();
    let width = 368.0;
    let height = 248.0;

    let viewport = egui::ViewportBuilder::default()
        .with_title("Odin — Link Computer")
        .with_inner_size([width, height])
        .with_decorations(false)
        .with_transparent(true)
        .with_resizable(false)
        .with_always_on_top()
        .with_active(true);

    let mut native_options = eframe::NativeOptions {
        viewport,
        centered: false,
        ..Default::default()
    };

    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        native_options.event_loop_builder = Some(Box::new(|builder| {
            builder.with_activation_policy(ActivationPolicy::Accessory);
        }));
    }

    let handler: Arc<dyn Fn(String, String) -> Result<String> + Send + Sync> = Arc::new(on_submit);

    eframe::run_native(
        "Odin Link Computer",
        native_options,
        Box::new(move |cc| {
            let dark = match cc.egui_ctx.system_theme() {
                Some(egui::Theme::Dark) => true,
                Some(egui::Theme::Light) => false,
                None => initial_dark,
            };
            let palette = PlatformPalette::from_mode(dark, system_accent);
            configure_theme(&cc.egui_ctx, palette);
            Ok(Box::new(OdinLinkApp {
                code: default_code.unwrap_or_default(),
                device_name: String::new(),
                state: Arc::new(Mutex::new(LinkCardState::Idle)),
                handler,
                positioned: false,
                width,
                system_accent,
                current_dark: dark,
            }))
        }),
    )
    .map_err(|e| anyhow::anyhow!("failed to launch Odin link card: {e}"))?;

    Ok(())
}

#[derive(Clone)]
enum LinkCardState {
    Idle,
    Linking,
    Linked(String),
    Error(String),
}

struct OdinLinkApp {
    code: String,
    device_name: String,
    state: Arc<Mutex<LinkCardState>>,
    handler: Arc<dyn Fn(String, String) -> Result<String> + Send + Sync>,
    positioned: bool,
    width: f32,
    system_accent: SystemAccent,
    current_dark: bool,
}

impl OdinLinkApp {
    fn start_link(&mut self, ctx: &egui::Context) {
        let code = self.code.trim().to_uppercase();
        let name = self.device_name.trim().to_string();
        if code.is_empty() {
            if let Ok(mut st) = self.state.lock() {
                *st = LinkCardState::Error(
                    "Paste the ODIN-XXX-YYY key from your other computer.".to_string(),
                );
            }
            return;
        }
        let name = if name.is_empty() {
            "remote".to_string()
        } else {
            name
        };
        if let Ok(mut st) = self.state.lock() {
            *st = LinkCardState::Linking;
        }
        let state = self.state.clone();
        let handler = self.handler.clone();
        let repaint_ctx = ctx.clone();
        std::thread::spawn(move || {
            let res = (handler)(code, name);
            if let Ok(mut st) = state.lock() {
                *st = match res {
                    Ok(msg) => LinkCardState::Linked(msg),
                    Err(err) => LinkCardState::Error(err.to_string()),
                };
            }
            repaint_ctx.request_repaint();
        });
    }
}

impl eframe::App for OdinLinkApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(sys_theme) = ctx.system_theme() {
            let is_dark = matches!(sys_theme, egui::Theme::Dark);
            if is_dark != self.current_dark {
                self.current_dark = is_dark;
                let p = PlatformPalette::from_mode(self.current_dark, self.system_accent);
                configure_theme(ctx, p);
            }
        }

        if !self.positioned {
            if let Some(monitor_size) = ctx.input(|i| i.viewport().monitor_size) {
                let x = (monitor_size.x - self.width - 16.0).max(16.0);
                let y = 42.0;
                ctx.send_viewport_cmd(egui::ViewportCommand::OuterPosition(egui::pos2(x, y)));
                self.positioned = true;
            }
        }

        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        let current_state = self
            .state
            .lock()
            .map(|s| s.clone())
            .unwrap_or(LinkCardState::Idle);
        let is_busy = matches!(current_state, LinkCardState::Linking);
        let is_done = matches!(current_state, LinkCardState::Linked(_));

        if is_busy {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }

        let p = PlatformPalette::from_mode(self.current_dark, self.system_accent);

        egui::CentralPanel::default()
            .frame(Frame::NONE)
            .show(ctx, |ui| {
                Frame::NONE
                    .fill(p.card_bg)
                    .corner_radius(CornerRadius::same(12))
                    .stroke(Stroke::new(1.0_f32, p.surface_border))
                    .inner_margin(Margin::symmetric(14, 12))
                    .show(ui, |ui| {
                        ui.set_width(self.width - 32.0);

                        let header_resp = ui
                            .horizontal(|ui| {
                                ui.label(
                                    RichText::new("◉ ODIN — LINK COMPUTER")
                                        .font(FontId::proportional(12.0))
                                        .strong()
                                        .color(p.accent),
                                );
                            })
                            .response;

                        if header_resp.interact(egui::Sense::drag()).drag_started() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                        }

                        ui.add_space(5.0);
                        ui.label(
                            RichText::new(
                                "Enter the 6-digit code shown in Odin on your other computer.",
                            )
                            .size(11.5)
                            .color(p.text_secondary),
                        );
                        ui.add_space(8.0);

                        ui.add_enabled_ui(!is_busy && !is_done, |ui| {
                            ui.label(
                                RichText::new("6-Digit Code")
                                    .size(11.0)
                                    .strong()
                                    .color(p.text_primary),
                            );
                            let key_resp = ui.add(
                                egui::TextEdit::singleline(&mut self.code)
                                    .hint_text("482 917")
                                    .font(FontId::monospace(16.0))
                                    .desired_width(self.width - 36.0),
                            );
                            ui.add_space(6.0);
                            ui.label(
                                RichText::new("Device Name (optional)")
                                    .size(11.0)
                                    .strong()
                                    .color(p.text_primary),
                            );
                            let name_resp = ui.add(
                                egui::TextEdit::singleline(&mut self.device_name)
                                    .hint_text("e.g. linux, work-pc")
                                    .desired_width(self.width - 36.0),
                            );

                            if (key_resp.lost_focus() || name_resp.lost_focus())
                                && ctx.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                self.start_link(ctx);
                            }
                        });

                        ui.add_space(8.0);

                        match &current_state {
                            LinkCardState::Idle => {}
                            LinkCardState::Linking => {
                                ui.label(
                                    RichText::new(
                                        "Waiting for you to click Approve on the other computer…",
                                    )
                                    .size(11.5)
                                    .color(p.accent),
                                );
                            }
                            LinkCardState::Linked(msg) => {
                                ui.label(
                                    RichText::new(format!("✓ {msg}"))
                                        .size(11.5)
                                        .strong()
                                        .color(p.diff_add),
                                );
                            }
                            LinkCardState::Error(err) => {
                                ui.label(
                                    RichText::new(err)
                                        .size(11.0)
                                        .color(p.diff_del),
                                );
                            }
                        }

                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            if is_done {
                                if styled_button(ui, "Done", p.accent, p.accent_fg) {
                                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                }
                            } else {
                                ui.add_enabled_ui(!is_busy, |ui| {
                                    let btn_label = if is_busy {
                                        "Waiting for Approval…"
                                    } else {
                                        "Link Computer"
                                    };
                                    if styled_button(ui, btn_label, p.accent, p.accent_fg) {
                                        self.start_link(ctx);
                                    }
                                });
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if styled_button(
                                            ui,
                                            "Cancel",
                                            p.btn_secondary_bg,
                                            p.text_primary,
                                        ) {
                                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                                        }
                                    },
                                );
                            }
                        });
                    });
            });
    }
}

fn format_display_code(code: &str) -> String {
    let digits: String = code.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    if digits.len() == 6 && digits.chars().all(|c| c.is_ascii_digit()) {
        format!("{} {}", &digits[..3], &digits[3..])
    } else {
        code.trim().to_string()
    }
}

fn copy_to_system_clipboard(text: &str) {
    #[cfg(target_os = "macos")]
    {
        use std::io::Write;
        if let Ok(mut child) = std::process::Command::new("pbcopy")
            .stdin(std::process::Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::io::Write;
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(mut child) = std::process::Command::new("clip")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(std::process::Stdio::piped())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let _ = child.wait();
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = text;
    }
}

fn open_url_in_browser(url: &str) {
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}
