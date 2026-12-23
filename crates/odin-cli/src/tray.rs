use crate::daemon::DaemonEngine;
use anyhow::Result;
use chrono::Utc;
use muda::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::window::WindowId;

#[derive(Clone)]
enum TrayAction {
    PickFocus,
    ClearFocus,
    QuickLease(i64),
    RevokeLease(String),
    PairRemote,
    LinkComputer,
    UnpairClient(Option<String>),
    UnlinkDevice(Option<String>),
    UndoSnapshot(String),
    ToggleAskDelete,
    ToggleAskShell,
    ToggleAskSensitive,
    ToggleSecretShield,
    ToggleSandboxShell,
    ToggleSoundCues,
    AddVaultFolder,
    RemoveVaultFolder(std::path::PathBuf),
    TogglePause,
    RevokeAll,
    TestCard,
    Quit,
}

/// Runs Odin's silent background Menu Bar icon (no Dock icon, no open windows).
pub fn run_tray_loop(
    engine: Arc<DaemonEngine>,
    rt_handle: tokio::runtime::Handle,
) -> Result<()> {
    let mut builder = EventLoop::builder();

    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        builder.with_activation_policy(ActivationPolicy::Accessory);
    }

    let event_loop = builder.build()?;
    let mut app = OdinTrayApp {
        engine,
        rt_handle,
        tray_icon: None,
        action_map: HashMap::new(),
        last_pair_code: None,
        last_revision: 0,
        last_refresh: Instant::now() - Duration::from_secs(60),
    };

    event_loop.run_app(&mut app)?;
    Ok(())
}

struct OdinTrayApp {
    engine: Arc<DaemonEngine>,
    rt_handle: tokio::runtime::Handle,
    tray_icon: Option<TrayIcon>,
    action_map: HashMap<muda::MenuId, TrayAction>,
    last_pair_code: Option<(String, Instant)>,
    last_revision: u64,
    last_refresh: Instant,
}

impl OdinTrayApp {
    fn rebuild_menu(&mut self) {
        let Ok(status) = self.rt_handle.block_on(self.engine.status()) else {
            return;
        };

        let menu = Menu::new();
        let mut actions = HashMap::new();
        let now = Utc::now();

        let header = if status.state.paused {
            "Odin — PAUSED (AI Blocked)"
        } else if status.pending_approvals > 0 {
            "Odin — Waiting on Approval…"
        } else {
            "Odin — Watching Quietly"
        };
        let _ = menu.append(&MenuItem::new(header, false, None));
        let _ = menu.append(&PredefinedMenuItem::separator());

        // Focused Folder section
        let focus_label = match &status.state.focused_folder {
            Some(p) => {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| format!("Focus: {n}"))
                    .unwrap_or_else(|| format!("Focus: {}", p.display()));
                name
            }
            None => "Focus: None (Ask-First Everywhere)".to_string(),
        };
        let _ = menu.append(&MenuItem::new(focus_label, false, None));

        let pick_item = MenuItem::new("Choose Focused Folder…", true, None);
        actions.insert(pick_item.id().clone(), TrayAction::PickFocus);
        let _ = menu.append(&pick_item);

        if status.state.focused_folder.is_some() {
            let clear_item = MenuItem::new("Clear Focused Folder", true, None);
            actions.insert(clear_item.id().clone(), TrayAction::ClearFocus);
            let _ = menu.append(&clear_item);
        }

        let _ = menu.append(&PredefinedMenuItem::separator());

        // Active Time-Based Leases submenu
        let leases_title = format!("Active Leases ({})", status.state.leases.len());
        let leases_sub = Submenu::new(leases_title, true);
        let grant_15 = MenuItem::new("Grant 15m Folder Lease…", true, None);
        actions.insert(grant_15.id().clone(), TrayAction::QuickLease(15));
        let _ = leases_sub.append(&grant_15);
        let grant_60 = MenuItem::new("Grant 1h Folder Lease…", true, None);
        actions.insert(grant_60.id().clone(), TrayAction::QuickLease(60));
        let _ = leases_sub.append(&grant_60);
        let _ = leases_sub.append(&PredefinedMenuItem::separator());

        if status.state.leases.is_empty() {
            let _ = leases_sub.append(&MenuItem::new("No active time-based leases", false, None));
        } else {
            for lease in &status.state.leases {
                let folder_name = lease
                    .path_scope
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("path");
                let label = format!(
                    "Revoke: {} ({}, {})",
                    folder_name,
                    lease.scope.label(),
                    lease.remaining_label(now)
                );
                let item = MenuItem::new(label, true, None);
                actions.insert(item.id().clone(), TrayAction::RevokeLease(lease.id.clone()));
                let _ = leases_sub.append(&item);
            }
        }
        let _ = menu.append(&leases_sub);

        // Recent Activity submenu
        let activity_sub = Submenu::new(
            format!("Recent Activity ({})", status.recent_activity.len()),
            true,
        );
        if status.recent_activity.is_empty() {
            let _ = activity_sub.append(&MenuItem::new("No AI activity recorded yet", false, None));
        } else {
            for act in status.recent_activity.iter().take(10) {
                let short_target = std::path::Path::new(&act.target)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&act.target);
                let label = format!(
                    "{} [{}] {} {}",
                    act.timestamp.format("%H:%M"),
                    act.outcome,
                    act.tool,
                    short_target
                );
                let _ = activity_sub.append(&MenuItem::new(label, false, None));
            }
        }
        let _ = menu.append(&activity_sub);

        // Auto-Undo Snapshots submenu
        let undo_sub = Submenu::new(
            format!("Undo Recent Changes ({})", status.recent_snapshots.len()),
            true,
        );
        if status.recent_snapshots.is_empty() {
            let _ = undo_sub.append(&MenuItem::new("No recent edits to undo", false, None));
        } else {
            for snap in status.recent_snapshots.iter().take(8) {
                let fname = snap
                    .path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file");
                let label = format!("Undo {}: {} [{}]", snap.action, fname, snap.id);
                let item = MenuItem::new(label, true, None);
                actions.insert(item.id().clone(), TrayAction::UndoSnapshot(snap.id.clone()));
                let _ = undo_sub.append(&item);
            }
        }
        let _ = menu.append(&undo_sub);

        // Paired Remote Devices submenu
        let total_devices = status.state.paired_clients.len() + status.state.linked_devices.len();
        let paired_sub = Submenu::new(format!("Paired Devices ({total_devices})"), true);
        let pair_now = MenuItem::new("Show Pairing Key & QR…", true, None);
        actions.insert(pair_now.id().clone(), TrayAction::PairRemote);
        let _ = paired_sub.append(&pair_now);

        let link_now = MenuItem::new("Link Another Computer…", true, None);
        actions.insert(link_now.id().clone(), TrayAction::LinkComputer);
        let _ = paired_sub.append(&link_now);

        if let Some((code, created)) = &self.last_pair_code {
            if created.elapsed() < Duration::from_secs(120) {
                let _ = paired_sub.append(&MenuItem::new(
                    format!("Code copied: {code} (valid 2m)"),
                    false,
                    None,
                ));
            }
        }

        let relay_status_label = match &status.state.relay {
            Some(r) if status.relay_connected => format!("Relay: Connected ({})", r.relay_url),
            Some(r) => format!("Relay: Reconnecting… ({})", r.relay_url),
            None => "Relay: Offline".to_string(),
        };
        let _ = paired_sub.append(&MenuItem::new(relay_status_label, false, None));
        let _ = paired_sub.append(&PredefinedMenuItem::separator());
        if status.state.paired_clients.is_empty() {
            let _ = paired_sub.append(&MenuItem::new("No paired remote devices", false, None));
        } else {
            for client in &status.state.paired_clients {
                let item = MenuItem::new(
                    format!("Unpair: {} [{}]", client.name, client.id),
                    true,
                    None,
                );
                actions.insert(
                    item.id().clone(),
                    TrayAction::UnpairClient(Some(client.id.clone())),
                );
                let _ = paired_sub.append(&item);
            }
            let _ = paired_sub.append(&PredefinedMenuItem::separator());
            let unpair_all = MenuItem::new("Unpair All Devices", true, None);
            actions.insert(unpair_all.id().clone(), TrayAction::UnpairClient(None));
            let _ = paired_sub.append(&unpair_all);
        }
        if !status.state.linked_devices.is_empty() {
            let _ = paired_sub.append(&PredefinedMenuItem::separator());
            let _ = paired_sub.append(&MenuItem::new("Linked Outbound Devices:", false, None));
            for dev in &status.state.linked_devices {
                let item = MenuItem::new(format!("Unlink: {}", dev.name), true, None);
                actions.insert(
                    item.id().clone(),
                    TrayAction::UnlinkDevice(Some(dev.name.clone())),
                );
                let _ = paired_sub.append(&item);
            }
        }
        let _ = menu.append(&paired_sub);

        // Guardrails submenu
        let g = &status.state.guardrails;
        let guard_sub = Submenu::new("Guardrails", true);
        let g_del = CheckMenuItem::new("Ask before deleting files", true, g.ask_on_delete, None);
        actions.insert(g_del.id().clone(), TrayAction::ToggleAskDelete);
        let g_sh = CheckMenuItem::new("Ask before running commands", true, g.ask_on_shell, None);
        actions.insert(g_sh.id().clone(), TrayAction::ToggleAskShell);
        let g_sens = CheckMenuItem::new(
            "Ask on sensitive files (.env / keys)",
            true,
            g.ask_on_sensitive_file,
            None,
        );
        actions.insert(g_sens.id().clone(), TrayAction::ToggleAskSensitive);
        let g_sec = CheckMenuItem::new("Secret Leak Shield on read", true, g.secret_leak_shield, None);
        actions.insert(g_sec.id().clone(), TrayAction::ToggleSecretShield);
        let g_sb = CheckMenuItem::new("OS-Sandbox shell commands", true, g.sandbox_shell, None);
        actions.insert(g_sb.id().clone(), TrayAction::ToggleSandboxShell);
        let g_snd = CheckMenuItem::new("Subtle sound on Ask-First card", true, g.sound_cues, None);
        actions.insert(g_snd.id().clone(), TrayAction::ToggleSoundCues);
        let _ = guard_sub.append_items(&[&g_del, &g_sh, &g_sens, &g_sec, &g_sb, &g_snd]);
        let _ = menu.append(&guard_sub);

        // Custom Vault Folders submenu (user-configured hard-blocked paths)
        let vault_sub = Submenu::new(
            format!("Protected Vault ({})", status.state.custom_vault_paths.len()),
            true,
        );
        let add_vault = MenuItem::new("Add Folder to Vault…", true, None);
        actions.insert(add_vault.id().clone(), TrayAction::AddVaultFolder);
        let _ = vault_sub.append(&add_vault);
        let _ = vault_sub.append(&PredefinedMenuItem::separator());
        let _ = vault_sub.append(&MenuItem::new(
            "Built-in: ~/.ssh, ~/.aws, Keychains, browsers",
            false,
            None,
        ));
        if !status.state.custom_vault_paths.is_empty() {
            let _ = vault_sub.append(&PredefinedMenuItem::separator());
            for vp in &status.state.custom_vault_paths {
                let short = vp
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| format!("Remove: {n}"))
                    .unwrap_or_else(|| format!("Remove: {}", vp.display()));
                let item = MenuItem::new(short, true, None);
                actions.insert(item.id().clone(), TrayAction::RemoveVaultFolder(vp.clone()));
                let _ = vault_sub.append(&item);
            }
        }
        let _ = menu.append(&vault_sub);

        let _ = menu.append(&PredefinedMenuItem::separator());

        let pause_item = CheckMenuItem::new("Pause All AI", true, status.state.paused, None);
        actions.insert(pause_item.id().clone(), TrayAction::TogglePause);
        let _ = menu.append(&pause_item);

        let revoke_item = MenuItem::new("Revoke All & Clear Focus", true, None);
        actions.insert(revoke_item.id().clone(), TrayAction::RevokeAll);
        let _ = menu.append(&revoke_item);

        let test_item = MenuItem::new("Preview Floating Card", true, None);
        actions.insert(test_item.id().clone(), TrayAction::TestCard);
        let _ = menu.append(&test_item);

        let _ = menu.append(&PredefinedMenuItem::separator());

        let quit_item = MenuItem::new("Quit Odin", true, None);
        actions.insert(quit_item.id().clone(), TrayAction::Quit);
        let _ = menu.append(&quit_item);

        if let Some(tray) = &self.tray_icon {
            tray.set_menu(Some(Box::new(menu)));
        } else if let Ok(icon) = build_odin_eye_icon() {
            let builder = TrayIconBuilder::new()
                .with_tooltip("Odin — AI Desktop Guardian")
                .with_icon(icon)
                .with_menu(Box::new(menu));
            #[cfg(target_os = "macos")]
            let builder = builder.with_icon_as_template(true);
            if let Ok(tray) = builder.build() {
                self.tray_icon = Some(tray);
            }
        }

        self.action_map = actions;
        self.last_revision = self.engine.revision();
        self.last_refresh = Instant::now();
    }

    fn handle_action(&mut self, action: TrayAction, event_loop: &ActiveEventLoop) {
        match action {
            TrayAction::PickFocus => {
                if let Some(folder) = rfd::FileDialog::new()
                    .set_title("Choose Odin Focused Folder")
                    .pick_folder()
                {
                    let _ = self.rt_handle.block_on(self.engine.set_focus(folder));
                }
            }
            TrayAction::ClearFocus => {
                let _ = self.rt_handle.block_on(self.engine.clear_focus());
            }
            TrayAction::QuickLease(minutes) => {
                if let Some(folder) = rfd::FileDialog::new()
                    .set_title(format!("Choose Folder for {minutes}m Odin Lease"))
                    .pick_folder()
                {
                    let _ = self.rt_handle.block_on(self.engine.add_lease(
                        folder,
                        odin_core::policy::LeaseScope::ReadWrite,
                        minutes,
                        None,
                        Some(format!("Menu bar {minutes}m lease")),
                    ));
                }
            }
            TrayAction::RevokeLease(id) => {
                let _ = self.rt_handle.block_on(self.engine.revoke_lease(&id));
            }
            TrayAction::PairRemote => {
                // Run network init off the main UI thread so the Menu Bar never freezes
                let engine = self.engine.clone();
                self.rt_handle.spawn(async move {
                    let default_relay = "https://odin-relay.fjallrot.com".to_string();
                    let existing = engine.relay_config().await;
                    let cfg = match existing {
                        Some(r) => r,
                        None => odin_core::policy::RelayConfig {
                            relay_url: default_relay,
                            device_id: uuid::Uuid::new_v4().simple().to_string()[..16].to_string(),
                            device_token: odin_core::generate_bearer_token(),
                        },
                    };
                    let Ok(init) = crate::relay::init_pairing(
                        &cfg.relay_url,
                        &cfg.device_id,
                        &cfg.device_token,
                    )
                    .await
                    else {
                        return;
                    };
                    let Ok(qr_secret) = odin_core::crypto::generate_qr_secret() else {
                        return;
                    };
                    engine
                        .register_pairing_secret(&init.pairing_code, qr_secret.clone())
                        .await;
                    if engine.configure_relay(cfg).await.is_err() {
                        return;
                    }
                    copy_to_clipboard(&init.pairing_code);
                    let base_url = if init.pair_url.contains("code=") {
                        init.pair_url.clone()
                    } else if init.pair_url.contains('?') {
                        format!("{}&code={}", init.pair_url, init.pairing_code)
                    } else {
                        format!("{}?code={}", init.pair_url, init.pairing_code)
                    };
                    // `#s=` fragment NEVER leaves the phone browser (zero-knowledge to Cloudflare!)
                    let full_url = format!("{base_url}#s={qr_secret}");
                    spawn_card_process(&[
                        "card".to_string(),
                        "--pair-code".to_string(),
                        init.pairing_code.clone(),
                        "--pair-url".to_string(),
                        full_url,
                        "--expires-in".to_string(),
                        init.expires_in.to_string(),
                    ]);
                });
            }
            TrayAction::LinkComputer => {
                spawn_card_process(&["card".to_string(), "--link".to_string()]);
            }
            TrayAction::UnpairClient(id) => {
                let _ = self
                    .rt_handle
                    .block_on(self.engine.unpair_client(id.as_deref()));
            }
            TrayAction::UnlinkDevice(name) => {
                let _ = self
                    .rt_handle
                    .block_on(self.engine.unlink_device(name.as_deref()));
            }
            TrayAction::UndoSnapshot(id) => {
                let _ = self
                    .rt_handle
                    .block_on(self.engine.undo_snapshot(Some(&id)));
            }
            TrayAction::ToggleAskDelete
            | TrayAction::ToggleAskShell
            | TrayAction::ToggleAskSensitive
            | TrayAction::ToggleSecretShield
            | TrayAction::ToggleSandboxShell
            | TrayAction::ToggleSoundCues => {
                if let Ok(status) = self.rt_handle.block_on(self.engine.status()) {
                    let mut g = status.state.guardrails;
                    match action {
                        TrayAction::ToggleAskDelete => g.ask_on_delete = !g.ask_on_delete,
                        TrayAction::ToggleAskShell => g.ask_on_shell = !g.ask_on_shell,
                        TrayAction::ToggleAskSensitive => {
                            g.ask_on_sensitive_file = !g.ask_on_sensitive_file
                        }
                        TrayAction::ToggleSecretShield => {
                            g.secret_leak_shield = !g.secret_leak_shield
                        }
                        TrayAction::ToggleSandboxShell => g.sandbox_shell = !g.sandbox_shell,
                        TrayAction::ToggleSoundCues => g.sound_cues = !g.sound_cues,
                        _ => {}
                    }
                    let _ = self.rt_handle.block_on(self.engine.set_guardrails(g));
                }
            }
            TrayAction::AddVaultFolder => {
                if let Some(folder) = rfd::FileDialog::new()
                    .set_title("Choose Folder to Hard-Lock in Odin Vault")
                    .pick_folder()
                {
                    let _ = self.rt_handle.block_on(self.engine.add_vault_path(folder));
                }
            }
            TrayAction::RemoveVaultFolder(path) => {
                let _ = self.rt_handle.block_on(self.engine.remove_vault_path(path));
            }
            TrayAction::TogglePause => {
                if let Ok(status) = self.rt_handle.block_on(self.engine.status()) {
                    let _ = self
                        .rt_handle
                        .block_on(self.engine.set_paused(!status.state.paused));
                }
            }
            TrayAction::RevokeAll => {
                let _ = self.rt_handle.block_on(self.engine.revoke_all());
            }
            TrayAction::TestCard => {
                spawn_card_process(&["card".to_string(), "--demo".to_string()]);
            }
            TrayAction::Quit => {
                self.engine.request_shutdown();
                event_loop.exit();
                return;
            }
        }
        self.rebuild_menu();
    }
}

impl ApplicationHandler for OdinTrayApp {
    fn resumed(&mut self, _event_loop: &ActiveEventLoop) {
        if self.tray_icon.is_none() {
            self.rebuild_menu();
        }
    }

    fn window_event(&mut self, _event_loop: &ActiveEventLoop, _id: WindowId, _event: WindowEvent) {}

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        event_loop.set_control_flow(ControlFlow::WaitUntil(
            Instant::now() + Duration::from_millis(250),
        ));

        while let Ok(ev) = MenuEvent::receiver().try_recv() {
            if let Some(action) = self.action_map.get(&ev.id).cloned() {
                self.handle_action(action, event_loop);
            }
        }

        // Refresh menu when state changed or every 20s to update lease countdowns
        let rev = self.engine.revision();
        if rev != self.last_revision || self.last_refresh.elapsed() >= Duration::from_secs(20) {
            self.rebuild_menu();
        }
    }
}

/// Generates a clean 22x22 minimalist "Eye of Odin" template icon in memory (no external asset files).
fn build_odin_eye_icon() -> Result<Icon> {
    let size: u32 = 22;
    let mut rgba = vec![0u8; (size * size * 4) as usize];
    let cx = 10.5_f32;
    let cy = 10.5_f32;

    for y in 0..size {
        for x in 0..size {
            let dx = x as f32 - cx;
            let dy = y as f32 - cy;

            // Almond eye outline: (dx/9)^2 + (dy/5.2)^2 ≈ 1
            let eye_val = (dx / 8.8).powi(2) + (dy / 5.0).powi(2);
            let on_outline = (0.72..=1.18).contains(&eye_val);

            // Iris / pupil center
            let r = (dx * dx + dy * dy).sqrt();
            let on_pupil = r <= 2.6 || (3.8..=4.7).contains(&r) && eye_val < 0.85;

            if on_outline || on_pupil {
                let idx = ((y * size + x) * 4) as usize;
                rgba[idx] = 255;
                rgba[idx + 1] = 255;
                rgba[idx + 2] = 255;
                rgba[idx + 3] = 255;
            }
        }
    }

    Ok(Icon::from_rgba(rgba, size, size)?)
}

fn copy_to_clipboard(text: &str) {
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

fn spawn_card_process(args: &[String]) {
    if let Ok(exe) = std::env::current_exe() {
        let mut cmd = std::process::Command::new(exe);
        cmd.args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        let _ = cmd.spawn();
    }
}
