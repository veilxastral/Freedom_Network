//! Emerald-Obsidian Liquid Glass `egui`/`eframe` GUI for Freedom Network v1.0.0 (`freedom-win`).
//! 100% pure Rust, zero JVM, Auth Gate (Email/OTP + Terms + Guest Mode), 2 modes
//! (`Doğrudan DPI` & `Freedom Cloud` with 9929/9930/9928 Trojan-Stealth failover),
//! Superadmin/Admin Panel (`eaquelxonline@gmail.com`), zero adblock, 50 embedded languages.

use crate::cloud::{
    AdminStats, CloudUserProfile, SystemStatus, admin_fetch_stats, admin_grant_plan,
    admin_list_users, admin_set_announcement, admin_set_ban, admin_set_maintenance, admin_set_role,
    delete_cloud_account, fetch_profile, fetch_system_status, login_email,
    provision_cloud_tunnel, refresh_tokens, register_email, rotate_max_sid,
};
use crate::i18n::{I18n, SUPPORTED_LANGUAGES};
use crate::platform::{
    DiagTargetResult, SecurityAuditReport, TelemetrySnapshot, TransportKind, TunnelController,
    TunnelState, launch_isolated_proxy_browser, run_diagnostics, run_security_audit,
};
use crate::settings::{DesktopSettings, TunnelMode};
use eframe::egui::{
    self, Align, Color32, ColorImage, CornerRadius, FontId, Frame, IconData, Layout, Margin, Pos2,
    Rect, RichText, Sense, Stroke, StrokeKind, TextureHandle, TextureOptions, Vec2,
};
use std::sync::{Arc, Mutex};
use std::thread;

const APP_ICON_64_RGBA: &[u8] = include_bytes!("../assets/icon_64.rgba");
const ORB_CONNECTED_128_RGBA: &[u8] = include_bytes!("../assets/orb_connected_128.rgba");
const ORB_IDLE_128_RGBA: &[u8] = include_bytes!("../assets/orb_idle_128.rgba");
const ICON_3D_GOOGLE_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_google_64.rgba");
const ICON_3D_SHIELD_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_shield_64.rgba");
const ICON_3D_LOGIN_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_login_64.rgba");
const ICON_3D_REGISTER_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_register_64.rgba");
const ICON_3D_CONTROL_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_control_64.rgba");
const ICON_3D_DIAGNOSTICS_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_diagnostics_64.rgba");
const ICON_3D_ACCOUNT_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_account_64.rgba");
const ICON_3D_EYE_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_eye_64.rgba");
const ICON_3D_EMAIL_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_email_64.rgba");
const ICON_3D_LOCK_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_lock_64.rgba");
const ICON_3D_GIFT_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_gift_64.rgba");
const ICON_3D_LOGOUT_64_RGBA: &[u8] = include_bytes!("../assets/icon_3d_logout_64.rgba");

// Emerald-Obsidian Liquid Glass Palette
const BG_ROOT: Color32 = Color32::from_rgb(0x06, 0x09, 0x0C); // Deep obsidian
const BG_SIDEBAR: Color32 = Color32::from_rgb(0x0A, 0x10, 0x14); // Frosted obsidian rail
const BG_CARD: Color32 = Color32::from_rgba_premultiplied(15, 22, 26, 232); // Liquid glass card
const BG_CARD_ALT: Color32 = Color32::from_rgba_premultiplied(22, 31, 37, 235);
const BORDER_SUBTLE: Color32 = Color32::from_rgba_premultiplied(26, 40, 38, 96); // Specular glass edge
const EMERALD: Color32 = Color32::from_rgb(0x10, 0xB9, 0x81); // #10B981
const EMERALD_DIM: Color32 = Color32::from_rgb(0x06, 0x4E, 0x3B);
const AMBER: Color32 = Color32::from_rgb(0xF5, 0x9E, 0x0B); // #F59E0B
const VIOLET: Color32 = Color32::from_rgb(0x8B, 0x5C, 0xF6); // Freedom Max accent
const RED_ALERT: Color32 = Color32::from_rgb(0xEF, 0x44, 0x44);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(0xF3, 0xF6, 0xF8);
const TEXT_MUTED: Color32 = Color32::from_rgb(0x9C, 0xA9, 0xB2);
const TEXT_DIM: Color32 = Color32::from_rgb(0x69, 0x78, 0x82);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Control,
    Shield,
    Account,
    Diagnostics,
    Admin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthScreenMode {
    Login,
    Register,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveDialog {
    None,
    Language,
    Privacy,
    Terms,
    SecurityAudit,
    ConfirmDeleteAccount,
}

pub fn launch_gui(initial_settings: DesktopSettings) -> Result<(), eframe::Error> {
    let icon = IconData {
        rgba: APP_ICON_64_RGBA.to_vec(),
        width: 64,
        height: 64,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Freedom Network")
            .with_icon(Arc::new(icon))
            .with_inner_size([980.0, 690.0])
            .with_min_inner_size([820.0, 600.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Freedom Network",
        options,
        Box::new(move |cc| {
            apply_liquid_glass_theme(&cc.egui_ctx);
            Ok(Box::new(FreedomDesktopApp::new(&cc.egui_ctx, initial_settings)))
        }),
    )
}

fn apply_liquid_glass_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_CARD;
    visuals.panel_fill = BG_ROOT;
    visuals.faint_bg_color = BG_CARD_ALT;
    visuals.extreme_bg_color = BG_ROOT;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.selection.bg_fill = EMERALD_DIM;
    visuals.selection.stroke = Stroke::new(1.0_f32, EMERALD);
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = BG_CARD_ALT;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(0x18, 0x24, 0x2A);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, EMERALD);
    visuals.widgets.active.bg_fill = EMERALD_DIM;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, EMERALD);
    ctx.set_visuals(visuals);
}

struct FreedomDesktopApp {
    settings: DesktopSettings,
    i18n: I18n,
    controller: TunnelController,
    tab: NavTab,
    dialog: ActiveDialog,

    // Embedded Liquid Glass Orb Textures
    orb_connected_tex: TextureHandle,
    orb_idle_tex: TextureHandle,
    icon_3d_google_tex: TextureHandle,
    icon_3d_shield_tex: TextureHandle,
    icon_3d_login_tex: TextureHandle,
    icon_3d_register_tex: TextureHandle,
    icon_3d_control_tex: TextureHandle,
    icon_3d_diagnostics_tex: TextureHandle,
    icon_3d_account_tex: TextureHandle,
    icon_3d_eye_tex: TextureHandle,
    icon_3d_email_tex: TextureHandle,
    icon_3d_lock_tex: TextureHandle,
    icon_3d_gift_tex: TextureHandle,
    icon_3d_logout_tex: TextureHandle,

    // Draft UI state
    lang_search: String,
    targets_draft: String,
    custom_dns_draft: String,
    diag_settings_open: bool,

    // Freedom Cloud Account UI state
    auth_mode: AuthScreenMode,
    email_input: String,
    password_input: String,
    terms_error: bool,
    show_password: bool,
    gift_email_input: String,
    gift_tier_choice: String,
    gift_panel_open: bool,
    api_base_draft: String,
    cloud_profile: Option<CloudUserProfile>,
    cloud_status_msg: String,

    // Live System Status (Maintenance + Announcement)
    system_status: Arc<Mutex<SystemStatus>>,

    // Admin Panel State
    admin_stats: Option<AdminStats>,
    admin_users: Vec<CloudUserProfile>,
    admin_search: String,
    admin_ban_reason: String,
    admin_maint_enabled: bool,
    admin_maint_msg: String,
    admin_ann_enabled: bool,
    admin_ann_title: String,
    admin_ann_body: String,
    admin_ann_level: String,
    admin_loaded: bool,

    // Async diagnostics & audit results
    diag_running: Arc<Mutex<bool>>,
    diag_results: Arc<Mutex<Vec<DiagTargetResult>>>,
    audit_running: Arc<Mutex<bool>>,
    audit_result: Arc<Mutex<Option<SecurityAuditReport>>>,

    // Toast banner
    toast_msg: Option<(String, std::time::Instant)>,
}

impl FreedomDesktopApp {
    fn new(ctx: &egui::Context, settings: DesktopSettings) -> Self {
        let i18n = I18n::load(&settings.language_tag);
        let orb_connected_tex = ctx.load_texture(
            "orb_connected_128",
            ColorImage::from_rgba_unmultiplied([128, 128], ORB_CONNECTED_128_RGBA),
            TextureOptions::LINEAR,
        );
        let orb_idle_tex = ctx.load_texture(
            "orb_idle_128",
            ColorImage::from_rgba_unmultiplied([128, 128], ORB_IDLE_128_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_google_tex = ctx.load_texture(
            "icon_3d_google_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_GOOGLE_64_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_shield_tex = ctx.load_texture(
            "icon_3d_shield_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_SHIELD_64_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_login_tex = ctx.load_texture(
            "icon_3d_login_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_LOGIN_64_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_register_tex = ctx.load_texture(
            "icon_3d_register_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_REGISTER_64_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_control_tex = ctx.load_texture(
            "icon_3d_control_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_CONTROL_64_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_diagnostics_tex = ctx.load_texture(
            "icon_3d_diagnostics_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_DIAGNOSTICS_64_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_account_tex = ctx.load_texture(
            "icon_3d_account_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_ACCOUNT_64_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_eye_tex = ctx.load_texture(
            "icon_3d_eye_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_EYE_64_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_email_tex = ctx.load_texture(
            "icon_3d_email_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_EMAIL_64_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_lock_tex = ctx.load_texture(
            "icon_3d_lock_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_LOCK_64_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_gift_tex = ctx.load_texture(
            "icon_3d_gift_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_GIFT_64_RGBA),
            TextureOptions::LINEAR,
        );
        let icon_3d_logout_tex = ctx.load_texture(
            "icon_3d_logout_64",
            ColorImage::from_rgba_unmultiplied([64, 64], ICON_3D_LOGOUT_64_RGBA),
            TextureOptions::LINEAR,
        );
        let targets_draft = settings.test_targets.join(", ");
        let custom_dns_draft = settings.custom_dns.clone();
        let api_base_draft = settings.cloud_api_base.clone();
        let email_input = settings.cloud_email.clone();
        let cloud_profile = if !settings.cloud_email.is_empty() {
            Some(CloudUserProfile {
                email: settings.cloud_email.clone(),
                email_verified: true,
                tier: settings.cloud_tier.clone(),
                max_devices: match settings.cloud_tier.as_str() {
                    "max" => 6,
                    "pro" => 4,
                    _ => 0,
                },
                adaptive_padding: settings.cloud_tier == "max",
                sid_rotation: settings.cloud_tier == "max",
                multi_port_failover: settings.cloud_tier == "max",
                is_admin: settings.cloud_is_admin,
                is_superadmin: settings.cloud_is_superadmin,
                ..Default::default()
            })
        } else {
            None
        };

        let system_status = Arc::new(Mutex::new(SystemStatus::default()));
        let status_clone = Arc::clone(&system_status);
        let base_clone = settings.cloud_api_base.clone();
        let _ = thread::Builder::new()
            .name("freedom-sys-status".to_owned())
            .spawn(move || {
                if let Ok(st) = fetch_system_status(&base_clone) {
                    *status_clone.lock().unwrap_or_else(|e| e.into_inner()) = st;
                }
            });

        Self {
            settings,
            i18n,
            controller: TunnelController::new(),
            tab: NavTab::Control,
            dialog: ActiveDialog::None,
            orb_connected_tex,
            orb_idle_tex,
            icon_3d_google_tex,
            icon_3d_shield_tex,
            icon_3d_login_tex,
            icon_3d_register_tex,
            icon_3d_control_tex,
            icon_3d_diagnostics_tex,
            icon_3d_account_tex,
            icon_3d_eye_tex,
            icon_3d_email_tex,
            icon_3d_lock_tex,
            icon_3d_gift_tex,
            icon_3d_logout_tex,
            lang_search: String::new(),
            targets_draft,
            custom_dns_draft,
            diag_settings_open: false,
            auth_mode: AuthScreenMode::Login,
            email_input,
            password_input: String::new(),
            terms_error: false,
            show_password: false,
            gift_email_input: String::new(),
            gift_tier_choice: "pro".to_owned(),
            gift_panel_open: false,
            api_base_draft,
            cloud_profile,
            cloud_status_msg: String::new(),
            system_status,
            admin_stats: None,
            admin_users: Vec::new(),
            admin_search: String::new(),
            admin_ban_reason: "Kullanım koşulları ihlali".to_owned(),
            admin_maint_enabled: false,
            admin_maint_msg: "Sunucu planlı bakımdadır. Kısa süre sonra yeniden açılacaktır."
                .to_owned(),
            admin_ann_enabled: false,
            admin_ann_title: String::new(),
            admin_ann_body: String::new(),
            admin_ann_level: "info".to_owned(),
            admin_loaded: false,
            diag_running: Arc::new(Mutex::new(false)),
            diag_results: Arc::new(Mutex::new(Vec::new())),
            audit_running: Arc::new(Mutex::new(false)),
            audit_result: Arc::new(Mutex::new(None)),
            toast_msg: None,
        }
    }

    fn is_signed_in(&self) -> bool {
        !self.settings.cloud_access_token.is_empty()
    }

    fn show_auth_gate(&self) -> bool {
        !self.is_signed_in() && !self.settings.guest_mode
    }

    fn show_toast(&mut self, msg: impl Into<String>) {
        self.toast_msg = Some((msg.into(), std::time::Instant::now()));
    }

    fn persist_settings(&mut self) {
        let _ = self.settings.save_default();
        self.controller.update_live_config(&self.settings);
    }

    fn apply_auth_session(&mut self, s: crate::cloud::AuthSessionResponse) {
        self.settings.cloud_email = s.user.email.clone();
        self.settings.cloud_access_token = s.access_token;
        self.settings.cloud_refresh_token = s.refresh_token;
        self.settings.cloud_tier = s.user.tier.clone();
        self.settings.cloud_is_admin = s.user.is_admin;
        self.settings.cloud_is_superadmin = s.user.is_superadmin;
        self.settings.guest_mode = false;
        self.settings.terms_accepted = true;
        self.cloud_profile = Some(s.user);
        self.password_input.clear();
        self.terms_error = false;
        let _ = self.ensure_fresh_cloud_ticket();
        self.persist_settings();
    }

    fn refresh_system_status_now(&mut self) {
        if let Ok(st) = fetch_system_status(&self.settings.cloud_api_base) {
            *self.system_status.lock().unwrap_or_else(|e| e.into_inner()) = st;
        }
    }

    fn refresh_admin_data(&mut self) {
        if !self.settings.cloud_is_admin || self.settings.cloud_access_token.is_empty() {
            return;
        }
        let base = self.settings.cloud_api_base.clone();
        let tok = self.settings.cloud_access_token.clone();
        match admin_fetch_stats(&base, &tok) {
            Ok(st) => {
                self.admin_maint_enabled = st.maintenance_enabled;
                if !st.maintenance_message.is_empty() {
                    self.admin_maint_msg = st.maintenance_message.clone();
                }
                self.admin_ann_enabled = st.announcement_enabled;
                self.admin_ann_title = st.announcement_title.clone();
                self.admin_ann_body = st.announcement_body.clone();
                if !st.announcement_level.is_empty() {
                    self.admin_ann_level = st.announcement_level.clone();
                }
                self.admin_stats = Some(st);
                self.admin_loaded = true;
            }
            Err(e) => self.show_toast(e),
        }
        if let Ok(users) = admin_list_users(&base, &tok, &self.admin_search) {
            self.admin_users = users;
        }
    }

    fn ensure_fresh_cloud_ticket(&mut self) -> Result<(), String> {
        if self.settings.cloud_access_token.is_empty() {
            return Err("Önce Hesap sekmesinden giriş yapın".to_owned());
        }
        let base = self.settings.cloud_api_base.clone();
        let try_prov = provision_cloud_tunnel(&base, &self.settings.cloud_access_token);
        let ticket = match try_prov {
            Ok(t) => t,
            Err(_) if !self.settings.cloud_refresh_token.is_empty() => {
                let refreshed = refresh_tokens(&base, &self.settings.cloud_refresh_token)?;
                self.settings.cloud_access_token = refreshed.access_token;
                self.settings.cloud_refresh_token = refreshed.refresh_token;
                self.settings.cloud_tier = refreshed.user.tier.clone();
                self.settings.cloud_is_admin = refreshed.user.is_admin;
                self.settings.cloud_is_superadmin = refreshed.user.is_superadmin;
                self.cloud_profile = Some(refreshed.user);
                provision_cloud_tunnel(&base, &self.settings.cloud_access_token)?
            }
            Err(e) => return Err(e),
        };
        self.settings.cloud_tier = ticket.tier.clone();
        self.settings.cloud_provisioned_uri = ticket.primary_uri;
        self.settings.cloud_trojan_uri = ticket
            .fallback_uris
            .iter()
            .find(|u| u.starts_with("freedom+tls://"))
            .cloned()
            .unwrap_or_default();
        self.settings.cloud_failover_uri = ticket
            .fallback_uris
            .iter()
            .find(|u| u.starts_with("freedom://"))
            .cloned()
            .unwrap_or_default();
        if let Some(p) = &mut self.cloud_profile {
            p.tier = ticket.tier;
            p.max_devices = ticket.max_devices;
            p.active_devices = ticket.active_devices;
            p.adaptive_padding = ticket.adaptive_padding;
            p.expires_at = ticket.expires_at;
        }
        self.persist_settings();
        Ok(())
    }

    fn toggle_connection(&mut self) {
        if self.controller.is_running() {
            self.controller.stop();
            return;
        }
        match self.settings.tunnel_mode {
            TunnelMode::FreedomCloud => {
                if let Err(e) = self.ensure_fresh_cloud_ticket()
                    && self.settings.cloud_provisioned_uri.is_empty()
                {
                    self.show_toast(e);
                    self.tab = NavTab::Account;
                    return;
                }
            }
            TunnelMode::DirectDpi => {}
        }
        if let Err(err) = self.controller.start(&self.settings, true) {
            self.show_toast(err);
        }
    }

    fn trigger_diagnostics(&mut self) {
        let mut running = self.diag_running.lock().unwrap_or_else(|e| e.into_inner());
        if *running {
            return;
        }
        *running = true;
        drop(running);
        let targets = self.settings.test_targets.clone();
        let relay = if self.settings.tunnel_mode == TunnelMode::FreedomCloud {
            if !self.settings.cloud_provisioned_uri.is_empty() {
                self.settings.cloud_provisioned_uri.clone()
            } else {
                self.settings.cloud_trojan_uri.clone()
            }
        } else {
            String::new()
        };
        let flag = Arc::clone(&self.diag_running);
        let out = Arc::clone(&self.diag_results);
        let _ = thread::Builder::new()
            .name("freedom-ui-diag".to_owned())
            .spawn(move || {
                let res = run_diagnostics(&targets, &relay);
                *out.lock().unwrap_or_else(|e| e.into_inner()) = res;
                *flag.lock().unwrap_or_else(|e| e.into_inner()) = false;
            });
    }

    fn trigger_security_audit(&mut self) {
        self.dialog = ActiveDialog::SecurityAudit;
        let mut running = self.audit_running.lock().unwrap_or_else(|e| e.into_inner());
        if *running {
            return;
        }
        *running = true;
        drop(running);
        let cfg = self.settings.clone();
        let flag = Arc::clone(&self.audit_running);
        let out = Arc::clone(&self.audit_result);
        let _ = thread::Builder::new()
            .name("freedom-ui-audit".to_owned())
            .spawn(move || {
                let rep = run_security_audit(&cfg, None);
                *out.lock().unwrap_or_else(|e| e.into_inner()) = Some(rep);
                *flag.lock().unwrap_or_else(|e| e.into_inner()) = false;
            });
    }
}

impl eframe::App for FreedomDesktopApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let snap = self.controller.snapshot();
        if self.controller.is_running()
            || *self.diag_running.lock().unwrap_or_else(|e| e.into_inner())
            || *self.audit_running.lock().unwrap_or_else(|e| e.into_inner())
        {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }

        if let Some((_, t)) = &self.toast_msg
            && t.elapsed() > std::time::Duration::from_millis(4000)
        {
            self.toast_msg = None;
        }

        if self.show_auth_gate() {
            egui::CentralPanel::default()
                .frame(
                    Frame::new()
                        .fill(BG_ROOT)
                        .inner_margin(Margin::symmetric(32, 24)),
                )
                .show(ctx, |ui| {
                    self.render_auth_gate(ui);
                });
            self.render_dialogs(ctx);
            return;
        }

        // Left Sidebar Navigation Rail
        egui::SidePanel::left("freedom_sidebar")
            .resizable(false)
            .exact_width(214.0)
            .frame(
                Frame::new()
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(14, 18)),
            )
            .show(ctx, |ui| {
                self.render_sidebar(ui, &snap);
            });

        // Main Content Canvas
        let sys_status = self
            .system_status
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        egui::CentralPanel::default()
            .frame(
                Frame::new()
                    .fill(BG_ROOT)
                    .inner_margin(Margin::symmetric(28, 22)),
            )
            .show(ctx, |ui| {
                if sys_status.maintenance_enabled && !self.settings.cloud_is_admin {
                    Frame::new()
                        .fill(Color32::from_rgba_unmultiplied(0xF5, 0x9E, 0x0B, 28))
                        .stroke(Stroke::new(1.0_f32, AMBER))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(
                                RichText::new("SUNUCU BAKIM MODUNDA")
                                    .color(AMBER)
                                    .strong()
                                    .size(13.0),
                            );
                            ui.label(
                                RichText::new(&sys_status.maintenance_message)
                                    .color(TEXT_PRIMARY)
                                    .size(12.0),
                            );
                        });
                    ui.add_space(10.0);
                }

                if sys_status.announcement_enabled
                    && (!sys_status.announcement_title.is_empty()
                        || !sys_status.announcement_body.is_empty())
                {
                    let ann_col = match sys_status.announcement_level.as_str() {
                        "critical" => RED_ALERT,
                        "warning" => AMBER,
                        _ => EMERALD,
                    };
                    Frame::new()
                        .fill(Color32::from_rgba_unmultiplied(
                            ann_col.r(),
                            ann_col.g(),
                            ann_col.b(),
                            22,
                        ))
                        .stroke(Stroke::new(1.0_f32, ann_col))
                        .corner_radius(CornerRadius::same(12))
                        .inner_margin(Margin::symmetric(14, 10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            if !sys_status.announcement_title.is_empty() {
                                ui.label(
                                    RichText::new(&sys_status.announcement_title)
                                        .color(ann_col)
                                        .strong()
                                        .size(13.0),
                                );
                            }
                            if !sys_status.announcement_body.is_empty() {
                                ui.label(
                                    RichText::new(&sys_status.announcement_body)
                                        .color(TEXT_PRIMARY)
                                        .size(12.0),
                                );
                            }
                        });
                    ui.add_space(10.0);
                }

                if let Some((msg, _)) = &self.toast_msg {
                    Frame::new()
                        .fill(BG_CARD_ALT)
                        .stroke(Stroke::new(1.0_f32, EMERALD))
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.label(RichText::new(msg).color(TEXT_PRIMARY).size(13.0));
                        });
                    ui.add_space(10.0);
                }

                egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                    NavTab::Control => self.render_control_tab(ui, &snap),
                    NavTab::Shield => self.render_shield_tab(ui, &snap),
                    NavTab::Account => self.render_account_tab(ui),
                    NavTab::Diagnostics => self.render_diagnostics_tab(ui, &snap),
                    NavTab::Admin => self.render_admin_tab(ui),
                });
            });

        self.render_dialogs(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.controller.stop();
    }
}

impl FreedomDesktopApp {
    fn render_password_strength(&self, ui: &mut egui::Ui) {
        let pw = &self.password_input;
        let rules = [
            (pw.chars().count() >= 8, self.i18n.tr("pw_rule_len")),
            (pw.chars().any(|c| c.is_uppercase()), self.i18n.tr("pw_rule_upper")),
            (pw.chars().any(|c| c.is_lowercase()), self.i18n.tr("pw_rule_lower")),
            (pw.chars().any(|c| c.is_ascii_digit()), self.i18n.tr("pw_rule_digit")),
            (
                pw.chars().any(|c| !c.is_alphanumeric() && !c.is_whitespace()),
                self.i18n.tr("pw_rule_special"),
            ),
        ];
        let met = rules.iter().filter(|(ok, _)| *ok).count();
        let (col, lbl) = if pw.is_empty() {
            (TEXT_DIM, self.i18n.tr("pw_not_strong"))
        } else if met <= 2 {
            (RED_ALERT, self.i18n.tr("pw_not_strong"))
        } else if met <= 4 {
            (AMBER, self.i18n.tr("pw_medium"))
        } else {
            (EMERALD, self.i18n.tr("pw_strong"))
        };

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            for i in 0..5 {
                let fill = if !pw.is_empty() && i < met { col } else { BORDER_SUBTLE };
                let (rect, _) = ui.allocate_exact_size(Vec2::new(52.0, 5.0), Sense::hover());
                ui.painter().rect_filled(rect, CornerRadius::same(3), fill);
            }
            ui.add_space(6.0);
            ui.label(RichText::new(lbl).color(col).strong().size(11.5));
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new(self.i18n.tr("pw_hint_title"))
                .color(TEXT_MUTED)
                .size(11.0),
        );
        for (ok, text) in &rules {
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(if *ok { "✓" } else { "○" })
                        .color(if *ok { EMERALD } else { TEXT_DIM })
                        .strong()
                        .size(11.5),
                );
                ui.label(
                    RichText::new(text)
                        .color(if *ok { EMERALD } else { TEXT_MUTED })
                        .size(11.0),
                );
            });
        }
    }

    fn render_auth_form_inner(&mut self, ui: &mut egui::Ui, show_guest: bool) {
        // 3D Google + Colorful 3D Login / Register pill tabs
        ui.horizontal(|ui| {
            let g_btn = egui::Button::image_and_text(
                egui::Image::new(&self.icon_3d_google_tex)
                    .fit_to_exact_size(Vec2::splat(20.0))
                    .corner_radius(CornerRadius::same(5)),
                RichText::new(self.i18n.tr("auth_google"))
                    .color(Color32::from_rgb(0x0A, 0x0F, 0x14))
                    .strong()
                    .size(12.5),
            )
            .fill(Color32::from_rgb(0xF3, 0xF6, 0xF8))
            .corner_radius(CornerRadius::same(10))
            .min_size(Vec2::new(370.0, 36.0));
            if ui.add(g_btn).clicked() {
                if !self.settings.terms_accepted {
                    self.terms_error = true;
                } else {
                    self.cloud_status_msg = "Android uygulamasında Google ile giriş yapıp aynı e-posta ile buradan devam edebilirsiniz.".to_owned();
                }
            }
        });
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            let tabs = [
                (
                    AuthScreenMode::Login,
                    self.i18n.tr("auth_tab_login"),
                    EMERALD,
                    &self.icon_3d_login_tex,
                ),
                (
                    AuthScreenMode::Register,
                    self.i18n.tr("auth_tab_register"),
                    VIOLET,
                    &self.icon_3d_register_tex,
                ),
            ];
            for (m, lbl, tint, tex) in tabs {
                let active = self.auth_mode == m;
                let fill = if active {
                    Color32::from_rgba_unmultiplied(tint.r(), tint.g(), tint.b(), 48)
                } else {
                    BG_CARD_ALT
                };
                let stroke = Stroke::new(1.0_f32, if active { tint } else { BORDER_SUBTLE });
                let btn = egui::Button::image_and_text(
                    egui::Image::new(tex)
                        .fit_to_exact_size(Vec2::splat(20.0))
                        .corner_radius(CornerRadius::same(5)),
                    RichText::new(lbl)
                        .color(if active { tint } else { TEXT_MUTED })
                        .strong()
                        .size(12.5),
                )
                .fill(fill)
                .stroke(stroke)
                .corner_radius(CornerRadius::same(10))
                .min_size(Vec2::new(180.0, 34.0));
                if ui.add(btn).clicked() {
                    self.auth_mode = m;
                    self.cloud_status_msg.clear();
                }
            }
        });
        ui.add_space(12.0);

        ui.horizontal(|ui| {
            ui.add(egui::Image::new(&self.icon_3d_email_tex).fit_to_exact_size(Vec2::splat(20.0)));
            ui.label(RichText::new(self.i18n.tr("auth_email")).color(TEXT_MUTED).size(12.0));
            ui.add(
                egui::TextEdit::singleline(&mut self.email_input)
                    .hint_text("ornek@eposta.com")
                    .desired_width(270.0),
            );
        });
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.add(egui::Image::new(&self.icon_3d_lock_tex).fit_to_exact_size(Vec2::splat(20.0)));
            ui.label(RichText::new(self.i18n.tr("auth_password")).color(TEXT_MUTED).size(12.0));
            ui.add(
                egui::TextEdit::singleline(&mut self.password_input)
                    .password(!self.show_password)
                    .hint_text("********")
                    .desired_width(235.0),
            );
            let eye_btn = egui::Button::image(
                egui::Image::new(&self.icon_3d_eye_tex).fit_to_exact_size(Vec2::splat(20.0)),
            )
            .fill(if self.show_password {
                Color32::from_rgba_unmultiplied(0x10, 0xB9, 0x81, 48)
            } else {
                Color32::TRANSPARENT
            })
            .frame(false);
            if ui.add(eye_btn).clicked() {
                self.show_password = !self.show_password;
            }
        });

        if self.auth_mode == AuthScreenMode::Register {
            self.render_password_strength(ui);
        }

        ui.add_space(10.0);
        let base = self.settings.cloud_api_base.clone();
        let is_register = self.auth_mode == AuthScreenMode::Register;
        let btn_lbl = if is_register {
            self.i18n.tr("auth_register_btn")
        } else {
            self.i18n.tr("auth_login_btn")
        };
        let btn_fill = if is_register { VIOLET } else { EMERALD };
        let btn_text = if is_register { Color32::WHITE } else { BG_ROOT };
        if ui
            .add(
                egui::Button::new(RichText::new(btn_lbl).color(btn_text).strong().size(13.5))
                    .fill(btn_fill)
                    .corner_radius(CornerRadius::same(10))
                    .min_size(Vec2::new(370.0, 36.0)),
            )
            .clicked()
        {
            if !self.settings.terms_accepted {
                self.terms_error = true;
            } else if is_register {
                match register_email(&base, &self.email_input, &self.password_input) {
                    Ok(s) => {
                        self.apply_auth_session(s);
                        self.show_toast("Hesap oluşturuldu ve oturum açıldı");
                    }
                    Err(e) => self.cloud_status_msg = e,
                }
            } else {
                match login_email(&base, &self.email_input, &self.password_input) {
                    Ok(s) => {
                        self.apply_auth_session(s);
                        self.show_toast("Oturum açıldı");
                    }
                    Err(e) => self.cloud_status_msg = e,
                }
            }
        }

        if !self.cloud_status_msg.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new(&self.cloud_status_msg).color(AMBER).size(11.5));
        }

        if show_guest {
            ui.add_space(8.0);
            if ui
                .add(
                    egui::Button::new(
                        RichText::new(self.i18n.tr("auth_guest"))
                            .color(TEXT_PRIMARY)
                            .size(12.0),
                    )
                    .fill(BG_CARD_ALT)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(10))
                    .min_size(Vec2::new(370.0, 32.0)),
                )
                .clicked()
            {
                if !self.settings.terms_accepted {
                    self.terms_error = true;
                } else {
                    self.settings.guest_mode = true;
                    self.settings.tunnel_mode = TunnelMode::DirectDpi;
                    self.persist_settings();
                }
            }
        }

        // Terms & Privacy pinned at the VERY BOTTOM — animated glow around checkbox if unticked (no error text!)
        ui.add_space(10.0);
        let glow_active = self.terms_error && !self.settings.terms_accepted;
        let pulse = if glow_active {
            ui.ctx().request_repaint();
            let t = ui.input(|i| i.time);
            ((t * 4.5).sin() * 0.5 + 0.5) as f32
        } else {
            0.0
        };
        let frame_fill = if glow_active {
            Color32::from_rgba_unmultiplied(0x10, 0xB9, 0x81, (22.0 + 34.0 * pulse) as u8)
        } else {
            Color32::TRANSPARENT
        };
        let frame_stroke = if glow_active {
            Stroke::new(1.8_f32, Color32::from_rgba_unmultiplied(0x10, 0xB9, 0x81, (140.0 + 115.0 * pulse) as u8))
        } else {
            Stroke::NONE
        };
        Frame::new()
            .fill(frame_fill)
            .stroke(frame_stroke)
            .corner_radius(CornerRadius::same(10))
            .inner_margin(Margin::symmetric(8, 5))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if ui.checkbox(&mut self.settings.terms_accepted, "").changed()
                        && self.settings.terms_accepted
                    {
                        self.terms_error = false;
                    }
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(self.i18n.tr("auth_terms_label"))
                                .color(if glow_active { EMERALD } else { TEXT_MUTED })
                                .size(11.0),
                        );
                        ui.horizontal(|ui| {
                            if ui
                                .link(RichText::new(self.i18n.tr("auth_terms_link")).color(EMERALD).size(11.0))
                                .clicked()
                            {
                                self.dialog = ActiveDialog::Terms;
                            }
                            ui.label(RichText::new("·").color(TEXT_DIM));
                            if ui
                                .link(RichText::new(self.i18n.tr("auth_privacy_link")).color(EMERALD).size(11.0))
                                .clicked()
                            {
                                self.dialog = ActiveDialog::Privacy;
                            }
                        });
                    });
                });
            });
    }

    fn render_auth_gate(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(18.0);
            let orb_img = egui::Image::new(&self.orb_connected_tex)
                .fit_to_exact_size(Vec2::splat(88.0))
                .corner_radius(CornerRadius::same(44));
            ui.add(orb_img);
            ui.add_space(10.0);
            ui.label(
                RichText::new("Freedom Network")
                    .color(TEXT_PRIMARY)
                    .strong()
                    .size(24.0),
            );
            ui.label(
                RichText::new(self.i18n.tr("auth_tagline"))
                    .color(TEXT_MUTED)
                    .size(12.5),
            );
            ui.add_space(16.0);
        });

        ui.vertical_centered(|ui| {
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(18))
                .inner_margin(Margin::same(22))
                .show(ui, |ui| {
                    ui.set_max_width(440.0);
                    self.render_auth_form_inner(ui, true);
                });
        });
    }

    fn render_sidebar(&mut self, ui: &mut egui::Ui, snap: &TelemetrySnapshot) {
        ui.horizontal(|ui| {
            ui.add(egui::Image::new(&self.icon_3d_shield_tex).fit_to_exact_size(Vec2::splat(30.0)).corner_radius(CornerRadius::same(7)));
            ui.add_space(6.0);
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Freedom")
                        .color(TEXT_PRIMARY)
                        .strong()
                        .size(16.0),
                );
                let (sub, sub_col) = if self.settings.cloud_is_superadmin {
                    ("SUPERADMIN · Max", VIOLET)
                } else if self.settings.cloud_is_admin {
                    ("ADMIN · Cloud v1.0", AMBER)
                } else {
                    match self.settings.cloud_tier.as_str() {
                        "max" => ("MAX · Cloud v1.0", VIOLET),
                        "pro" => ("PRO · Cloud v1.0", EMERALD),
                        _ if self.settings.guest_mode && !self.is_signed_in() => {
                            ("Freedom Free", TEXT_MUTED)
                        }
                        _ => ("Network v1.0", TEXT_DIM),
                    }
                };
                ui.label(RichText::new(sub).color(sub_col).size(11.0).strong());
            });
        });

        ui.add_space(24.0);

        let mut nav_items = vec![
            (NavTab::Control, self.i18n.tr("tab_control")),
            (NavTab::Shield, self.i18n.tr("tab_shield")),
            (NavTab::Account, "Hesap & Pro".to_owned()),
            (NavTab::Diagnostics, self.i18n.tr("tab_diagnostics")),
        ];
        if self.settings.cloud_is_admin {
            nav_items.push((NavTab::Admin, "Yönetici Paneli".to_owned()));
        }

        for (target, label) in nav_items {
            let selected = self.tab == target;
            let accent = if target == NavTab::Admin {
                VIOLET
            } else {
                EMERALD
            };
            let fill = if selected {
                Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 30)
            } else {
                Color32::TRANSPARENT
            };
            let border = if selected {
                Stroke::new(
                    1.0_f32,
                    Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), 105),
                )
            } else {
                Stroke::NONE
            };
            let resp = Frame::new()
                .fill(fill)
                .stroke(border)
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let nav_tex = match target {
                            NavTab::Control => &self.icon_3d_control_tex,
                            NavTab::Shield => &self.icon_3d_shield_tex,
                            NavTab::Account => &self.icon_3d_account_tex,
                            NavTab::Diagnostics => &self.icon_3d_diagnostics_tex,
                            NavTab::Admin => &self.icon_3d_gift_tex,
                        };
                        ui.add(egui::Image::new(nav_tex).fit_to_exact_size(Vec2::splat(20.0)));
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new(label)
                                .color(if selected { TEXT_PRIMARY } else { TEXT_MUTED })
                                .size(14.0)
                                .strong(),
                        );
                    });
                })
                .response
                .interact(Sense::click());
            if resp.clicked() {
                self.tab = target;
                if target == NavTab::Admin && !self.admin_loaded {
                    self.refresh_admin_data();
                }
            }
            ui.add_space(6.0);
        }

        // Bottom Transport & Privilege Footer Card
        ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(12))
                .inner_margin(Margin::same(10))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    let priv_text = if snap.is_admin {
                        "L3 Wintun (Admin)"
                    } else {
                        "Yerel Proxy (Sıfır-Yetki)"
                    };
                    let dot_color = match snap.state {
                        TunnelState::Connected => EMERALD,
                        TunnelState::Connecting => AMBER,
                        TunnelState::FailClosed | TunnelState::Error => RED_ALERT,
                        TunnelState::Disconnected => TEXT_DIM,
                    };
                    ui.horizontal(|ui| {
                        paint_nav_dot(ui, dot_color, true);
                        ui.label(
                            RichText::new(priv_text)
                                .color(TEXT_PRIMARY)
                                .size(11.5)
                                .strong(),
                        );
                    });
                    if snap.proxy_port > 0 {
                        ui.label(
                            RichText::new(format!("127.0.0.1:{}", snap.proxy_port))
                                .color(EMERALD)
                                .monospace()
                                .size(11.0),
                        );
                    } else {
                        ui.label(
                            RichText::new("Pure Rust · 9928/9929/9930")
                                .color(TEXT_DIM)
                                .size(10.5),
                        );
                    }
                });
        });
    }

    fn render_control_tab(&mut self, ui: &mut egui::Ui, snap: &TelemetrySnapshot) {
        ui.vertical_centered(|ui| {
            ui.add_space(8.0);

            if paint_hero_orb_button(
                ui,
                snap.state,
                &self.orb_connected_tex,
                &self.orb_idle_tex,
            ) {
                self.toggle_connection();
            }

            ui.add_space(14.0);

            let (status_text, status_color) = match snap.state {
                TunnelState::Disconnected => (self.i18n.tr("status_ready"), TEXT_MUTED),
                TunnelState::Connecting => (self.i18n.tr("status_connecting"), AMBER),
                TunnelState::Connected => (self.i18n.tr("status_connected"), EMERALD),
                TunnelState::FailClosed => (self.i18n.tr("status_locked"), RED_ALERT),
                TunnelState::Error => (self.i18n.tr("status_error"), RED_ALERT),
            };
            ui.label(
                RichText::new(status_text)
                    .color(status_color)
                    .size(20.0)
                    .strong(),
            );

            if snap.state == TunnelState::Connected || snap.state == TunnelState::Connecting {
                let h = snap.elapsed_secs / 3600;
                let m = (snap.elapsed_secs % 3600) / 60;
                let s = snap.elapsed_secs % 60;
                ui.label(
                    RichText::new(format!("{h:02}:{m:02}:{s:02}"))
                        .color(TEXT_MUTED)
                        .monospace()
                        .size(14.0),
                );
            } else if snap.fail_closed {
                ui.label(
                    RichText::new(self.i18n.tr("status_fail_closed"))
                        .color(RED_ALERT)
                        .size(12.5),
                );
            } else if !snap.last_error.is_empty() {
                ui.label(RichText::new(&snap.last_error).color(RED_ALERT).size(12.0));
            }

            ui.add_space(18.0);

            // 2-Way Liquid Glass Route Mode Pill (Doğrudan DPI | Freedom Cloud)
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(22))
                .inner_margin(Margin::same(4))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let modes = [
                            (TunnelMode::DirectDpi, self.i18n.tr("mode_direct_dpi"), EMERALD),
                            (
                                TunnelMode::FreedomCloud,
                                if self.settings.cloud_tier == "max" {
                                    "Freedom Max".to_owned()
                                } else if self.settings.cloud_tier == "pro" {
                                    "Freedom Pro".to_owned()
                                } else {
                                    "Freedom Cloud".to_owned()
                                },
                                if self.settings.cloud_tier == "max" {
                                    VIOLET
                                } else {
                                    EMERALD
                                },
                            ),
                        ];
                        for (mode, label, accent) in modes {
                            let active = self.settings.tunnel_mode == mode;
                            let btn = egui::Button::new(
                                RichText::new(label)
                                    .color(if active { BG_ROOT } else { TEXT_MUTED })
                                    .strong()
                                    .size(13.0),
                            )
                            .fill(if active { accent } else { Color32::TRANSPARENT })
                            .stroke(Stroke::NONE)
                            .corner_radius(CornerRadius::same(18))
                            .min_size(Vec2::new(172.0, 36.0));
                            if ui.add(btn).clicked() && !active {
                                if mode == TunnelMode::FreedomCloud && !self.is_signed_in() {
                                    self.show_toast(
                                        "Freedom Cloud için lütfen Hesap sekmesinden giriş yapın",
                                    );
                                    self.tab = NavTab::Account;
                                } else {
                                    self.settings.tunnel_mode = mode;
                                    self.persist_settings();
                                    if self.controller.is_running() {
                                        self.controller.stop();
                                        let _ = self.controller.start(&self.settings, true);
                                    }
                                }
                            }
                        }
                    });
                });

            // Zero-Admin Proxy Helper Bar
            if snap.proxy_port > 0 {
                ui.add_space(14.0);
                Frame::new()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(
                        1.0_f32,
                        if snap.gpo_locked {
                            AMBER
                        } else {
                            BORDER_SUBTLE
                        },
                    ))
                    .corner_radius(CornerRadius::same(14))
                    .inner_margin(Margin::symmetric(16, 10))
                    .show(ui, |ui| {
                        ui.horizontal(|ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Tarayıcıyı Proxy ile Aç")
                                            .color(BG_ROOT)
                                            .strong()
                                            .size(13.0),
                                    )
                                    .fill(EMERALD)
                                    .corner_radius(CornerRadius::same(10))
                                    .min_size(Vec2::new(175.0, 34.0)),
                                )
                                .clicked()
                            {
                                match launch_isolated_proxy_browser(snap.proxy_port) {
                                    Ok(name) => self.show_toast(format!("Başlatıldı: {name}")),
                                    Err(e) => self.show_toast(e),
                                }
                            }
                            ui.add_space(8.0);
                            let addr_str = format!("http://127.0.0.1:{}", snap.proxy_port);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(&addr_str)
                                            .color(TEXT_PRIMARY)
                                            .monospace()
                                            .size(12.0),
                                    )
                                    .fill(BG_CARD_ALT)
                                    .corner_radius(CornerRadius::same(10))
                                    .min_size(Vec2::new(145.0, 34.0)),
                                )
                                .clicked()
                            {
                                ui.ctx().copy_text(addr_str);
                                self.show_toast("Proxy adresi kopyalandı");
                            }
                        });
                        if snap.gpo_locked {
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(
                                    "HKCU Sistem Proxy GPO ile kilitli — yukarıdaki butonla izole tarayıcıyı açın.",
                                )
                                .color(AMBER)
                                .size(11.5),
                            );
                        }
                    });
            }
        });

        ui.add_space(22.0);

        // 4-Column Liquid Glass Telemetry Card
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                ui.columns(4, |cols| {
                    let route_val = if snap.state == TunnelState::Disconnected {
                        match self.settings.tunnel_mode {
                            TunnelMode::DirectDpi => self.i18n.tr("mode_direct_dpi"),
                            TunnelMode::FreedomCloud => "Freedom Cloud".to_owned(),
                        }
                    } else {
                        snap.route_label.clone()
                    };
                    let plan_val = if self.settings.cloud_is_superadmin {
                        "Superadmin · Max"
                    } else {
                        match self.settings.cloud_tier.as_str() {
                            "max" => "Max (6 Cihaz)",
                            "pro" => "Pro (4 Cihaz)",
                            _ => "Ücretsiz",
                        }
                    };
                    let plan_col = if self.settings.cloud_is_superadmin
                        || self.settings.cloud_tier == "max"
                    {
                        VIOLET
                    } else if self.settings.cloud_tier == "pro" {
                        EMERALD
                    } else {
                        TEXT_MUTED
                    };
                    render_metric_cell(
                        &mut cols[0],
                        &self.i18n.tr("metric_route"),
                        &route_val,
                        EMERALD,
                    );
                    render_metric_cell(
                        &mut cols[1],
                        &self.i18n.tr("metric_dns"),
                        &snap.dns_label,
                        TEXT_PRIMARY,
                    );
                    render_metric_cell(&mut cols[2], "Plan", plan_val, plan_col);
                    render_metric_cell(
                        &mut cols[3],
                        &self.i18n.tr("metric_protected"),
                        &snap.protected_conns.to_string(),
                        TEXT_PRIMARY,
                    );
                });

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    let transport_desc = match snap.transport {
                        TransportKind::WintunL3 => "Wintun L3 TUN · X25519 + ChaCha20-Poly1305",
                        TransportKind::FreedomProxy => {
                            "Üçlü Port (9929/9930/9928 Trojan-Stealth) AEAD Multiplex"
                        }
                        TransportKind::DirectDpiProxy => "Yerel DPI Desync + Güvenli DNS",
                        TransportKind::None => "Beklemede · Korumayı başlatmak için dokunun",
                    };
                    ui.label(RichText::new(transport_desc).color(TEXT_MUTED).size(12.0));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(
                            RichText::new("Zero-Log · Liquid Glass v1.0")
                                .color(TEXT_DIM)
                                .size(11.5),
                        );
                    });
                });
            });
    }

    fn render_shield_tab(&mut self, ui: &mut egui::Ui, _snap: &TelemetrySnapshot) {
        // Shield & Speed Switches (Custom Relay & Adblock completely removed)
        section_header(ui, &self.i18n.tr("section_shield_speed"));
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(Margin::same(16))
            .show(ui, |ui| {
                let mut changed = false;
                changed |= render_toggle_row(
                    ui,
                    &self.i18n.tr("switch_dns_title"),
                    &self.i18n.tr("switch_dns_subtitle"),
                    &mut self.settings.strict_dns_shield,
                );
                ui.separator();
                changed |= render_toggle_row(
                    ui,
                    &self.i18n.tr("switch_low_latency_title"),
                    &self.i18n.tr("switch_low_latency_subtitle"),
                    &mut self.settings.low_latency_priority,
                );
                ui.separator();
                changed |= render_toggle_row(
                    ui,
                    &self.i18n.tr("switch_http3_title"),
                    &self.i18n.tr("switch_http3_subtitle"),
                    &mut self.settings.quic_passthrough,
                );
                ui.separator();
                changed |= render_toggle_row(
                    ui,
                    &self.i18n.tr("switch_webrtc_title"),
                    &self.i18n.tr("switch_webrtc_subtitle"),
                    &mut self.settings.webrtc_stun_shield,
                );
                if changed {
                    self.persist_settings();
                }
            });

        ui.add_space(16.0);

        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                if render_action_row(
                    ui,
                    &self.i18n.tr("row_security_check"),
                    "HKCU GPO · IPv6 · STUN · AEAD",
                ) {
                    self.trigger_security_audit();
                }
                ui.separator();
                let lang_name = format!(
                    "{} ({})",
                    self.i18n.native_name_for(&self.settings.language_tag),
                    self.i18n.active_tag()
                );
                if render_action_row(ui, &self.i18n.tr("row_language_title"), &lang_name) {
                    self.lang_search.clear();
                    self.dialog = ActiveDialog::Language;
                }
                ui.separator();
                if render_action_row(ui, &self.i18n.tr("row_privacy_policy"), "DPAPI · Zero-Log") {
                    self.dialog = ActiveDialog::Privacy;
                }
                ui.separator();
                if render_action_row(ui, "Kullanım Koşulları", "Hizmet Sözleşmesi") {
                    self.dialog = ActiveDialog::Terms;
                }
            });
    }

    fn render_admin_tab(&mut self, ui: &mut egui::Ui) {
        if !self.settings.cloud_is_admin {
            ui.label(RichText::new("Bu alan yalnızca yöneticiler içindir.").color(RED_ALERT));
            return;
        }
        ui.horizontal(|ui| {
            section_header(ui, "YÖNETİCİ KONTROL PANELİ — FREEDOM CLOUD");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .add(
                        egui::Button::new(RichText::new("Verileri Yenile").color(BG_ROOT).strong())
                            .fill(EMERALD)
                            .corner_radius(CornerRadius::same(8)),
                    )
                    .clicked()
                {
                    self.refresh_admin_data();
                    self.refresh_system_status_now();
                }
            });
        });

        if let Some(st) = &self.admin_stats {
            ui.columns(4, |cols| {
                render_diag_card(
                    &mut cols[0],
                    "Toplam / Ücretli",
                    &format!("{} / {} Pro · {} Max", st.total_users, st.pro_users, st.max_users),
                    EMERALD,
                );
                render_diag_card(
                    &mut cols[1],
                    "Aktif Oturum / Cihaz",
                    &format!("{} / {}", st.active_sessions, st.active_devices),
                    TEXT_PRIMARY,
                );
                render_diag_card(
                    &mut cols[2],
                    "Trojan-Stealth / Decoy",
                    &format!("{} / {}", st.trojan_stealth_sessions, st.trojan_decoy_served),
                    VIOLET,
                );
                render_diag_card(
                    &mut cols[3],
                    "RAM / Yasaklı / Admin",
                    &format!("{} MB · {} Ban · {} Adm", st.memory_rss_mb, st.banned_users, st.admin_users),
                    AMBER,
                );
            });
            ui.add_space(14.0);
        }

        let base = self.settings.cloud_api_base.clone();
        let tok = self.settings.cloud_access_token.clone();

        // Maintenance & Live Announcement Controls
        ui.columns(2, |cols| {
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(14))
                .show(&mut cols[0], |ui| {
                    ui.label(
                        RichText::new("Sunucu Bakım Modu")
                            .color(AMBER)
                            .strong()
                            .size(13.5),
                    );
                    ui.add_space(6.0);
                    ui.checkbox(&mut self.admin_maint_enabled, "Bakım Modu Aktif (Adminler hariç erişim durur)");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.admin_maint_msg)
                            .desired_width(ui.available_width())
                            .hint_text("Bakım mesajı..."),
                    );
                    ui.add_space(8.0);
                    if ui
                        .add(
                            egui::Button::new(RichText::new("Bakım Durumunu Kaydet").color(BG_ROOT).strong())
                                .fill(AMBER)
                                .corner_radius(CornerRadius::same(8)),
                        )
                        .clicked()
                    {
                        match admin_set_maintenance(
                            &base,
                            &tok,
                            self.admin_maint_enabled,
                            &self.admin_maint_msg,
                        ) {
                            Ok(m) => {
                                self.show_toast(m);
                                self.refresh_system_status_now();
                                self.refresh_admin_data();
                            }
                            Err(e) => self.show_toast(e),
                        }
                    }
                });

            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(14))
                .show(&mut cols[1], |ui| {
                    ui.label(
                        RichText::new("Canlı Duyuru Yayını")
                            .color(EMERALD)
                            .strong()
                            .size(13.5),
                    );
                    ui.add_space(6.0);
                    ui.checkbox(&mut self.admin_ann_enabled, "Duyuru Aktif");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.admin_ann_title)
                            .desired_width(ui.available_width())
                            .hint_text("Duyuru başlığı"),
                    );
                    ui.add_space(4.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.admin_ann_body)
                            .desired_width(ui.available_width())
                            .hint_text("Duyuru metni"),
                    );
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        for lvl in ["info", "warning", "critical"] {
                            if ui.selectable_label(self.admin_ann_level == lvl, lvl).clicked() {
                                self.admin_ann_level = lvl.to_owned();
                            }
                        }
                        if ui
                            .add(
                                egui::Button::new(RichText::new("Yayınla").color(BG_ROOT).strong())
                                    .fill(EMERALD)
                                    .corner_radius(CornerRadius::same(8)),
                            )
                            .clicked()
                        {
                            match admin_set_announcement(
                                &base,
                                &tok,
                                self.admin_ann_enabled,
                                &self.admin_ann_title,
                                &self.admin_ann_body,
                                &self.admin_ann_level,
                            ) {
                                Ok(m) => {
                                    self.show_toast(m);
                                    self.refresh_system_status_now();
                                    self.refresh_admin_data();
                                }
                                Err(e) => self.show_toast(e),
                            }
                        }
                    });
                });
        });

        ui.add_space(14.0);

        // User Management Card
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Kullanıcı Yönetimi").color(TEXT_PRIMARY).strong().size(13.5));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.admin_search)
                            .hint_text("E-posta ara...")
                            .desired_width(210.0),
                    );
                    if ui.button("Ara").clicked()
                        && let Ok(list) = admin_list_users(&base, &tok, &self.admin_search)
                    {
                        self.admin_users = list;
                    }
                    ui.label(RichText::new("Ban Nedeni:").color(TEXT_DIM).size(11.5));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.admin_ban_reason)
                            .desired_width(170.0),
                    );
                });
                ui.add_space(8.0);
                ui.separator();

                let users_snapshot = self.admin_users.clone();
                let mut need_refresh = false;
                for u in users_snapshot {
                    ui.horizontal(|ui| {
                        let role_tag = if u.is_superadmin {
                            "[SUPERADMIN]"
                        } else if u.is_admin {
                            "[ADMIN]"
                        } else {
                            ""
                        };
                        let ban_tag = if u.banned { " [BANLI]" } else { "" };
                        ui.label(
                            RichText::new(format!("{} ({}) {}{}", u.email, u.tier.to_uppercase(), role_tag, ban_tag))
                                .color(if u.banned { RED_ALERT } else if u.is_admin { VIOLET } else { TEXT_PRIMARY })
                                .size(12.5),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if !u.is_superadmin {
                                let ban_lbl = if u.banned { "Yasağı Kaldır" } else { "Banla" };
                                if ui
                                    .button(RichText::new(ban_lbl).color(if u.banned { EMERALD } else { RED_ALERT }).size(11.5))
                                    .clicked()
                                {
                                    match admin_set_ban(&base, &tok, &u.email, !u.banned, &self.admin_ban_reason) {
                                        Ok(m) => {
                                            self.show_toast(m);
                                            need_refresh = true;
                                        }
                                        Err(e) => self.show_toast(e),
                                    }
                                }
                                let role_lbl = if u.is_admin { "Admin Al" } else { "Admin Yap" };
                                if ui.button(RichText::new(role_lbl).color(AMBER).size(11.5)).clicked() {
                                    match admin_set_role(&base, &tok, &u.email, !u.is_admin) {
                                        Ok(m) => {
                                            self.show_toast(m);
                                            need_refresh = true;
                                        }
                                        Err(e) => self.show_toast(e),
                                    }
                                }
                                if ui.button(RichText::new("+Max 30g").color(VIOLET).size(11.5)).clicked() {
                                    match admin_grant_plan(&base, &tok, &u.email, "max", 30) {
                                        Ok(m) => {
                                            self.show_toast(m);
                                            need_refresh = true;
                                        }
                                        Err(e) => self.show_toast(e),
                                    }
                                }
                                if ui.button(RichText::new("+Pro 30g").color(EMERALD).size(11.5)).clicked() {
                                    match admin_grant_plan(&base, &tok, &u.email, "pro", 30) {
                                        Ok(m) => {
                                            self.show_toast(m);
                                            need_refresh = true;
                                        }
                                        Err(e) => self.show_toast(e),
                                    }
                                }
                            }
                        });
                    });
                    ui.separator();
                }
                if need_refresh {
                    self.refresh_admin_data();
                }
            });
    }

    fn render_account_tab(&mut self, ui: &mut egui::Ui) {
        section_header(ui, "FREEDOM CLOUD — HESAP & ABONELİK");

        // Signed-in vs Auth Screen
        if !self.settings.cloud_access_token.is_empty() {
            let prof = self.cloud_profile.clone().unwrap_or(CloudUserProfile {
                email: self.settings.cloud_email.clone(),
                tier: self.settings.cloud_tier.clone(),
                ..Default::default()
            });
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, EMERALD))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(16))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(&prof.email)
                                    .color(TEXT_PRIMARY)
                                    .strong()
                                    .size(15.0),
                            );
                            let badge = format!(
                                "Plan: {} · Cihazlar: {} / {}",
                                prof.tier_display(),
                                prof.active_devices,
                                prof.max_devices
                            );
                            ui.label(
                                RichText::new(badge)
                                    .color(if prof.tier == "max" {
                                        VIOLET
                                    } else if prof.is_paid() {
                                        EMERALD
                                    } else {
                                        AMBER
                                    })
                                    .size(12.5)
                                    .strong(),
                            );
                        });
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::image_and_text(
                                        egui::Image::new(&self.icon_3d_logout_tex).fit_to_exact_size(Vec2::splat(18.0)),
                                        RichText::new("Çıkış Yap").color(TEXT_PRIMARY).strong(),
                                    )
                                    .fill(Color32::from_rgba_unmultiplied(0xEF, 0x44, 0x44, 42))
                                    .stroke(Stroke::new(1.0_f32, RED_ALERT))
                                    .corner_radius(CornerRadius::same(8)),
                                )
                                .clicked()
                            {
                                self.controller.stop();
                                self.settings.clear_cloud_session();
                                self.cloud_profile = None;
                                self.persist_settings();
                                self.show_toast("Oturum kapatıldı");
                            }
                            ui.add_space(6.0);
                            if ui
                                .add(
                                    egui::Button::image_and_text(
                                        egui::Image::new(&self.icon_3d_gift_tex).fit_to_exact_size(Vec2::splat(18.0)),
                                        RichText::new("Arkadaşa Hediye").color(TEXT_PRIMARY).strong(),
                                    )
                                    .fill(Color32::from_rgba_unmultiplied(0x8B, 0x5C, 0xF6, 48))
                                    .stroke(Stroke::new(1.0_f32, VIOLET))
                                    .corner_radius(CornerRadius::same(8)),
                                )
                                .clicked()
                            {
                                self.gift_panel_open = !self.gift_panel_open;
                            }
                            ui.add_space(6.0);
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Tüneli Eşitle").color(BG_ROOT).strong(),
                                    )
                                    .fill(EMERALD)
                                    .corner_radius(CornerRadius::same(8)),
                                )
                                .clicked()
                            {
                                match fetch_profile(
                                    &self.settings.cloud_api_base,
                                    &self.settings.cloud_access_token,
                                ) {
                                    Ok(p) => {
                                        self.settings.cloud_tier = p.tier.clone();
                                        self.settings.cloud_is_admin = p.is_admin;
                                        self.settings.cloud_is_superadmin = p.is_superadmin;
                                        self.cloud_profile = Some(p);
                                        if let Err(e) = self.ensure_fresh_cloud_ticket() {
                                            self.show_toast(e);
                                        } else {
                                            self.show_toast("Freedom Cloud tüneli güncellendi");
                                        }
                                    }
                                    Err(e) => self.show_toast(e),
                                }
                            }
                        });
                    });

                    if self.gift_panel_open {
                        ui.add_space(10.0);
                        Frame::new()
                            .fill(BG_CARD_ALT)
                            .stroke(Stroke::new(1.0_f32, VIOLET))
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::same(10))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.add(egui::Image::new(&self.icon_3d_gift_tex).fit_to_exact_size(Vec2::splat(20.0)));
                                    ui.label(RichText::new("Arkadaşa Abonelik Ver (30 Gün)").color(VIOLET).strong().size(12.5));
                                });
                                ui.add_space(6.0);
                                if self.settings.cloud_is_admin || self.settings.cloud_is_superadmin {
                                    ui.horizontal(|ui| {
                                        ui.add(
                                            egui::TextEdit::singleline(&mut self.gift_email_input)
                                                .hint_text("arkadas@eposta.com")
                                                .desired_width(210.0),
                                        );
                                        if ui.selectable_label(self.gift_tier_choice == "pro", "Pro").clicked() {
                                            self.gift_tier_choice = "pro".to_owned();
                                        }
                                        if ui.selectable_label(self.gift_tier_choice == "max", "Max").clicked() {
                                            self.gift_tier_choice = "max".to_owned();
                                        }
                                        if ui
                                            .add(
                                                egui::Button::new(RichText::new("Tanımla").color(BG_ROOT).strong())
                                                    .fill(EMERALD)
                                                    .corner_radius(CornerRadius::same(8)),
                                            )
                                            .clicked()
                                        {
                                            let em = self.gift_email_input.trim().to_owned();
                                            if em.contains('@') {
                                                match admin_grant_plan(
                                                    &self.settings.cloud_api_base,
                                                    &self.settings.cloud_access_token,
                                                    &em,
                                                    &self.gift_tier_choice,
                                                    30,
                                                ) {
                                                    Ok(_) => {
                                                        self.show_toast(format!("{em} için Freedom {} tanımlandı!", self.gift_tier_choice.to_uppercase()));
                                                        self.gift_email_input.clear();
                                                        self.gift_panel_open = false;
                                                    }
                                                    Err(e) => self.show_toast(e),
                                                }
                                            }
                                        }
                                    });
                                } else {
                                    ui.label(
                                        RichText::new("Arkadaşlara doğrudan plan tanımlamak için admin hesabı (eaquelxonline@gmail.com) ile giriş yapın.")
                                            .color(TEXT_MUTED)
                                            .size(11.5),
                                    );
                                }
                            });
                    }

                    if prof.tier == "max" || prof.is_superadmin {
                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(
                                    "Freedom Max Aktif: Uyarlanabilir DPI Dolgu + Üçlü Port (9929/9930/9928 Trojan-Stealth) + Anlık SID Rotasyonu",
                                )
                                .color(VIOLET)
                                .size(12.0),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add(
                                        egui::Button::new(
                                            RichText::new("SID Anahtarını Yenile")
                                                .color(Color32::WHITE)
                                                .strong(),
                                        )
                                        .fill(VIOLET)
                                        .corner_radius(CornerRadius::same(8)),
                                    )
                                    .clicked()
                                {
                                    match rotate_max_sid(
                                        &self.settings.cloud_api_base,
                                        &self.settings.cloud_access_token,
                                    ) {
                                        Ok(t) => {
                                            self.settings.cloud_provisioned_uri = t.primary_uri;
                                            self.settings.cloud_trojan_uri = t
                                                .fallback_uris
                                                .iter()
                                                .find(|u| u.starts_with("freedom+tls://"))
                                                .cloned()
                                                .unwrap_or_default();
                                            self.settings.cloud_failover_uri = t
                                                .fallback_uris
                                                .iter()
                                                .find(|u| u.starts_with("freedom://"))
                                                .cloned()
                                                .unwrap_or_default();
                                            self.persist_settings();
                                            self.show_toast(
                                                "Yeni kriptografik SID oluşturuldu — eski oturum iptal edildi",
                                            );
                                        }
                                        Err(e) => self.show_toast(e),
                                    }
                                }
                            });
                        });
                    }

                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(
                                "Abonelik satın alma / yükseltme Android Google Play üzerinden yapılır ve Windows'ta otomatik senkronize olur.",
                            )
                            .color(TEXT_DIM)
                            .size(11.5),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui
                                .button(RichText::new("Hesabı Sil").color(RED_ALERT).size(11.5))
                                .clicked()
                            {
                                self.dialog = ActiveDialog::ConfirmDeleteAccount;
                            }
                        });
                    });
                });
        } else {
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(16))
                .show(ui, |ui| {
                    self.render_auth_form_inner(ui, false);
                });
        }

        ui.add_space(16.0);

        // Freedom Pro vs Freedom Max Plan Cards (concise 50-language benefits)
        section_header(ui, &self.i18n.tr("plans_title").to_uppercase());
        let p1 = self.i18n.tr("feat_high_speed");
        let p2 = self.i18n.tr("feat_high_security");
        let p3 = self.i18n.tr("feat_devices_4");
        let p4 = self.i18n.tr("feat_stable");
        let p5 = self.i18n.tr("feat_leak");
        let m1 = self.i18n.tr("feat_max_speed");
        let m2 = self.i18n.tr("feat_max_security");
        let m3 = self.i18n.tr("feat_devices_6");
        let m4 = self.i18n.tr("feat_priority");
        ui.columns(2, |cols| {
            render_plan_card(
                &mut cols[0],
                "Freedom Pro",
                "99,99 ₺ / ay  (€1,99)",
                EMERALD,
                &[p1.as_str(), p2.as_str(), p3.as_str(), p4.as_str(), p5.as_str()],
            );
            render_plan_card(
                &mut cols[1],
                "Freedom Max",
                "179,99 ₺ / ay  (€3,49)",
                VIOLET,
                &[m1.as_str(), m2.as_str(), m3.as_str(), m4.as_str(), p4.as_str(), p5.as_str()],
            );
        });

        ui.add_space(14.0);

        // Configurable Cloud API Server (eaquel.blahaj.tr -> future eaquelstudios.com)
        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(12))
            .inner_margin(Margin::same(12))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Bulut API Sunucusu:")
                            .color(TEXT_MUTED)
                            .size(12.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.api_base_draft)
                            .desired_width(280.0)
                            .font(FontId::monospace(12.0)),
                    );
                    if ui.button("Kaydet").clicked() {
                        let clean = self.api_base_draft.trim().trim_end_matches('/').to_owned();
                        if clean.starts_with("https://") || clean.starts_with("http://127.0.0.1") {
                            self.settings.cloud_api_base = clean;
                            self.persist_settings();
                            self.show_toast("Bulut API adresi kaydedildi");
                        } else {
                            self.show_toast("Geçerli bir https:// adresi girin");
                        }
                    }
                });
            });
    }

    fn render_diagnostics_tab(&mut self, ui: &mut egui::Ui, snap: &TelemetrySnapshot) {
        ui.columns(2, |cols| {
            render_diag_card(
                &mut cols[0],
                &self.i18n.tr("diag_label_network"),
                if snap.is_admin {
                    "Windows · L3 Wintun Hazır"
                } else {
                    "Windows · Sıfır-Yetki Proxy"
                },
                EMERALD,
            );
            cols[0].add_space(8.0);
            let prot_val = if snap.state == TunnelState::Connected {
                self.i18n.tr("diag_state_active")
            } else {
                self.i18n.tr("diag_state_ready")
            };
            render_diag_card(
                &mut cols[0],
                &self.i18n.tr("diag_label_protection"),
                &prot_val,
                if snap.state == TunnelState::Connected {
                    EMERALD
                } else {
                    TEXT_MUTED
                },
            );

            render_diag_card(
                &mut cols[1],
                &self.i18n.tr("diag_label_dns"),
                &snap.dns_label,
                EMERALD,
            );
            cols[1].add_space(8.0);
            let pj = if snap.ping_ms > 0 {
                format!(
                    "{} ms / {:.1} ms",
                    snap.ping_ms,
                    f32::from(snap.jitter_tenths_ms as u16) / 10.0
                )
            } else {
                "—".to_owned()
            };
            render_diag_card(
                &mut cols[1],
                &self.i18n.tr("diag_label_ping_jitter"),
                &pj,
                TEXT_PRIMARY,
            );
        });

        ui.add_space(16.0);

        let is_running = *self.diag_running.lock().unwrap_or_else(|e| e.into_inner());
        ui.horizontal(|ui| {
            let run_label = if is_running {
                self.i18n.tr("btn_testing")
            } else {
                self.i18n.tr("btn_run_test")
            };
            if ui
                .add_enabled(
                    !is_running,
                    egui::Button::new(RichText::new(run_label).color(BG_ROOT).strong().size(13.5))
                        .fill(EMERALD)
                        .corner_radius(CornerRadius::same(10))
                        .min_size(Vec2::new(170.0, 36.0)),
                )
                .clicked()
            {
                self.trigger_diagnostics();
            }
            ui.add_space(8.0);
            if ui
                .add(
                    egui::Button::new(
                        RichText::new(self.i18n.tr("btn_copy_report"))
                            .color(TEXT_PRIMARY)
                            .size(13.0),
                    )
                    .fill(BG_CARD_ALT)
                    .corner_radius(CornerRadius::same(10))
                    .min_size(Vec2::new(150.0, 36.0)),
                )
                .clicked()
            {
                let mut report = format!(
                    "Freedom Network v1.0.0 Windows Teşhis Raporu\nAdmin: {}\nRota: {}\n",
                    snap.is_admin, snap.route_label
                );
                {
                    let results = self.diag_results.lock().unwrap_or_else(|e| e.into_inner());
                    for r in results.iter() {
                        report.push_str(&format!(
                            "- {}: {} ({} ms) — {}\n",
                            r.host,
                            if r.ok { "OK" } else { "FAIL" },
                            r.latency_ms,
                            r.detail
                        ));
                    }
                }
                ui.ctx().copy_text(report);
                self.show_toast(self.i18n.tr("toast_report_copied"));
            }
        });

        ui.add_space(14.0);

        let results = self
            .diag_results
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if !results.is_empty() {
            Frame::new()
                .fill(BG_CARD)
                .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::same(14))
                .show(ui, |ui| {
                    for (idx, r) in results.iter().enumerate() {
                        if idx > 0 {
                            ui.separator();
                        }
                        ui.horizontal(|ui| {
                            paint_nav_dot(ui, if r.ok { EMERALD } else { RED_ALERT }, true);
                            ui.label(
                                RichText::new(&r.host)
                                    .color(TEXT_PRIMARY)
                                    .strong()
                                    .size(13.0),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!("{} ms", r.latency_ms))
                                        .color(TEXT_DIM)
                                        .monospace()
                                        .size(12.0),
                                );
                                ui.add_space(10.0);
                                ui.label(
                                    RichText::new(&r.detail)
                                        .color(if r.ok { EMERALD } else { AMBER })
                                        .size(12.0),
                                );
                            });
                        });
                    }
                });
            ui.add_space(14.0);
        }

        Frame::new()
            .fill(BG_CARD)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(14))
            .inner_margin(Margin::same(14))
            .show(ui, |ui| {
                let hdr = format!(
                    "{}  ({})",
                    self.i18n.tr("diag_settings_title"),
                    self.i18n.fmt1(
                        "diag_targets_count",
                        &self.settings.test_targets.len().to_string()
                    )
                );
                if ui
                    .selectable_label(self.diag_settings_open, RichText::new(hdr).strong())
                    .clicked()
                {
                    self.diag_settings_open = !self.diag_settings_open;
                }
                if self.diag_settings_open {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(self.i18n.tr("diag_targets_label"))
                            .color(TEXT_MUTED)
                            .size(12.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.targets_draft)
                            .desired_width(ui.available_width()),
                    );
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(self.i18n.tr("diag_custom_dns_label"))
                            .color(TEXT_MUTED)
                            .size(12.0),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.custom_dns_draft)
                            .desired_width(ui.available_width()),
                    );
                    ui.add_space(8.0);
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(self.i18n.tr("btn_save"))
                                    .color(BG_ROOT)
                                    .strong(),
                            )
                            .fill(EMERALD)
                            .corner_radius(CornerRadius::same(8)),
                        )
                        .clicked()
                    {
                        let parsed: Vec<String> = self
                            .targets_draft
                            .split(',')
                            .map(|s| s.trim().to_ascii_lowercase())
                            .filter(|s| !s.is_empty())
                            .collect();
                        if !parsed.is_empty() {
                            self.settings.test_targets = parsed;
                        }
                        if !self.custom_dns_draft.trim().is_empty() {
                            self.settings.custom_dns = self.custom_dns_draft.trim().to_owned();
                        }
                        self.persist_settings();
                        self.show_toast(self.i18n.tr("toast_test_settings_saved"));
                    }
                }
            });
    }

    fn render_dialogs(&mut self, ctx: &egui::Context) {
        match self.dialog {
            ActiveDialog::None => {}
            ActiveDialog::Language => {
                let mut open = true;
                egui::Window::new(self.i18n.tr("dialog_language_title"))
                    .open(&mut open)
                    .collapsible(false)
                    .resizable(false)
                    .min_width(360.0)
                    .show(ctx, |ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.lang_search)
                                .hint_text(self.i18n.tr("hint_search_language"))
                                .desired_width(ui.available_width()),
                        );
                        ui.add_space(8.0);
                        let q = self.lang_search.trim().to_ascii_lowercase();
                        let mut picked: Option<String> = None;
                        egui::ScrollArea::vertical()
                            .max_height(300.0)
                            .show(ui, |ui| {
                                if q.is_empty()
                                    && ui
                                        .selectable_label(
                                            self.settings.language_tag.is_empty(),
                                            self.i18n.tr("language_system_default"),
                                        )
                                        .clicked()
                                {
                                    picked = Some(String::new());
                                }
                                for meta in SUPPORTED_LANGUAGES {
                                    if !q.is_empty()
                                        && !meta.tag.to_ascii_lowercase().contains(&q)
                                        && !meta.native_name.to_ascii_lowercase().contains(&q)
                                    {
                                        continue;
                                    }
                                    let active =
                                        self.settings.language_tag.eq_ignore_ascii_case(meta.tag);
                                    let label = format!("{}  ({})", meta.native_name, meta.tag);
                                    if ui.selectable_label(active, label).clicked() {
                                        picked = Some(meta.tag.to_owned());
                                    }
                                }
                            });
                        if let Some(tag) = picked {
                            self.settings.language_tag = tag.clone();
                            self.i18n = I18n::load(&tag);
                            self.persist_settings();
                            self.dialog = ActiveDialog::None;
                        }
                    });
                if !open {
                    self.dialog = ActiveDialog::None;
                }
            }
            ActiveDialog::Privacy => {
                let mut open = true;
                egui::Window::new(self.i18n.tr("dialog_privacy_title"))
                    .open(&mut open)
                    .collapsible(false)
                    .resizable(false)
                    .min_width(450.0)
                    .show(ctx, |ui| {
                        ui.label(
                            RichText::new(
                                "Freedom Network sıfır kayıt (Zero-Log) ilkesiyle çalışır: tarama geçmişinizi, \
                                 DNS sorgularınızı veya ziyaret ettiğiniz adresleri toplamaz ve kaydetmez. \
                                 Uygulama reklam engelleme içermez ve Google Play politikalarıyla tam uyumludur. \
                                 Freedom Cloud oturum belirteçleri cihazınızda Windows DPAPI (crypt32.dll) ile \
                                 şifrelenerek saklanır.",
                            )
                            .color(TEXT_PRIMARY)
                            .size(13.0),
                        );
                    });
                if !open {
                    self.dialog = ActiveDialog::None;
                }
            }
            ActiveDialog::Terms => {
                let mut open = true;
                egui::Window::new("Kullanım Koşulları")
                    .open(&mut open)
                    .collapsible(false)
                    .resizable(false)
                    .min_width(460.0)
                    .show(ctx, |ui| {
                        ui.label(
                            RichText::new(
                                "Freedom Network'ü kullanarak yürürlükteki yasalara uygun hareket etmeyi, \
                                 altyapıyı kötüye kullanmamayı (spam, DDoS, yetkisiz erişim) ve hesap güvenliğini \
                                 korumayı kabul edersiniz. Freedom Free modu ücretsizdir; Freedom Cloud Pro/Max \
                                 abonelikleri Google Play üzerinden yönetilir ve dilediğiniz zaman iptal edilebilir. \
                                 Yönetici ekibi kötüye kullanım tespitinde hesap erişimini askıya alma hakkını saklı tutar.",
                            )
                            .color(TEXT_PRIMARY)
                            .size(13.0),
                        );
                    });
                if !open {
                    self.dialog = ActiveDialog::None;
                }
            }
            ActiveDialog::SecurityAudit => {
                let mut open = true;
                egui::Window::new(self.i18n.tr("row_security_check"))
                    .open(&mut open)
                    .collapsible(false)
                    .resizable(false)
                    .min_width(450.0)
                    .show(ctx, |ui| {
                        let running = *self.audit_running.lock().unwrap_or_else(|e| e.into_inner());
                        let rep = self
                            .audit_result
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        if running {
                            ui.label(
                                RichText::new(self.i18n.tr("row_security_check_running"))
                                    .color(AMBER),
                            );
                        } else if let Some(r) = rep {
                            render_audit_row(
                                ui,
                                "Çalışma Yetkisi",
                                if r.is_admin {
                                    "Yönetici (L3 Wintun)"
                                } else {
                                    "Standart Kullanıcı (Sıfır-Yetki Proxy)"
                                },
                                true,
                            );
                            render_audit_row(
                                ui,
                                "HKCU Sistem Proxy (GPO)",
                                &r.hkcu_detail,
                                r.hkcu_proxy_writable,
                            );
                            render_audit_row(ui, "IPv6 Sızıntı Koruması", &r.ipv6_policy, true);
                            render_audit_row(ui, "STUN / WebRTC Politikası", &r.stun_policy, true);
                            if let Some(rc) = &r.relay_check {
                                render_audit_row(
                                    ui,
                                    &rc.host,
                                    &format!("{} ({} ms)", rc.detail, rc.latency_ms),
                                    rc.ok,
                                );
                            }
                        }
                    });
                if !open {
                    self.dialog = ActiveDialog::None;
                }
            }
            ActiveDialog::ConfirmDeleteAccount => {
                let mut open = true;
                egui::Window::new("Hesabı Kalıcı Olarak Sil")
                    .open(&mut open)
                    .collapsible(false)
                    .resizable(false)
                    .min_width(400.0)
                    .show(ctx, |ui| {
                        ui.label(
                            RichText::new(
                                "Freedom Cloud hesabınız, oturum anahtarlarınız ve SID erişiminiz anında silinecektir. \
                                 Google Play aboneliğinizi Play Store → Abonelikler menüsünden ayrıca iptal etmeyi unutmayın.",
                            )
                            .color(TEXT_PRIMARY)
                            .size(12.5),
                        );
                        ui.add_space(12.0);
                        ui.horizontal(|ui| {
                            if ui.button("Vazgeç").clicked() {
                                self.dialog = ActiveDialog::None;
                            }
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("Evet, Kalıcı Olarak Sil")
                                            .color(Color32::WHITE)
                                            .strong(),
                                    )
                                    .fill(RED_ALERT),
                                )
                                .clicked()
                            {
                                match delete_cloud_account(
                                    &self.settings.cloud_api_base,
                                    &self.settings.cloud_access_token,
                                ) {
                                    Ok(()) => {
                                        self.controller.stop();
                                        self.settings.clear_cloud_session();
                                        self.cloud_profile = None;
                                        self.persist_settings();
                                        self.dialog = ActiveDialog::None;
                                        self.show_toast("Hesabınız kalıcı olarak silindi");
                                    }
                                    Err(e) => {
                                        self.dialog = ActiveDialog::None;
                                        self.show_toast(e);
                                    }
                                }
                            }
                        });
                    });
                if !open {
                    self.dialog = ActiveDialog::None;
                }
            }
        }
    }
}

// ==================================================================================
// CUSTOM VECTOR & LIQUID GLASS WIDGETS
// ==================================================================================

fn render_plan_card(
    ui: &mut egui::Ui,
    title: &str,
    price: &str,
    accent: Color32,
    features: &[&str],
) {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, accent))
        .corner_radius(CornerRadius::same(14))
        .inner_margin(Margin::same(16))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(title).color(accent).strong().size(16.0));
            ui.label(RichText::new(price).color(TEXT_PRIMARY).strong().size(14.0));
            ui.add_space(8.0);
            for f in features {
                ui.horizontal(|ui| {
                    paint_nav_dot(ui, accent, true);
                    ui.label(RichText::new(*f).color(TEXT_MUTED).size(12.0));
                });
            }
        });
}

#[allow(dead_code)]
fn paint_brand_shield(ui: &mut egui::Ui, size: Vec2) {
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    let p = ui.painter();
    let cx = rect.center().x;
    let top = rect.top() + 2.0;
    let bot = rect.bottom() - 2.0;
    let left = rect.left() + 3.0;
    let right = rect.right() - 3.0;
    let mid_y = rect.top() + rect.height() * 0.56;
    let pts = vec![
        Pos2::new(cx, top),
        Pos2::new(right, top + 4.0),
        Pos2::new(right, mid_y),
        Pos2::new(cx, bot),
        Pos2::new(left, mid_y),
        Pos2::new(left, top + 4.0),
    ];
    p.add(egui::Shape::convex_polygon(
        pts,
        Color32::from_rgba_unmultiplied(0x10, 0xB9, 0x81, 35),
        Stroke::new(1.8_f32, EMERALD),
    ));
    p.line_segment(
        [
            Pos2::new(cx, rect.center().y - 5.0),
            Pos2::new(cx, rect.center().y + 5.0),
        ],
        Stroke::new(2.0_f32, EMERALD),
    );
    p.line_segment(
        [
            Pos2::new(cx - 4.0, rect.center().y - 1.0),
            Pos2::new(cx, rect.center().y - 5.0),
        ],
        Stroke::new(2.0_f32, EMERALD),
    );
    p.line_segment(
        [
            Pos2::new(cx + 4.0, rect.center().y - 1.0),
            Pos2::new(cx, rect.center().y - 5.0),
        ],
        Stroke::new(2.0_f32, EMERALD),
    );
}

#[allow(dead_code)]
fn paint_nav_dot(ui: &mut egui::Ui, color: Color32, filled: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    if filled {
        ui.painter().circle_filled(rect.center(), 4.0, color);
    } else {
        ui.painter()
            .circle_stroke(rect.center(), 3.8, Stroke::new(1.5_f32, color));
    }
}

fn paint_hero_orb_button(
    ui: &mut egui::Ui,
    state: TunnelState,
    connected_tex: &TextureHandle,
    idle_tex: &TextureHandle,
) -> bool {
    let size = Vec2::splat(168.0);
    let (rect, resp) = ui.allocate_exact_size(size, Sense::click());
    let p = ui.painter();
    let center = rect.center();
    let accent = match state {
        TunnelState::Connected => EMERALD,
        TunnelState::Connecting => AMBER,
        TunnelState::FailClosed | TunnelState::Error => RED_ALERT,
        TunnelState::Disconnected => Color32::from_rgb(0x4B, 0x5B, 0x67),
    };

    let glow_alpha = if state == TunnelState::Connected {
        44
    } else if resp.hovered() {
        26
    } else {
        14
    };
    p.circle_filled(
        center,
        80.0,
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), glow_alpha / 2),
    );
    p.circle_filled(
        center,
        68.0,
        Color32::from_rgba_unmultiplied(accent.r(), accent.g(), accent.b(), glow_alpha),
    );

    let tex = if state == TunnelState::Connected {
        connected_tex
    } else {
        idle_tex
    };
    let orb_rect = Rect::from_center_size(center, Vec2::splat(118.0));
    p.image(
        tex.id(),
        orb_rect,
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        Color32::WHITE,
    );
    p.circle_stroke(center, 59.0, Stroke::new(2.2_f32, accent));

    resp.clicked()
}

fn section_header(ui: &mut egui::Ui, title: &str) {
    ui.label(
        RichText::new(title.to_uppercase())
            .color(TEXT_DIM)
            .size(11.0)
            .strong(),
    );
    ui.add_space(6.0);
}

fn render_metric_cell(ui: &mut egui::Ui, label: &str, value: &str, color: Color32) {
    ui.vertical_centered(|ui| {
        ui.label(RichText::new(label).color(TEXT_DIM).size(11.5));
        ui.add_space(4.0);
        ui.label(RichText::new(value).color(color).strong().size(14.5));
    });
}

fn render_toggle_row(ui: &mut egui::Ui, title: &str, subtitle: &str, on: &mut bool) -> bool {
    let mut changed = false;
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(title).color(TEXT_PRIMARY).strong().size(13.5));
            ui.label(RichText::new(subtitle).color(TEXT_MUTED).size(11.5));
        });
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if emerald_toggle_switch(ui, on) {
                changed = true;
            }
        });
    });
    changed
}

fn emerald_toggle_switch(ui: &mut egui::Ui, on: &mut bool) -> bool {
    let desired_size = Vec2::new(42.0, 22.0);
    let (rect, resp) = ui.allocate_exact_size(desired_size, Sense::click());
    if resp.clicked() {
        *on = !*on;
    }
    let p = ui.painter();
    let bg = if *on {
        EMERALD
    } else {
        Color32::from_rgb(0x2A, 0x31, 0x3E)
    };
    p.rect_filled(rect, CornerRadius::same(11), bg);
    p.rect_stroke(
        rect,
        CornerRadius::same(11),
        Stroke::new(1.0_f32, if *on { EMERALD } else { BORDER_SUBTLE }),
        StrokeKind::Inside,
    );
    let knob_x = if *on {
        rect.right() - 11.0
    } else {
        rect.left() + 11.0
    };
    p.circle_filled(Pos2::new(knob_x, rect.center().y), 8.0, Color32::WHITE);
    resp.clicked()
}

fn render_action_row(ui: &mut egui::Ui, title: &str, trailing: &str) -> bool {
    let avail = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(avail, 34.0), Sense::click());
    if resp.hovered() {
        ui.painter()
            .rect_filled(rect, CornerRadius::same(8), BG_CARD_ALT);
    }
    let mut child = ui.new_child(egui::UiBuilder::new().max_rect(Rect::from_min_max(
        Pos2::new(rect.left() + 6.0, rect.top()),
        Pos2::new(rect.right() - 6.0, rect.bottom()),
    )));
    child.horizontal_centered(|ui| {
        ui.label(RichText::new(title).color(TEXT_PRIMARY).size(13.5));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new("›").color(TEXT_DIM).size(16.0));
            ui.add_space(4.0);
            ui.label(RichText::new(trailing).color(TEXT_MUTED).size(12.0));
        });
    });
    resp.clicked()
}

fn render_diag_card(ui: &mut egui::Ui, title: &str, value: &str, color: Color32) {
    Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(RichText::new(title).color(TEXT_DIM).size(11.5));
            ui.add_space(4.0);
            ui.label(RichText::new(value).color(color).strong().size(14.0));
        });
}

fn render_audit_row(ui: &mut egui::Ui, label: &str, value: &str, ok: bool) {
    ui.horizontal(|ui| {
        paint_nav_dot(ui, if ok { EMERALD } else { AMBER }, true);
        ui.label(RichText::new(label).color(TEXT_PRIMARY).strong().size(12.5));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new(value)
                    .color(if ok { EMERALD } else { AMBER })
                    .size(12.0),
            );
        });
    });
    ui.add_space(4.0);
}
