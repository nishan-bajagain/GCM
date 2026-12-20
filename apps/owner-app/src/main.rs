#![forbid(unsafe_code)]
//! GamingZone Manager Owner Dashboard (`owner-app`).
//!
//! Reactive `egui` counter dashboard talking to `lan-server` over `https://127.0.0.1:<port>`
//! via a background async worker.

use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use eframe::egui;
use gz_database::{AuditLogRecord, PackageRecord, RevenueReport, ZoneSettingsRecord};
use gz_domain::PriceQuote;
use gz_shared::{
    AdminRole, DeviceId, DeviceStatus, OwnerWsEvent, PaymentMethod, SessionId, SessionStatus,
    ZoneSnapshot,
};
use gz_ui_kit::{apply_zone_theme, format_countdown, format_minor_currency, palette, status_color};
use gz_windows_integration::{is_windows_service_running, start_windows_service};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

fn main() -> anyhow::Result<()> {
    let (ui_tx, ui_rx) = mpsc::channel::<UiEvent>();
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<ApiCommand>(64);

    std::thread::spawn(move || {
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            rt.block_on(api_worker("https://127.0.0.1:8443", ui_tx, cmd_rx));
        }
    });

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("GamingZone Manager — Owner Dashboard")
            .with_inner_size([1280.0, 800.0]),
        ..Default::default()
    };

    let _ = eframe::run_native(
        "GamingZone Manager",
        options,
        Box::new(move |cc| {
            apply_zone_theme(&cc.egui_ctx);
            Ok(Box::new(OwnerApp::new(ui_rx, cmd_tx)))
        }),
    );
    Ok(())
}

#[derive(Debug, Clone)]
enum ApiCommand {
    CheckHealth,
    SetupFirstOwner {
        username: String,
        password: String,
        zone_name: String,
    },
    Login {
        username: String,
        password: String,
    },
    RefreshSnapshot,
    ApproveDevice {
        device_id: DeviceId,
    },
    SetDeviceStatus {
        device_id: DeviceId,
        status: DeviceStatus,
    },
    RenameDevice {
        device_id: DeviceId,
        name: String,
    },
    IssueRecoveryCode {
        device_id: DeviceId,
    },
    SendMessage {
        device_id: DeviceId,
        text: String,
    },
    QuoteSession {
        minutes: u32,
    },
    StartSession {
        device_id: DeviceId,
        minutes: u32,
        method: PaymentMethod,
    },
    ExtendSession {
        session_id: SessionId,
        minutes: u32,
        method: PaymentMethod,
    },
    EndSession {
        session_id: SessionId,
        reason: String,
    },
    UnlockAll,
    CreatePairingToken,
    LoadSettingsAndPackages,
    SaveSettings(ZoneSettingsRecord),
    LoadReportsAndAudit {
        days: i64,
    },
    VerifyAuditChain,
    ExportBackup {
        path: String,
        passphrase: String,
    },
}

#[derive(Debug, Clone)]
enum UiEvent {
    ServerReachable {
        reachable: bool,
        needs_first_owner: bool,
    },
    LoggedIn {
        token: String,
        username: String,
        role: AdminRole,
    },
    Snapshot(ZoneSnapshot),
    Quote(PriceQuote),
    RecoveryCode(String),
    PairingToken {
        token: String,
        fingerprint: String,
    },
    SettingsAndPackages {
        settings: ZoneSettingsRecord,
        packages: Vec<PackageRecord>,
    },
    ReportsAndAudit {
        report: RevenueReport,
        audit: Vec<AuditLogRecord>,
    },
    AuditVerified {
        valid: bool,
        rows: usize,
        error: Option<String>,
    },
    StatusBanner(String),
    Error(String),
}

#[derive(Deserialize)]
struct SetupStatusResp {
    needs_first_owner: bool,
}

#[derive(Serialize)]
struct FirstOwnerReq<'a> {
    username: &'a str,
    password: &'a str,
    zone_name: &'a str,
}

#[derive(Serialize)]
struct LoginReq<'a> {
    username: &'a str,
    password: &'a str,
}

#[derive(Deserialize)]
struct LoginResp {
    token: String,
    username: String,
    role: AdminRole,
}

async fn api_worker(
    base_url: &str,
    ui_tx: Sender<UiEvent>,
    mut cmd_rx: tokio::sync::mpsc::Receiver<ApiCommand>,
) {
    // Local loopback dashboard talks to 127.0.0.1; accepts self-signed local CA cert if not yet in OS store.
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let mut token: Option<String> = None;

    // Initial health + setup status probe
    probe_server(&client, base_url, &ui_tx).await;

    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            ApiCommand::CheckHealth => {
                probe_server(&client, base_url, &ui_tx).await;
            }
            ApiCommand::SetupFirstOwner {
                username,
                password,
                zone_name,
            } => {
                let url = format!("{base_url}/api/v1/setup/first-owner");
                match client
                    .post(&url)
                    .json(&FirstOwnerReq {
                        username: &username,
                        password: &password,
                        zone_name: &zone_name,
                    })
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(lr) = resp.json::<LoginResp>().await {
                            token = Some(lr.token.clone());
                            let _ = ui_tx.send(UiEvent::LoggedIn {
                                token: lr.token,
                                username: lr.username,
                                role: lr.role,
                            });
                        }
                    }
                    Ok(resp) => {
                        let txt = resp.text().await.unwrap_or_default();
                        let _ = ui_tx.send(UiEvent::Error(format!("Setup failed: {txt}")));
                    }
                    Err(e) => {
                        let _ = ui_tx.send(UiEvent::Error(format!("Server unreachable: {e}")));
                    }
                }
            }
            ApiCommand::Login { username, password } => {
                let url = format!("{base_url}/api/v1/auth/login");
                match client
                    .post(&url)
                    .json(&LoginReq {
                        username: &username,
                        password: &password,
                    })
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(lr) = resp.json::<LoginResp>().await {
                            token = Some(lr.token.clone());
                            let _ = ui_tx.send(UiEvent::LoggedIn {
                                token: lr.token,
                                username: lr.username,
                                role: lr.role,
                            });
                        }
                    }
                    Ok(_) => {
                        let _ =
                            ui_tx.send(UiEvent::Error("Invalid username or password".to_owned()));
                    }
                    Err(e) => {
                        let _ = ui_tx.send(UiEvent::Error(format!("Login request failed: {e}")));
                    }
                }
            }
            ApiCommand::RefreshSnapshot => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/zone/snapshot");
                    if let Ok(resp) = client.get(&url).bearer_auth(tok).send().await {
                        if let Ok(snap) = resp.json::<ZoneSnapshot>().await {
                            let _ = ui_tx.send(UiEvent::Snapshot(snap));
                        }
                    }
                }
            }
            ApiCommand::ApproveDevice { device_id } => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/devices/{device_id}/approve");
                    let _ = client.post(&url).bearer_auth(tok).send().await;
                    let _ = ui_tx.send(UiEvent::StatusBanner("Device approved.".to_owned()));
                }
            }
            ApiCommand::SetDeviceStatus { device_id, status } => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/devices/{device_id}/status");
                    let _ = client
                        .post(&url)
                        .bearer_auth(tok)
                        .json(&serde_json::json!({ "status": status }))
                        .send()
                        .await;
                }
            }
            ApiCommand::RenameDevice { device_id, name } => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/devices/{device_id}/rename");
                    let _ = client
                        .post(&url)
                        .bearer_auth(tok)
                        .json(&serde_json::json!({ "name": name }))
                        .send()
                        .await;
                }
            }
            ApiCommand::IssueRecoveryCode { device_id } => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/devices/{device_id}/recovery-code");
                    if let Ok(resp) = client.post(&url).bearer_auth(tok).send().await {
                        if let Ok(v) = resp.json::<serde_json::Value>().await {
                            if let Some(code) = v.get("one_time_code").and_then(|c| c.as_str()) {
                                let _ = ui_tx.send(UiEvent::RecoveryCode(code.to_owned()));
                            }
                        }
                    }
                }
            }
            ApiCommand::SendMessage { device_id, text } => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/devices/{device_id}/message");
                    let _ = client
                        .post(&url)
                        .bearer_auth(tok)
                        .json(&serde_json::json!({ "text": text }))
                        .send()
                        .await;
                    let _ = ui_tx.send(UiEvent::StatusBanner("Message sent to PC.".to_owned()));
                }
            }
            ApiCommand::QuoteSession { minutes } => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/sessions/quote");
                    if let Ok(resp) = client
                        .post(&url)
                        .bearer_auth(tok)
                        .json(&serde_json::json!({ "minutes": minutes }))
                        .send()
                        .await
                    {
                        if let Ok(q) = resp.json::<PriceQuote>().await {
                            let _ = ui_tx.send(UiEvent::Quote(q));
                        }
                    }
                }
            }
            ApiCommand::StartSession {
                device_id,
                minutes,
                method,
            } => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/sessions/start");
                    match client
                        .post(&url)
                        .bearer_auth(tok)
                        .json(&serde_json::json!({
                            "device_id": device_id,
                            "minutes": minutes,
                            "payment_method": method,
                        }))
                        .send()
                        .await
                    {
                        Ok(r) if r.status().is_success() => {
                            let _ =
                                ui_tx.send(UiEvent::StatusBanner("Session started.".to_owned()));
                        }
                        Ok(r) => {
                            let t = r.text().await.unwrap_or_default();
                            let _ = ui_tx.send(UiEvent::Error(t));
                        }
                        Err(e) => {
                            let _ = ui_tx.send(UiEvent::Error(e.to_string()));
                        }
                    }
                }
            }
            ApiCommand::ExtendSession {
                session_id,
                minutes,
                method,
            } => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/sessions/{session_id}/extend");
                    match client
                        .post(&url)
                        .bearer_auth(tok)
                        .json(&serde_json::json!({
                            "minutes": minutes,
                            "payment_method": method,
                        }))
                        .send()
                        .await
                    {
                        Ok(r) if r.status().is_success() => {
                            let _ =
                                ui_tx.send(UiEvent::StatusBanner("Session extended.".to_owned()));
                        }
                        Ok(r) => {
                            let t = r.text().await.unwrap_or_default();
                            let _ = ui_tx.send(UiEvent::Error(t));
                        }
                        Err(e) => {
                            let _ = ui_tx.send(UiEvent::Error(e.to_string()));
                        }
                    }
                }
            }
            ApiCommand::EndSession { session_id, reason } => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/sessions/{session_id}/end");
                    let _ = client
                        .post(&url)
                        .bearer_auth(tok)
                        .json(&serde_json::json!({ "reason": reason }))
                        .send()
                        .await;
                    let _ = ui_tx.send(UiEvent::StatusBanner("Session ended.".to_owned()));
                }
            }
            ApiCommand::UnlockAll => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/sessions/unlock-all");
                    let _ = client.post(&url).bearer_auth(tok).send().await;
                    let _ = ui_tx.send(UiEvent::StatusBanner(
                        "Emergency unlock-all dispatched.".to_owned(),
                    ));
                }
            }
            ApiCommand::CreatePairingToken => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/pairing-tokens");
                    if let Ok(resp) = client
                        .post(&url)
                        .bearer_auth(tok)
                        .json(&serde_json::json!({ "ttl_minutes": 15 }))
                        .send()
                        .await
                    {
                        if let Ok(v) = resp.json::<serde_json::Value>().await {
                            let ptok = v
                                .get("pairing_token")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned();
                            let fp = v
                                .get("ca_fingerprint_hex")
                                .and_then(|x| x.as_str())
                                .unwrap_or("")
                                .to_owned();
                            let _ = ui_tx.send(UiEvent::PairingToken {
                                token: ptok,
                                fingerprint: fp,
                            });
                        }
                    }
                }
            }
            ApiCommand::LoadSettingsAndPackages => {
                if let Some(tok) = &token {
                    let s_url = format!("{base_url}/api/v1/settings");
                    let p_url = format!("{base_url}/api/v1/packages");
                    let settings = client.get(&s_url).bearer_auth(tok).send().await.ok();
                    let pkgs = client.get(&p_url).bearer_auth(tok).send().await.ok();
                    if let (Some(sr), Some(pr)) = (settings, pkgs) {
                        if let (Ok(s), Ok(p)) = (
                            sr.json::<ZoneSettingsRecord>().await,
                            pr.json::<Vec<PackageRecord>>().await,
                        ) {
                            let _ = ui_tx.send(UiEvent::SettingsAndPackages {
                                settings: s,
                                packages: p,
                            });
                        }
                    }
                }
            }
            ApiCommand::SaveSettings(settings) => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/settings");
                    let _ = client
                        .put(&url)
                        .bearer_auth(tok)
                        .json(&settings)
                        .send()
                        .await;
                    let _ = ui_tx.send(UiEvent::StatusBanner("Zone settings saved.".to_owned()));
                }
            }
            ApiCommand::LoadReportsAndAudit { days } => {
                if let Some(tok) = &token {
                    let r_url = format!("{base_url}/api/v1/reports/revenue?days={days}");
                    let a_url = format!("{base_url}/api/v1/audit");
                    if let (Ok(rr), Ok(ar)) = (
                        client.get(&r_url).bearer_auth(tok).send().await,
                        client.get(&a_url).bearer_auth(tok).send().await,
                    ) {
                        if let (Ok(report), Ok(audit)) = (
                            rr.json::<RevenueReport>().await,
                            ar.json::<Vec<AuditLogRecord>>().await,
                        ) {
                            let _ = ui_tx.send(UiEvent::ReportsAndAudit { report, audit });
                        }
                    }
                }
            }
            ApiCommand::VerifyAuditChain => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/audit/verify");
                    if let Ok(resp) = client.post(&url).bearer_auth(tok).send().await {
                        if let Ok(v) = resp.json::<serde_json::Value>().await {
                            let valid = v.get("valid").and_then(|x| x.as_bool()).unwrap_or(false);
                            let rows = v.get("verified_rows").and_then(|x| x.as_u64()).unwrap_or(0)
                                as usize;
                            let err = v.get("error").and_then(|x| x.as_str()).map(str::to_owned);
                            let _ = ui_tx.send(UiEvent::AuditVerified {
                                valid,
                                rows,
                                error: err,
                            });
                        }
                    }
                }
            }
            ApiCommand::ExportBackup { path, passphrase } => {
                if let Some(tok) = &token {
                    let url = format!("{base_url}/api/v1/backup/export");
                    match client
                        .post(&url)
                        .bearer_auth(tok)
                        .json(&serde_json::json!({ "path": path, "passphrase": passphrase }))
                        .send()
                        .await
                    {
                        Ok(r) if r.status().is_success() => {
                            let _ = ui_tx.send(UiEvent::StatusBanner(
                                "Encrypted backup exported.".to_owned(),
                            ));
                        }
                        Ok(r) => {
                            let _ = ui_tx.send(UiEvent::Error(r.text().await.unwrap_or_default()));
                        }
                        Err(e) => {
                            let _ = ui_tx.send(UiEvent::Error(e.to_string()));
                        }
                    }
                }
            }
        }
    }
}

async fn probe_server(client: &reqwest::Client, base_url: &str, ui_tx: &Sender<UiEvent>) {
    let url = format!("{base_url}/api/v1/setup/status");
    match client.get(&url).send().await {
        Ok(resp) if resp.status().is_success() => {
            let needs_first_owner = resp
                .json::<SetupStatusResp>()
                .await
                .map(|s| s.needs_first_owner)
                .unwrap_or(false);
            let _ = ui_tx.send(UiEvent::ServerReachable {
                reachable: true,
                needs_first_owner,
            });
        }
        _ => {
            let _ = ui_tx.send(UiEvent::ServerReachable {
                reachable: false,
                needs_first_owner: false,
            });
        }
    }
}

#[derive(PartialEq, Eq)]
enum Tab {
    Overview,
    Pairing,
    Pricing,
    Reports,
    Settings,
}

struct OwnerApp {
    ui_rx: Receiver<UiEvent>,
    cmd_tx: tokio::sync::mpsc::Sender<ApiCommand>,
    server_reachable: bool,
    needs_first_owner: bool,
    logged_in_user: Option<(String, AdminRole)>,
    username_input: String,
    password_input: String,
    zone_name_input: String,
    active_tab: Tab,
    snapshot: Option<ZoneSnapshot>,
    selected_device: Option<DeviceId>,
    search_query: String,
    status_message: Option<String>,
    // Session dialog
    session_modal_minutes: u32,
    session_modal_method: PaymentMethod,
    session_modal_open: Option<SessionModalMode>,
    latest_quote: Option<PriceQuote>,
    confirm_end_session: Option<SessionId>,
    // Detail actions
    rename_input: String,
    msg_input: String,
    latest_recovery_code: Option<String>,
    latest_pairing: Option<(String, String)>,
    // Settings & Reports
    settings_cache: ZoneSettingsRecord,
    packages_cache: Vec<PackageRecord>,
    revenue_cache: Option<RevenueReport>,
    audit_cache: Vec<AuditLogRecord>,
    audit_verify_msg: Option<String>,
    backup_path_input: String,
    backup_pass_input: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionModalMode {
    Start(DeviceId),
    Extend(SessionId),
}

impl OwnerApp {
    fn new(ui_rx: Receiver<UiEvent>, cmd_tx: tokio::sync::mpsc::Sender<ApiCommand>) -> Self {
        Self {
            ui_rx,
            cmd_tx,
            server_reachable: false,
            needs_first_owner: false,
            logged_in_user: None,
            username_input: String::new(),
            password_input: String::new(),
            zone_name_input: "GamingZone".to_owned(),
            active_tab: Tab::Overview,
            snapshot: None,
            selected_device: None,
            search_query: String::new(),
            status_message: None,
            session_modal_minutes: 60,
            session_modal_method: PaymentMethod::Cash,
            session_modal_open: None,
            latest_quote: None,
            confirm_end_session: None,
            rename_input: String::new(),
            msg_input: String::new(),
            latest_recovery_code: None,
            latest_pairing: None,
            settings_cache: ZoneSettingsRecord::default(),
            packages_cache: Vec::new(),
            revenue_cache: None,
            audit_cache: Vec::new(),
            audit_verify_msg: None,
            backup_path_input: "backups/zone_backup.gzbak".to_owned(),
            backup_pass_input: String::new(),
        }
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.ui_rx.try_recv() {
            match ev {
                UiEvent::ServerReachable {
                    reachable,
                    needs_first_owner,
                } => {
                    self.server_reachable = reachable;
                    self.needs_first_owner = needs_first_owner;
                }
                UiEvent::LoggedIn { username, role, .. } => {
                    self.logged_in_user = Some((username, role));
                    self.password_input.clear();
                    self.status_message = None;
                    let _ = self.cmd_tx.try_send(ApiCommand::RefreshSnapshot);
                    let _ = self.cmd_tx.try_send(ApiCommand::LoadSettingsAndPackages);
                }
                UiEvent::Snapshot(snap) => {
                    self.snapshot = Some(snap);
                }
                UiEvent::Quote(q) => {
                    self.latest_quote = Some(q);
                }
                UiEvent::RecoveryCode(code) => {
                    self.latest_recovery_code = Some(code);
                }
                UiEvent::PairingToken { token, fingerprint } => {
                    self.latest_pairing = Some((token, fingerprint));
                }
                UiEvent::SettingsAndPackages { settings, packages } => {
                    self.settings_cache = settings;
                    self.packages_cache = packages;
                }
                UiEvent::ReportsAndAudit { report, audit } => {
                    self.revenue_cache = Some(report);
                    self.audit_cache = audit;
                }
                UiEvent::AuditVerified { valid, rows, error } => {
                    self.audit_verify_msg = Some(if valid {
                        format!("Audit chain VALID ({rows} rows verified).")
                    } else {
                        format!("AUDIT CHAIN TAMPERED: {}", error.unwrap_or_default())
                    });
                }
                UiEvent::StatusBanner(msg) | UiEvent::Error(msg) => {
                    self.status_message = Some(msg);
                    let _ = self.cmd_tx.try_send(ApiCommand::RefreshSnapshot);
                }
            }
        }
    }
}

impl eframe::App for OwnerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();

        // Reactive 1 Hz repaint for live countdown timers when logged in
        if self.logged_in_user.is_some() {
            ctx.request_repaint_after(Duration::from_secs(1));
        }

        egui::TopBottomPanel::top("top_bar").show(ctx, |ui| {
            ui.horizontal(|ui| {
                ui.heading("GamingZone Manager");
                ui.separator();
                if self.server_reachable {
                    ui.colored_label(palette::AVAILABLE, "Server Online");
                } else {
                    ui.colored_label(palette::EXPIRED, "Server Stopped");
                    if ui.button("Start / Repair Service").clicked() {
                        let _ = start_windows_service("GamingZoneLanServer");
                        let _ = self.cmd_tx.try_send(ApiCommand::CheckHealth);
                    }
                    if ui.button("Retry").clicked() {
                        let _ = self.cmd_tx.try_send(ApiCommand::CheckHealth);
                    }
                }
                if let Some((user, role)) = &self.logged_in_user {
                    ui.separator();
                    ui.label(format!("Signed in: {user} ({role:?})"));
                    if ui.button("Refresh").clicked() {
                        let _ = self.cmd_tx.try_send(ApiCommand::RefreshSnapshot);
                    }
                }
            });
        });

        if let Some(msg) = &self.status_message {
            egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
                ui.label(msg);
            });
        }

        if !self.server_reachable {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(120.0);
                    ui.heading("lan-server is not running");
                    ui.label(if is_windows_service_running("GamingZoneLanServer") {
                        "Service is starting..."
                    } else {
                        "Click 'Start / Repair Service' above or launch lan-server."
                    });
                });
            });
            return;
        }

        if self.logged_in_user.is_none() {
            egui::CentralPanel::default().show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(80.0);
                    if self.needs_first_owner {
                        ui.heading("First-Run Owner Setup");
                        ui.label("Create the initial Owner account (no default password exists).");
                        ui.add_space(10.0);
                        ui.text_edit_singleline(&mut self.zone_name_input);
                    } else {
                        ui.heading("Admin Sign In");
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.username_input).hint_text("Username"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.password_input)
                            .password(true)
                            .hint_text("Password (min 8 chars)"),
                    );
                    if ui
                        .button(if self.needs_first_owner {
                            "Create Owner"
                        } else {
                            "Sign In"
                        })
                        .clicked()
                    {
                        if self.needs_first_owner {
                            let _ = self.cmd_tx.try_send(ApiCommand::SetupFirstOwner {
                                username: self.username_input.clone(),
                                password: self.password_input.clone(),
                                zone_name: self.zone_name_input.clone(),
                            });
                        } else {
                            let _ = self.cmd_tx.try_send(ApiCommand::Login {
                                username: self.username_input.clone(),
                                password: self.password_input.clone(),
                            });
                        }
                    }
                });
            });
            return;
        }

        // Main navigation bar
        egui::SidePanel::left("nav_panel")
            .default_width(170.0)
            .show(ctx, |ui| {
                ui.selectable_value(&mut self.active_tab, Tab::Overview, "Overview");
                ui.selectable_value(&mut self.active_tab, Tab::Pairing, "Pairing Queue");
                ui.selectable_value(&mut self.active_tab, Tab::Pricing, "Pricing & Packages");
                if ui
                    .selectable_value(&mut self.active_tab, Tab::Reports, "Reports & Audit")
                    .clicked()
                {
                    let _ = self
                        .cmd_tx
                        .try_send(ApiCommand::LoadReportsAndAudit { days: 7 });
                }
                ui.selectable_value(&mut self.active_tab, Tab::Settings, "Settings");
                ui.separator();
                if ui.button("Emergency Unlock All").clicked() {
                    let _ = self.cmd_tx.try_send(ApiCommand::UnlockAll);
                }
            });

        egui::CentralPanel::default().show(ctx, |ui| match self.active_tab {
            Tab::Overview => self.render_overview(ui, ctx),
            Tab::Pairing => self.render_pairing(ui),
            Tab::Pricing => self.render_pricing(ui),
            Tab::Reports => self.render_reports(ui),
            Tab::Settings => self.render_settings(ui),
        });

        self.render_modals(ctx);
    }
}

impl OwnerApp {
    fn render_overview(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let Some(snap) = self.snapshot.clone() else {
            ui.label("Loading zone snapshot...");
            return;
        };

        let now = OffsetDateTime::now_utc();
        let active_cnt = snap
            .devices
            .iter()
            .filter(|d| {
                matches!(
                    d.active_session.as_ref().map(|s| s.status),
                    Some(SessionStatus::Active)
                )
            })
            .count();
        let warn_cnt = snap
            .devices
            .iter()
            .filter(|d| {
                matches!(
                    d.active_session.as_ref().map(|s| s.status),
                    Some(SessionStatus::Warning)
                )
            })
            .count();
        let exp_cnt = snap
            .devices
            .iter()
            .filter(|d| {
                matches!(
                    d.active_session.as_ref().map(|s| s.status),
                    Some(SessionStatus::Expired)
                )
            })
            .count();
        let offline_cnt = snap.devices.iter().filter(|d| !d.online).count();

        ui.horizontal(|ui| {
            ui.label(format!("Zone: {}", snap.zone_name));
            ui.separator();
            ui.label(format!("Registered: {}", snap.devices.len()));
            ui.colored_label(palette::ACTIVE, format!("Active: {active_cnt}"));
            ui.colored_label(palette::WARNING, format!("Warning: {warn_cnt}"));
            ui.colored_label(palette::EXPIRED, format!("Expired: {exp_cnt}"));
            ui.colored_label(palette::OFFLINE, format!("Offline: {offline_cnt}"));
            ui.separator();
            ui.label(format!(
                "Today: {} ({} sessions)",
                format_minor_currency(snap.today_revenue_minor, &snap.currency),
                snap.today_session_count
            ));
        });

        ui.horizontal(|ui| {
            ui.label("Search PC:");
            ui.text_edit_singleline(&mut self.search_query);
        });
        ui.separator();

        // Keyboard shortcuts on selected PC
        if let Some(sel_id) = self.selected_device {
            if let Some(dev) = snap.devices.iter().find(|d| d.id == sel_id) {
                if ctx.input(|i| i.key_pressed(egui::Key::S)) && dev.active_session.is_none() {
                    self.session_modal_open = Some(SessionModalMode::Start(sel_id));
                    let _ = self.cmd_tx.try_send(ApiCommand::QuoteSession {
                        minutes: self.session_modal_minutes,
                    });
                }
                if let Some(sess) = &dev.active_session {
                    if ctx.input(|i| i.key_pressed(egui::Key::E)) {
                        self.session_modal_open = Some(SessionModalMode::Extend(sess.id));
                    }
                    if ctx.input(|i| i.key_pressed(egui::Key::X)) {
                        self.confirm_end_session = Some(sess.id);
                    }
                }
            }
        }

        ui.columns(2, |cols| {
            egui::ScrollArea::vertical().show(&cols[0], |ui| {
                for dev in &snap.devices {
                    if !self.search_query.is_empty()
                        && !dev
                            .name
                            .to_lowercase()
                            .contains(&self.search_query.to_lowercase())
                    {
                        continue;
                    }
                    let sess_status = dev.active_session.as_ref().map(|s| s.status);
                    let color = status_color(dev.online, dev.status, sess_status);
                    let timer_str = match &dev.active_session {
                        Some(s)
                            if matches!(
                                s.status,
                                SessionStatus::Active | SessionStatus::Warning
                            ) =>
                        {
                            let rem = (s.authorized_until_utc - now).whole_seconds().max(0) as u64;
                            format_countdown(rem)
                        }
                        Some(s) if s.status == SessionStatus::Expired => "EXPIRED".to_owned(),
                        _ => "Available".to_owned(),
                    };

                    let selected = self.selected_device == Some(dev.id);
                    let label = format!(
                        "{}  |  {}  |  {}",
                        dev.name,
                        timer_str,
                        if dev.online { "Online" } else { "Offline" }
                    );
                    if ui
                        .selectable_label(
                            selected,
                            egui::RichText::new(label).color(color).size(16.0),
                        )
                        .clicked()
                    {
                        self.selected_device = Some(dev.id);
                        self.rename_input = dev.name.clone();
                    }
                }
            });

            // Right detail panel
            let detail_ui = &mut cols[1];
            if let Some(sel_id) = self.selected_device {
                if let Some(dev) = snap.devices.iter().find(|d| d.id == sel_id) {
                    detail_ui.heading(&dev.name);
                    detail_ui.label(format!("Status: {:?} | Online: {}", dev.status, dev.online));
                    detail_ui.label(format!(
                        "HW Prefix: {} | IP: {}",
                        dev.hw_hash_prefix,
                        dev.last_ip.as_deref().unwrap_or("-")
                    ));
                    detail_ui.separator();

                    if let Some(sess) = &dev.active_session {
                        let rem = (sess.authorized_until_utc - now).whole_seconds().max(0) as u64;
                        detail_ui.label(
                            egui::RichText::new(format!("Remaining: {}", format_countdown(rem)))
                                .size(24.0)
                                .strong(),
                        );
                        detail_ui.horizontal(|ui| {
                            if ui.button("Extend (E)").clicked() {
                                self.session_modal_open = Some(SessionModalMode::Extend(sess.id));
                                let _ = self.cmd_tx.try_send(ApiCommand::QuoteSession {
                                    minutes: self.session_modal_minutes,
                                });
                            }
                            if ui.button("End Session (X)").clicked() {
                                self.confirm_end_session = Some(sess.id);
                            }
                        });
                    } else if dev.status == DeviceStatus::Approved {
                        if detail_ui.button("Start Session (S)").clicked() {
                            self.session_modal_open = Some(SessionModalMode::Start(dev.id));
                            let _ = self.cmd_tx.try_send(ApiCommand::QuoteSession {
                                minutes: self.session_modal_minutes,
                            });
                        }
                    }

                    detail_ui.separator();
                    detail_ui.horizontal(|ui| {
                        ui.text_edit_singleline(&mut self.rename_input);
                        if ui.button("Rename").clicked() {
                            let _ = self.cmd_tx.try_send(ApiCommand::RenameDevice {
                                device_id: dev.id,
                                name: self.rename_input.clone(),
                            });
                        }
                    });
                    detail_ui.horizontal(|ui| {
                        ui.text_edit_singleline(&mut self.msg_input);
                        if ui.button("Send Message").clicked() {
                            let _ = self.cmd_tx.try_send(ApiCommand::SendMessage {
                                device_id: dev.id,
                                text: self.msg_input.clone(),
                            });
                            self.msg_input.clear();
                        }
                    });
                    detail_ui.horizontal(|ui| {
                        if ui.button("Issue Recovery Code").clicked() {
                            let _ = self
                                .cmd_tx
                                .try_send(ApiCommand::IssueRecoveryCode { device_id: dev.id });
                        }
                        if ui.button("Disable").clicked() {
                            let _ = self.cmd_tx.try_send(ApiCommand::SetDeviceStatus {
                                device_id: dev.id,
                                status: DeviceStatus::Disabled,
                            });
                        }
                        if ui.button("Revoke").clicked() {
                            let _ = self.cmd_tx.try_send(ApiCommand::SetDeviceStatus {
                                device_id: dev.id,
                                status: DeviceStatus::Revoked,
                            });
                        }
                    });
                    if let Some(code) = &self.latest_recovery_code {
                        detail_ui.colored_label(
                            palette::WARNING,
                            format!("One-Time Recovery Code: {code}"),
                        );
                    }
                }
            } else {
                detail_ui.label("Select a PC to manage sessions or device settings.");
            }
        });
    }

    fn render_pairing(&mut self, ui: &mut egui::Ui) {
        ui.heading("Pairing & Device Approval");
        if ui.button("Mint 15-Min Single-Use Pairing Token").clicked() {
            let _ = self.cmd_tx.try_send(ApiCommand::CreatePairingToken);
        }
        if let Some((tok, fp)) = &self.latest_pairing {
            ui.label(format!("Pairing Token: {tok}"));
            ui.label(format!("CA Fingerprint: {fp}"));
        }
        ui.separator();
        if let Some(snap) = &self.snapshot {
            if snap.pending_devices.is_empty() {
                ui.label("No pending devices.");
            }
            for p in &snap.pending_devices {
                ui.horizontal(|ui| {
                    ui.label(format!(
                        "{} | HW: {} | IP: {}",
                        p.name,
                        p.hw_hash_prefix,
                        p.last_ip.as_deref().unwrap_or("-")
                    ));
                    if ui.button("Approve").clicked() {
                        let _ = self
                            .cmd_tx
                            .try_send(ApiCommand::ApproveDevice { device_id: p.id });
                    }
                    if ui.button("Reject").clicked() {
                        let _ = self.cmd_tx.try_send(ApiCommand::SetDeviceStatus {
                            device_id: p.id,
                            status: DeviceStatus::Revoked,
                        });
                    }
                });
            }
        }
    }

    fn render_pricing(&mut self, ui: &mut egui::Ui) {
        ui.heading("Pricing & Zone Policy");
        ui.horizontal(|ui| {
            ui.label("Zone Name:");
            ui.text_edit_singleline(&mut self.settings_cache.zone_name);
        });
        ui.horizontal(|ui| {
            ui.label("Currency:");
            ui.text_edit_singleline(&mut self.settings_cache.pricing.currency);
        });
        ui.horizontal(|ui| {
            ui.label("Hourly Rate (minor units):");
            ui.add(
                egui::DragValue::new(&mut self.settings_cache.pricing.hourly_rate_minor)
                    .range(0..=1_000_000),
            );
        });
        ui.horizontal(|ui| {
            ui.label("Tax (bps):");
            ui.add(
                egui::DragValue::new(&mut self.settings_cache.pricing.tax_rate_bps)
                    .range(0..=10_000),
            );
        });
        if ui.button("Save Settings").clicked() {
            let _ = self
                .cmd_tx
                .try_send(ApiCommand::SaveSettings(self.settings_cache.clone()));
        }
        ui.separator();
        ui.label(format!(
            "Configured packages: {}",
            self.packages_cache.len()
        ));
    }

    fn render_reports(&mut self, ui: &mut egui::Ui) {
        ui.heading("Revenue Reports & Audit Log");
        ui.horizontal(|ui| {
            if ui.button("Last 7 Days").clicked() {
                let _ = self
                    .cmd_tx
                    .try_send(ApiCommand::LoadReportsAndAudit { days: 7 });
            }
            if ui.button("Last 30 Days").clicked() {
                let _ = self
                    .cmd_tx
                    .try_send(ApiCommand::LoadReportsAndAudit { days: 30 });
            }
            if ui.button("Verify Audit Chain").clicked() {
                let _ = self.cmd_tx.try_send(ApiCommand::VerifyAuditChain);
            }
        });
        if let Some(msg) = &self.audit_verify_msg {
            ui.colored_label(palette::WARNING, msg);
        }
        if let Some(rep) = &self.revenue_cache {
            ui.label(format!(
                "Revenue: {} | Payments: {} | Sessions: {} | Total Minutes: {}",
                format_minor_currency(
                    rep.total_revenue_minor,
                    &self.settings_cache.pricing.currency
                ),
                rep.payment_count,
                rep.session_count,
                rep.total_minutes
            ));
        }
        ui.separator();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for row in &self.audit_cache {
                ui.label(format!(
                    "{} | {} | {} -> {}",
                    row.at, row.actor, row.action, row.target
                ));
            }
        });
    }

    fn render_settings(&mut self, ui: &mut egui::Ui) {
        ui.heading("Backup & Settings");
        ui.horizontal(|ui| {
            ui.label("Backup Path:");
            ui.text_edit_singleline(&mut self.backup_path_input);
        });
        ui.horizontal(|ui| {
            ui.label("Passphrase:");
            ui.add(egui::TextEdit::singleline(&mut self.backup_pass_input).password(true));
        });
        if ui.button("Export Encrypted Backup").clicked() {
            let _ = self.cmd_tx.try_send(ApiCommand::ExportBackup {
                path: self.backup_path_input.clone(),
                passphrase: self.backup_pass_input.clone(),
            });
            self.backup_pass_input.clear();
        }
    }

    fn render_modals(&mut self, ctx: &egui::Context) {
        if let Some(mode) = self.session_modal_open {
            let title = match mode {
                SessionModalMode::Start(_) => "Start Paid Session",
                SessionModalMode::Extend(_) => "Extend Paid Session",
            };
            egui::Window::new(title).collapsible(false).show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Minutes:");
                    if ui
                        .add(egui::DragValue::new(&mut self.session_modal_minutes).range(1..=1440))
                        .changed()
                    {
                        let _ = self.cmd_tx.try_send(ApiCommand::QuoteSession {
                            minutes: self.session_modal_minutes,
                        });
                    }
                });
                if let Some(q) = &self.latest_quote {
                    ui.label(format!(
                        "Server Price: {} (billed {} min)",
                        format_minor_currency(q.total_minor, &self.settings_cache.pricing.currency),
                        q.billed_minutes
                    ));
                }
                ui.horizontal(|ui| {
                    ui.radio_value(&mut self.session_modal_method, PaymentMethod::Cash, "Cash");
                    ui.radio_value(&mut self.session_modal_method, PaymentMethod::Card, "Card");
                    ui.radio_value(
                        &mut self.session_modal_method,
                        PaymentMethod::Transfer,
                        "Transfer",
                    );
                });
                ui.horizontal(|ui| {
                    if ui.button("Confirm Payment & Submit").clicked() {
                        match mode {
                            SessionModalMode::Start(device_id) => {
                                let _ = self.cmd_tx.try_send(ApiCommand::StartSession {
                                    device_id,
                                    minutes: self.session_modal_minutes,
                                    method: self.session_modal_method,
                                });
                            }
                            SessionModalMode::Extend(session_id) => {
                                let _ = self.cmd_tx.try_send(ApiCommand::ExtendSession {
                                    session_id,
                                    minutes: self.session_modal_minutes,
                                    method: self.session_modal_method,
                                });
                            }
                        }
                        self.session_modal_open = None;
                    }
                    if ui.button("Cancel").clicked() {
                        self.session_modal_open = None;
                    }
                });
            });
        }

        if let Some(sid) = self.confirm_end_session {
            egui::Window::new("Confirm End Session")
                .collapsible(false)
                .show(ctx, |ui| {
                    ui.label("Are you sure you want to end this session immediately?");
                    ui.horizontal(|ui| {
                        if ui.button("Yes, End Session").clicked() {
                            let _ = self.cmd_tx.try_send(ApiCommand::EndSession {
                                session_id: sid,
                                reason: "Ended by owner".to_owned(),
                            });
                            self.confirm_end_session = None;
                        }
                        if ui.button("Cancel").clicked() {
                            self.confirm_end_session = None;
                        }
                    });
                });
        }
    }
}
