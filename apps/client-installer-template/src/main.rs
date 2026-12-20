#![forbid(unsafe_code)]
//! GamingZone Manager Client Installer Template (`GamingZone-Client-Setup.exe`).

use std::path::{Path, PathBuf};

use eframe::egui;
use gz_authentication::{hash_hardware_id, Ed25519KeypairBytes};
use gz_domain::CommandGuardState;
use gz_installer_core::{
    install_client_components, read_client_installer_trailer, uninstall_client_components,
    ClientInstallerTrailer,
};
use gz_local_storage::{save_protected_state, PersistedClientState, StateMacKey};
use gz_shared::{DeviceId, TimerConfig, APP_VERSION};
use gz_ui_kit::apply_zone_theme;
use gz_windows_integration::{collect_raw_hardware_id, dpapi_protect, AppliedPolicy};
use rand::RngCore;
use serde::Deserialize;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let data_dir = PathBuf::from(r"C:\ProgramData\GamingZone\Client");

    if args.iter().any(|a| a == "--silent") {
        if args.iter().any(|a| a == "--uninstall") {
            let policies_path = data_dir.join("applied_policies.json");
            let policies: Vec<AppliedPolicy> = if policies_path.exists() {
                let raw = std::fs::read_to_string(&policies_path)?;
                serde_json::from_str(&raw).unwrap_or_default()
            } else {
                Vec::new()
            };
            uninstall_client_components(&data_dir, &policies)?;
        } else {
            let exe = std::env::current_exe()?;
            let trailer = read_client_installer_trailer(&exe)?;
            perform_client_install(&data_dir, &trailer, false, false)?;
        }
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("GamingZone Client Setup")
            .with_inner_size([540.0, 380.0]),
        ..Default::default()
    };

    let _ = eframe::run_native(
        "Client Setup",
        options,
        Box::new(|cc| {
            apply_zone_theme(&cc.egui_ctx);
            Ok(Box::new(ClientInstallerWizard::load()))
        }),
    );
    Ok(())
}

#[derive(Deserialize)]
struct PairResp {
    device_id: DeviceId,
}

fn perform_client_install(
    data_dir: &Path,
    trailer: &ClientInstallerTrailer,
    disable_task_mgr: bool,
    disable_reg_tools: bool,
) -> anyhow::Result<()> {
    std::fs::create_dir_all(data_dir)?;

    let mut mac_raw = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut mac_raw);
    let sealed_mac = dpapi_protect(&mac_raw)?;
    std::fs::write(data_dir.join("state_mac.dpapi"), sealed_mac)?;

    let device_kp = Ed25519KeypairBytes::generate();
    let sealed_dev = dpapi_protect(&device_kp.secret_bytes)?;
    std::fs::write(data_dir.join("device_key.dpapi"), sealed_dev)?;

    let hw_hash = hash_hardware_id(&collect_raw_hardware_id());
    let host_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "GamingPC".to_owned());

    // Pair with lan-server over HTTPS (pinned CA)
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let device_id = rt.block_on(async {
        let cert = reqwest::Certificate::from_pem(trailer.ca_cert_pem.as_bytes())?;
        let client = reqwest::Client::builder()
            .add_root_certificate(cert)
            .tls_built_in_root_certs(false)
            .build()?;
        let url = format!("https://{}/api/v1/devices/pair", trailer.server_addr);
        let resp = client
            .post(&url)
            .json(&serde_json::json!({
                "pairing_token": trailer.pairing_token,
                "device_name": host_name,
                "hw_hash": hw_hash,
                "public_key_hex": hex::encode(device_kp.public_bytes),
                "client_version": APP_VERSION,
            }))
            .send()
            .await?
            .error_for_status()?
            .json::<PairResp>()
            .await?;
        Ok::<DeviceId, anyhow::Error>(resp.device_id)
    })?;

    let state = PersistedClientState {
        device_id,
        device_name: host_name,
        server_addr: trailer.server_addr.clone(),
        ca_cert_pem: trailer.ca_cert_pem.clone(),
        ca_fingerprint_hex: trailer.ca_fingerprint_hex.clone(),
        server_verifying_key_hex: trailer.server_verifying_key_hex.clone(),
        owner_recovery_hash: trailer.owner_recovery_hash.clone(),
        recovery_code_hashes: Vec::new(),
        command_guard: CommandGuardState::new(device_id),
        active_session: None,
        timer_config: TimerConfig::default(),
        revoked: false,
        pending_recovery_events: Vec::new(),
    };
    save_protected_state(
        &data_dir.join("client.state"),
        &state,
        &StateMacKey(mac_raw),
    )?;

    let agent_exe = PathBuf::from(r"C:\Program Files\GamingZone\Client\client-agent.exe");
    let policies =
        install_client_components(data_dir, &agent_exe, disable_task_mgr, disable_reg_tools)?;
    std::fs::write(
        data_dir.join("applied_policies.json"),
        serde_json::to_string_pretty(&policies)?,
    )?;
    Ok(())
}

struct ClientInstallerWizard {
    trailer: Result<ClientInstallerTrailer, String>,
    disable_task_mgr: bool,
    disable_reg_tools: bool,
    status: String,
}

impl ClientInstallerWizard {
    fn load() -> Self {
        let trailer = std::env::current_exe()
            .map_err(|e| e.to_string())
            .and_then(|p| read_client_installer_trailer(&p).map_err(|e| e.to_string()));
        Self {
            trailer,
            disable_task_mgr: false,
            disable_reg_tools: false,
            status: "Ready to pair and install GamingZone Client.".to_owned(),
        }
    }
}

impl eframe::App for ClientInstallerWizard {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("GamingZone Manager — Client Setup");
            ui.separator();
            match &self.trailer {
                Ok(t) => {
                    ui.label(format!("Zone: {}", t.zone_name));
                    ui.label(format!("Server: {}", t.server_addr));
                    ui.checkbox(
                        &mut self.disable_task_mgr,
                        "Disable Task Manager for customer account (reversible)",
                    );
                    ui.checkbox(
                        &mut self.disable_reg_tools,
                        "Disable Registry Editor for customer account (reversible)",
                    );
                    ui.separator();
                    if ui.button("Install & Pair PC").clicked() {
                        let data_dir = PathBuf::from(r"C:\ProgramData\GamingZone\Client");
                        match perform_client_install(
                            &data_dir,
                            t,
                            self.disable_task_mgr,
                            self.disable_reg_tools,
                        ) {
                            Ok(()) => {
                                self.status =
                                    "Paired! Waiting for owner approval in Owner Dashboard."
                                        .to_owned();
                            }
                            Err(e) => {
                                self.status = format!("Install/pairing failed: {e}");
                            }
                        }
                    }
                }
                Err(e) => {
                    ui.label(format!("Invalid or unconfigured installer: {e}"));
                }
            }
            ui.add_space(12.0);
            ui.label(&self.status);
        });
    }
}
