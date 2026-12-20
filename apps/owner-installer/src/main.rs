#![forbid(unsafe_code)]
//! GamingZone Manager Owner Installer (`Owner-Setup.exe`).

use std::path::PathBuf;

use eframe::egui;
use gz_installer_core::{install_owner_components, uninstall_owner_components};
use gz_ui_kit::apply_zone_theme;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--silent") {
        let install_dir = PathBuf::from(r"C:\Program Files\GamingZone\Server");
        let data_dir = PathBuf::from(r"C:\ProgramData\GamingZone\Server");
        if args.iter().any(|a| a == "--uninstall") {
            let keep = args.iter().any(|a| a == "--keep-data");
            uninstall_owner_components(&install_dir, &data_dir, keep)?;
        } else {
            let server_exe = install_dir.join("lan-server.exe");
            install_owner_components(&install_dir, &data_dir, &server_exe, 8443)?;
        }
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("GamingZone Manager — Owner Setup")
            .with_inner_size([560.0, 420.0]),
        ..Default::default()
    };

    let _ = eframe::run_native(
        "Owner Setup",
        options,
        Box::new(|cc| {
            apply_zone_theme(&cc.egui_ctx);
            Ok(Box::new(OwnerInstallerWizard::default()))
        }),
    );
    Ok(())
}

struct OwnerInstallerWizard {
    install_dir: String,
    data_dir: String,
    port: u16,
    keep_data_on_uninstall: bool,
    status: String,
}

impl Default for OwnerInstallerWizard {
    fn default() -> Self {
        Self {
            install_dir: r"C:\Program Files\GamingZone\Server".to_owned(),
            data_dir: r"C:\ProgramData\GamingZone\Server".to_owned(),
            port: 8443,
            keep_data_on_uninstall: true,
            status: "Ready to install or repair GamingZone Owner Server.".to_owned(),
        }
    }
}

impl eframe::App for OwnerInstallerWizard {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("GamingZone Manager — Owner Setup");
            ui.separator();
            ui.horizontal(|ui| {
                ui.label("Install Dir:");
                ui.text_edit_singleline(&mut self.install_dir);
            });
            ui.horizontal(|ui| {
                ui.label("Data Dir:");
                ui.text_edit_singleline(&mut self.data_dir);
            });
            ui.horizontal(|ui| {
                ui.label("LAN HTTPS Port:");
                ui.add(egui::DragValue::new(&mut self.port).range(1024..=65535));
            });
            ui.checkbox(
                &mut self.keep_data_on_uninstall,
                "Keep database and keys when uninstalling",
            );
            ui.separator();

            ui.horizontal(|ui| {
                if ui.button("Install / Repair").clicked() {
                    let idir = PathBuf::from(&self.install_dir);
                    let ddir = PathBuf::from(&self.data_dir);
                    let exe = idir.join("lan-server.exe");
                    match install_owner_components(&idir, &ddir, &exe, self.port) {
                        Ok(()) => {
                            self.status = "Owner Server installed and service started. Launch owner-app to complete first-run setup.".to_owned();
                        }
                        Err(e) => {
                            self.status = format!("Install failed (run as Administrator): {e}");
                        }
                    }
                }
                if ui.button("Uninstall").clicked() {
                    let idir = PathBuf::from(&self.install_dir);
                    let ddir = PathBuf::from(&self.data_dir);
                    match uninstall_owner_components(&idir, &ddir, self.keep_data_on_uninstall) {
                        Ok(()) => self.status = "Uninstalled cleanly.".to_owned(),
                        Err(e) => self.status = format!("Uninstall failed: {e}"),
                    }
                }
            });
            ui.add_space(16.0);
            ui.label(&self.status);
        });
    }
}
