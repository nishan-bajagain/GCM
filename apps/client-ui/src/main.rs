#![forbid(unsafe_code)]
//! GamingZone Manager Client UI (`client-ui`).
//!
//! Runs in the customer's interactive Windows session with zero network access and zero secrets.
//! Receives authoritative state from `client-agent` over the ACL-restricted named pipe.

use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;

use eframe::egui;
use gz_shared::{AgentToUiMessage, TimerConfig, UiSessionState, UiToAgentMessage, APP_VERSION};
use gz_ui_kit::{apply_zone_theme, format_countdown, palette};

fn main() -> anyhow::Result<()> {
    let (to_ui_tx, to_ui_rx) = mpsc::channel::<AgentToUiMessage>();
    let (to_agent_tx, to_agent_rx) = tokio::sync::mpsc::channel::<UiToAgentMessage>(16);

    // Background current-thread runtime for named-pipe IPC only (no network).
    std::thread::spawn(move || {
        if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            rt.block_on(run_ipc_loop(to_ui_tx, to_agent_rx));
        }
    });

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_decorations(false)
            .with_transparent(true)
            .with_always_on_top()
            .with_inner_size([260.0, 90.0]),
        ..Default::default()
    };

    let _ = eframe::run_native(
        "GamingZone Client",
        options,
        Box::new(move |cc| {
            apply_zone_theme(&cc.egui_ctx);
            Ok(Box::new(ClientUiApp::new(to_ui_rx, to_agent_tx)))
        }),
    );
    Ok(())
}

async fn run_ipc_loop(
    to_ui_tx: Sender<AgentToUiMessage>,
    mut to_agent_rx: tokio::sync::mpsc::Receiver<UiToAgentMessage>,
) {
    #[cfg(windows)]
    {
        use gz_networking::{read_ipc_frame, write_ipc_frame};
        use gz_windows_integration::{connect_named_pipe_client, CLIENT_IPC_PIPE_NAME};

        loop {
            let Ok(pipe) = connect_named_pipe_client(CLIENT_IPC_PIPE_NAME) else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            };
            let (mut reader, mut writer) = tokio::io::split(pipe);
            let hello = UiToAgentMessage::Hello {
                ui_pid: std::process::id(),
                ui_version: APP_VERSION.to_owned(),
            };
            if write_ipc_frame(&mut writer, &hello).await.is_err() {
                continue;
            }

            loop {
                tokio::select! {
                    msg = read_ipc_frame::<_, AgentToUiMessage>(&mut reader) => {
                        match msg {
                            Ok(m) => {
                                let is_shutdown = matches!(m, AgentToUiMessage::ShutdownUi);
                                let _ = to_ui_tx.send(m);
                                if is_shutdown {
                                    return;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    out = to_agent_rx.recv() => {
                        if let Some(m) = out {
                            if write_ipc_frame(&mut writer, &m).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (to_ui_tx, to_agent_rx.recv().await);
    }
}

struct ClientUiApp {
    to_ui_rx: Receiver<AgentToUiMessage>,
    to_agent_tx: tokio::sync::mpsc::Sender<UiToAgentMessage>,
    ui_state: UiSessionState,
    remaining_secs: u64,
    warning_banner: Option<String>,
    server_message: Option<String>,
    timer_config: TimerConfig,
    show_recovery_modal: bool,
    recovery_mode: String,
    recovery_secret: String,
    recovery_feedback: Option<String>,
}

impl ClientUiApp {
    fn new(
        to_ui_rx: Receiver<AgentToUiMessage>,
        to_agent_tx: tokio::sync::mpsc::Sender<UiToAgentMessage>,
    ) -> Self {
        Self {
            to_ui_rx,
            to_agent_tx,
            ui_state: UiSessionState::Available,
            remaining_secs: 0,
            warning_banner: None,
            server_message: None,
            timer_config: TimerConfig::default(),
            show_recovery_modal: false,
            recovery_mode: "password".to_owned(),
            recovery_secret: String::new(),
            recovery_feedback: None,
        }
    }
}

impl eframe::App for ClientUiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(msg) = self.to_ui_rx.try_recv() {
            match msg {
                AgentToUiMessage::StateSync {
                    ui_state,
                    remaining_secs,
                    warning_banner,
                    server_message,
                    timer_config,
                } => {
                    self.ui_state = ui_state;
                    self.remaining_secs = remaining_secs;
                    self.warning_banner = warning_banner;
                    self.server_message = server_message;
                    self.timer_config = timer_config;

                    let is_expired = matches!(
                        self.ui_state,
                        UiSessionState::Expired | UiSessionState::Locked
                    );
                    ctx.send_viewport_cmd(egui::ViewportCommand::Fullscreen(is_expired));
                }
                AgentToUiMessage::RecoveryResult { accepted, message } => {
                    self.recovery_feedback = Some(message);
                    if accepted {
                        self.show_recovery_modal = false;
                        self.recovery_secret.clear();
                    }
                }
                AgentToUiMessage::ShutdownUi => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        // Reactive repaint: 1 Hz only while timer or overlay is active.
        if !matches!(self.ui_state, UiSessionState::Available) {
            ctx.request_repaint_after(Duration::from_secs(1));
        }

        match self.ui_state {
            UiSessionState::Available => {
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.centered_and_justified(|ui| {
                        ui.label(
                            egui::RichText::new("PC Available — Ready for Session")
                                .color(palette::AVAILABLE)
                                .size(14.0),
                        );
                    });
                });
            }
            UiSessionState::Active | UiSessionState::Warning => {
                let color = if self.ui_state == UiSessionState::Warning {
                    palette::WARNING
                } else {
                    palette::ACTIVE
                };
                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(
                            egui::RichText::new(format_countdown(self.remaining_secs))
                                .color(color)
                                .size(32.0)
                                .strong(),
                        );
                        if let Some(warn) = &self.warning_banner {
                            ui.label(egui::RichText::new(warn).color(palette::WARNING).size(12.0));
                        }
                        if let Some(msg) = &self.server_message {
                            ui.label(
                                egui::RichText::new(msg)
                                    .color(palette::TEXT_PRIMARY)
                                    .size(12.0),
                            );
                        }
                    });
                });
            }
            UiSessionState::Expired | UiSessionState::Locked => {
                // Prevent closing from UI controls
                if ctx.input(|i| i.viewport().close_requested()) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                }

                egui::CentralPanel::default().show(ctx, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(140.0);
                        ui.label(
                            egui::RichText::new("SESSION EXPIRED")
                                .color(palette::EXPIRED)
                                .size(42.0)
                                .strong(),
                        );
                        ui.add_space(16.0);
                        ui.label(
                            egui::RichText::new(
                                "Your gaming time has ended. Please contact the administrator to make an additional payment and continue.",
                            )
                            .color(palette::TEXT_PRIMARY)
                            .size(20.0),
                        );
                        ui.add_space(32.0);
                        if ui.button("Admin recovery").clicked() {
                            self.show_recovery_modal = true;
                        }
                    });
                });

                if self.show_recovery_modal {
                    egui::Window::new("Admin Emergency Recovery")
                        .collapsible(false)
                        .resizable(false)
                        .show(ctx, |ui| {
                            ui.horizontal(|ui| {
                                ui.radio_value(
                                    &mut self.recovery_mode,
                                    "password".to_owned(),
                                    "Owner Password",
                                );
                                ui.radio_value(
                                    &mut self.recovery_mode,
                                    "one_time_code".to_owned(),
                                    "One-Time Code",
                                );
                            });
                            ui.add(
                                egui::TextEdit::singleline(&mut self.recovery_secret)
                                    .password(self.recovery_mode == "password")
                                    .hint_text("Enter credential or code"),
                            );
                            if let Some(fb) = &self.recovery_feedback {
                                ui.label(fb);
                            }
                            ui.horizontal(|ui| {
                                if ui.button("Unlock").clicked() {
                                    let _ = self.to_agent_tx.try_send(
                                        UiToAgentMessage::SubmitRecoveryCredential {
                                            mode: self.recovery_mode.clone(),
                                            secret: self.recovery_secret.clone(),
                                        },
                                    );
                                }
                                if ui.button("Cancel").clicked() {
                                    self.show_recovery_modal = false;
                                }
                            });
                        });
                }
            }
        }
    }
}
