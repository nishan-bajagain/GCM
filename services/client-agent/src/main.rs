#![forbid(unsafe_code)]
//! GamingZone Manager Client Agent Windows Service (`client-agent`).

use std::path::PathBuf;
use std::sync::Arc;

use client_agent::AgentEngine;
use ed25519_dalek::SigningKey;
use gz_local_storage::{load_protected_state, StateMacKey};
use gz_logging::{init_logging, LogConfig};
use gz_windows_integration::{dpapi_unprotect, WindowsEnforcementProvider};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let data_dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\GamingZone\Client"));

    let mut log_cfg = LogConfig::new("client-agent", data_dir.join("logs"));
    log_cfg.log_to_stderr = true;
    let _log_guard = init_logging(&log_cfg)?;

    let mac_key_sealed = std::fs::read(data_dir.join("state_mac.dpapi"))?;
    let mac_key_raw = dpapi_unprotect(&mac_key_sealed)?;
    let mac_arr: [u8; 32] = mac_key_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid MAC key length"))?;
    let mac_key = StateMacKey(mac_arr);

    let dev_key_sealed = std::fs::read(data_dir.join("device_key.dpapi"))?;
    let dev_key_raw = dpapi_unprotect(&dev_key_sealed)?;
    let dev_arr: [u8; 32] = dev_key_raw
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid device key length"))?;
    let device_signing_key = SigningKey::from_bytes(&dev_arr);

    let state_path = data_dir.join("client.state");
    let persisted = load_protected_state(&state_path, &mac_key)?;
    let enforcement = Arc::new(WindowsEnforcementProvider::new());

    let engine = AgentEngine::new(
        state_path,
        mac_key,
        device_signing_key,
        persisted,
        enforcement,
    )?;

    let tick_engine = engine.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            interval.tick().await;
            let _ = tick_engine.tick_local().await;
        }
    });

    #[cfg(windows)]
    {
        let ipc_engine = engine.clone();
        tokio::spawn(async move {
            run_named_pipe_server(ipc_engine).await;
        });
    }

    engine.run_wss_loop().await;
    Ok(())
}

#[cfg(windows)]
async fn run_named_pipe_server(engine: Arc<AgentEngine>) {
    use gz_networking::{read_ipc_frame, write_ipc_frame};
    use gz_shared::UiToAgentMessage;
    use gz_windows_integration::{create_acl_named_pipe_server, CLIENT_IPC_PIPE_NAME};

    let mut first = true;
    loop {
        let Ok(mut server) = create_acl_named_pipe_server(CLIENT_IPC_PIPE_NAME, first) else {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            continue;
        };
        first = false;
        if server.connect().await.is_err() {
            continue;
        }

        let eng = engine.clone();
        tokio::spawn(async move {
            let mut rx = eng.subscribe_ui();
            let (mut reader, mut writer) = tokio::io::split(server);
            loop {
                tokio::select! {
                    msg = rx.recv() => {
                        if let Ok(m) = msg {
                            if write_ipc_frame(&mut writer, &m).await.is_err() {
                                break;
                            }
                        }
                    }
                    req = read_ipc_frame::<_, UiToAgentMessage>(&mut reader) => {
                        match req {
                            Ok(ui_msg) => {
                                if let Some(reply) = eng.handle_ui_message(ui_msg).await {
                                    if write_ipc_frame(&mut writer, &reply).await.is_err() {
                                        break;
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
    }
}
