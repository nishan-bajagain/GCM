//! Bounded wire & named-pipe IPC framing helpers.

use gz_shared::{ProtocolEnvelope, SharedError, MAX_IPC_FRAME_BYTES, MAX_WS_FRAME_BYTES};
use serde::{de::DeserializeOwned, Serialize};
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::NetworkError;

/// Serializes `payload` into a versioned [`ProtocolEnvelope`] JSON string bounded by `MAX_WS_FRAME_BYTES`.
pub fn encode_ws_envelope<T: Serialize>(
    payload: T,
    now: OffsetDateTime,
) -> Result<String, NetworkError> {
    let env = ProtocolEnvelope::new(payload, now);
    let json = serde_json::to_string(&env)?;
    if json.len() > MAX_WS_FRAME_BYTES {
        return Err(NetworkError::Shared(SharedError::FrameTooLarge {
            actual: json.len(),
            max: MAX_WS_FRAME_BYTES,
        }));
    }
    Ok(json)
}

/// Decodes and version-validates a [`ProtocolEnvelope`] from a WebSocket text frame.
pub fn decode_ws_envelope<T: DeserializeOwned>(
    text: &str,
) -> Result<ProtocolEnvelope<T>, NetworkError> {
    if text.len() > MAX_WS_FRAME_BYTES {
        return Err(NetworkError::Shared(SharedError::FrameTooLarge {
            actual: text.len(),
            max: MAX_WS_FRAME_BYTES,
        }));
    }
    let env: ProtocolEnvelope<T> = serde_json::from_str(text)?;
    env.validate_version()?;
    Ok(env)
}

/// Writes a length-prefixed (`u32` LE) JSON frame to an async stream (e.g., Windows named pipe).
pub async fn write_ipc_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    msg: &T,
) -> Result<(), NetworkError> {
    let bytes = serde_json::to_vec(msg)?;
    if bytes.len() > MAX_IPC_FRAME_BYTES {
        return Err(NetworkError::Shared(SharedError::FrameTooLarge {
            actual: bytes.len(),
            max: MAX_IPC_FRAME_BYTES,
        }));
    }
    let len_u32 = u32::try_from(bytes.len()).map_err(|_| {
        NetworkError::Shared(SharedError::FrameTooLarge {
            actual: bytes.len(),
            max: MAX_IPC_FRAME_BYTES,
        })
    })?;
    writer.write_all(&len_u32.to_le_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a length-prefixed (`u32` LE) JSON frame from an async stream, enforcing `MAX_IPC_FRAME_BYTES`.
pub async fn read_ipc_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T, NetworkError> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > MAX_IPC_FRAME_BYTES {
        return Err(NetworkError::Shared(SharedError::FrameTooLarge {
            actual: len,
            max: MAX_IPC_FRAME_BYTES,
        }));
    }
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let msg = serde_json::from_slice(&buf)?;
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gz_shared::{AgentToUiMessage, TimerConfig, UiSessionState};
    use time::macros::datetime;

    #[tokio::test]
    async fn ipc_frame_roundtrip_over_duplex() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let msg = AgentToUiMessage::StateSync {
            ui_state: UiSessionState::Active,
            remaining_secs: 600,
            warning_banner: None,
            server_message: None,
            timer_config: TimerConfig::default(),
        };
        write_ipc_frame(&mut a, &msg).await.expect("write");
        let decoded: AgentToUiMessage = read_ipc_frame(&mut b).await.expect("read");
        assert_eq!(msg, decoded);
    }

    #[test]
    fn ws_envelope_roundtrip() {
        let now = datetime!(2026-12-20 12:00:00 UTC);
        let s = encode_ws_envelope("hello".to_owned(), now).expect("encode");
        let env: ProtocolEnvelope<String> = decode_ws_envelope(&s).expect("decode");
        assert_eq!(env.payload, "hello");
    }
}
