//! ADB packets over a Unix-domain stream socket (AOSP `adb connect localfilesystem:<path>`),
//! bridged into the in-process [`PacketReader::Channel`] / [`PacketWriter::Channel`] variants.

use adb_proto::{HEADER_SIZE, MAX_PAYLOAD_LIMIT, Packet, PacketHeader};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::{PacketReader, PacketWriter};

/// Connect to `path` and return a packet reader/writer pair.
pub async fn connect_unix(path: &str) -> std::io::Result<(PacketReader, PacketWriter)> {
    Ok(from_unix_stream(UnixStream::connect(path).await?))
}

/// Wrap a connected Unix stream; two background tasks shuttle framed packets.
pub fn from_unix_stream(stream: UnixStream) -> (PacketReader, PacketWriter) {
    let (mut rd, mut wr) = stream.into_split();
    let (in_tx, in_rx) = tokio::sync::mpsc::channel::<Packet>(64);
    let (out_tx, mut out_rx) = tokio::sync::mpsc::channel::<Packet>(64);
    tokio::spawn(async move {
        loop {
            let mut hdr = [0u8; HEADER_SIZE];
            if rd.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let Ok(header) = PacketHeader::decode(&hdr) else {
                break;
            };
            let len = header.data_length as usize;
            if len > MAX_PAYLOAD_LIMIT {
                break;
            }
            let mut payload = vec![0u8; len];
            if rd.read_exact(&mut payload).await.is_err() {
                break;
            }
            let pkt = Packet {
                header,
                payload: payload.into(),
            };
            if in_tx.send(pkt).await.is_err() {
                break;
            }
        }
    });
    tokio::spawn(async move {
        while let Some(pkt) = out_rx.recv().await {
            if wr.write_all(&pkt.header.encode()).await.is_err()
                || wr.write_all(&pkt.payload).await.is_err()
            {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });
    (PacketReader::Channel(in_rx), PacketWriter::Channel(out_tx))
}
