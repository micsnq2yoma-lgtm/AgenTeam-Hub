use super::media::ChunkReader;
use axum::{
    body::Body,
    http::header,
    response::{IntoResponse, Response},
};
use futures_util::stream;
use std::io::{self, Read};
use tokio_util::sync::CancellationToken;

/// Stream the already claimed chunk with one bounded read per body poll.
/// Dropping the response releases the reader lease after any in-flight read.
pub fn chunk_response(reader: ChunkReader, cancel: CancellationToken) -> Response {
    // The reader must be revocable even when a slow client stops polling.
    // Each demand has exactly one reply, so no read-ahead can accumulate.
    type Reply = tokio::sync::oneshot::Sender<io::Result<Vec<u8>>>;
    let (demand, mut requests) = tokio::sync::mpsc::channel::<Reply>(1);
    let stop = cancel.clone();
    tokio::spawn(async move {
        let mut reader = reader;
        loop {
            let reply = tokio::select! {
                biased;
                _ = stop.cancelled() => break,
                next = requests.recv() => match next { Some(reply) => reply, None => break },
            };
            let read = tokio::task::spawn_blocking(move || {
                let mut bytes = vec![0; 64 * 1024];
                let result = reader
                    .read(&mut bytes)
                    .map(|n| {
                        bytes.truncate(n);
                        bytes
                    })
                    .map_err(|_| io::Error::other("chunk read failed"));
                (reader, result)
            })
            .await;
            let Ok((returned, result)) = read else { break };
            if !matches!(&result, Ok(bytes) if !bytes.is_empty()) {
                drop(returned);
                let _ = reply.send(result);
                break;
            }
            reader = returned;
            if reply.send(result).is_err() {
                break;
            }
        }
    });
    let body = stream::try_unfold((demand, cancel), |(demand, cancel)| async move {
        let closed = || io::Error::new(io::ErrorKind::Interrupted, "chunk closed");
        let (reply, incoming) = tokio::sync::oneshot::channel();
        let bytes = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(closed()),
            result = async {
                demand.send(reply).await.map_err(|_| closed())?;
                incoming.await.map_err(|_| closed())?
            } => result?,
        };
        if bytes.is_empty() {
            Ok(None)
        } else {
            Ok(Some((bytes, (demand, cancel))))
        }
    });
    (
        [
            (header::CONTENT_TYPE, "audio/wav"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Body::from_stream(body),
    )
        .into_response()
}
