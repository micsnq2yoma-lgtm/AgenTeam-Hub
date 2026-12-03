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
    let body = stream::try_unfold((reader, cancel), |(mut reader, cancel)| async move {
        let closed = || io::Error::new(io::ErrorKind::Interrupted, "chunk closed");
        if cancel.is_cancelled() {
            return Err(closed());
        }
        let read = tokio::task::spawn_blocking(move || {
            let mut buffer = vec![0; 64 * 1024];
            let count = reader
                .read(&mut buffer)
                .map_err(|_| io::Error::other("chunk read failed"))?;
            buffer.truncate(count);
            Ok::<_, io::Error>((reader, buffer))
        });
        let (reader, bytes) = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(closed()),
            result = read => result.map_err(|_| io::Error::other("chunk reader unavailable"))??,
        };
        if bytes.is_empty() {
            Ok(None)
        } else {
            Ok(Some((bytes, (reader, cancel))))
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
