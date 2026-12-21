use crate::http::{AppState, Authed};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode as S},
    response::{IntoResponse, Response},
};
use image::{ImageFormat, ImageReader};
use sqlx::Row;
use std::io::Cursor;
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct Meta {
    pub icon_mode: String,
    pub icon_preset: Option<String>,
    pub icon_sha256: Option<String>,
    pub icon_content_type: Option<String>,
}
impl Default for Meta {
    fn default() -> Self {
        Self {
            icon_mode: "none".into(),
            icon_preset: None,
            icon_sha256: None,
            icon_content_type: None,
        }
    }
}
impl Meta {
    pub fn row(r: &sqlx::postgres::PgRow) -> sqlx::Result<Self> {
        Ok(Self {
            icon_mode: r.try_get("icon_mode")?,
            icon_preset: r.try_get("icon_preset")?,
            icon_sha256: r.try_get("icon_sha256")?,
            icon_content_type: r.try_get("icon_content_type")?,
        })
    }
}
pub async fn member(
    State(st): State<AppState>,
    Authed(ctx): Authed,
    Path(team): Path<Uuid>,
    h: HeaderMap,
) -> Result<Response, S> {
    let asset = st
        .svc
        .store()
        .team_icon(team, ctx.user_id)
        .await
        .map_err(|_| S::SERVICE_UNAVAILABLE)?
        .ok_or(S::NOT_FOUND)?;
    Ok(response(asset, &h))
}
pub fn response((hash, mime, data): (String, String, Vec<u8>), h: &HeaderMap) -> Response {
    let tag = format!("\"{hash}\"");
    let same = h
        .get("if-none-match")
        .is_some_and(|v| v.as_bytes() == tag.as_bytes());
    let (status, bytes) = if same {
        (S::NOT_MODIFIED, vec![])
    } else {
        (S::OK, data)
    };
    (
        status,
        [
            ("etag", tag.as_str()),
            ("content-type", mime.as_str()),
            ("cache-control", "private, max-age=86400"),
            ("x-content-type-options", "nosniff"),
        ],
        bytes,
    )
        .into_response()
}
pub fn normalize(data: &[u8]) -> Result<Vec<u8>, S> {
    let fmt = image::guess_format(data).map_err(|_| S::UNSUPPORTED_MEDIA_TYPE)?;
    if !matches!(
        fmt,
        ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP
    ) {
        return Err(S::UNSUPPORTED_MEDIA_TYPE);
    }
    let mut reader = ImageReader::with_format(Cursor::new(data), fmt);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(2048);
    limits.max_image_height = Some(2048);
    limits.max_alloc = Some(64 << 20);
    reader.limits(limits);
    let img = reader.decode().map_err(|e| match e {
        image::ImageError::Limits(_) => S::PAYLOAD_TOO_LARGE,
        _ => S::BAD_REQUEST,
    })?;
    for size in [256, 192, 128, 96] {
        let mut out = Cursor::new(Vec::new());
        img.thumbnail(size, size)
            .to_rgba8()
            .write_to(&mut out, ImageFormat::Png)
            .map_err(|_| S::BAD_REQUEST)?;
        if out.get_ref().len() <= 65536 {
            return Ok(out.into_inner());
        }
    }
    Err(S::PAYLOAD_TOO_LARGE)
}
