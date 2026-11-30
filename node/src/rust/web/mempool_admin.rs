use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Json, Router};
use block_storage::rust::deploy::key_value_deploy_storage::MempoolEviction;
use serde::{Deserialize, Serialize};
use tokio::net::UnixListener;

use crate::rust::api::admin_web_api::AdminWebApi;

pub(crate) const SOCKET_ENV: &str = "F1R3FLY_MEMPOOL_ADMIN_SOCKET";
const MAX_REQUEST_BYTES: usize = 1024;
const MAX_REASON_BYTES: usize = 256;
const MAX_SIGNATURE_HEX_BYTES: usize = 256;

struct SocketPath {
    path: PathBuf,
    identity: (u64, u64),
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|meta| {
            meta.file_type().is_socket() && (meta.dev(), meta.ino()) == self.identity
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) async fn serve(
    path: PathBuf,
    api: Arc<dyn AdminWebApi + Send + Sync>,
) -> eyre::Result<()> {
    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Err(eyre::eyre!(
            "The mempool operator socket requires a private parent directory"
        ));
    };
    let metadata = fs::symlink_metadata(parent)?;
    if !path.is_absolute() || !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(eyre::eyre!(
            "The mempool operator socket requires an absolute path in a private directory"
        ));
    }
    let listener = UnixListener::bind(&path)?;
    let metadata = fs::symlink_metadata(&path)?;
    let socket = SocketPath {
        path,
        identity: (metadata.dev(), metadata.ino()),
    };
    fs::set_permissions(&socket.path, fs::Permissions::from_mode(0o600))?;
    axum::serve(listener, router(api)).await?;
    Ok(())
}

fn router(api: Arc<dyn AdminWebApi + Send + Sync>) -> Router {
    Router::new()
        .route("/admin/deploys/{id}/evict", post(evict))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(api)
}

#[cfg(test)]
mod tests;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvictRequest {
    reason: String,
}

#[derive(Serialize)]
struct EvictResponse {
    outcome: MempoolEviction,
    may_already_be_in_flight: bool,
}

async fn evict(
    State(api): State<Arc<dyn AdminWebApi + Send + Sync>>,
    Path(id): Path<String>,
    Json(request): Json<EvictRequest>,
) -> Result<(StatusCode, Json<EvictResponse>), StatusCode> {
    let id = id.strip_prefix("0x").unwrap_or(&id);
    let reason = request.reason.trim();
    if id.is_empty()
        || id.len() > MAX_SIGNATURE_HEX_BYTES
        || reason.is_empty()
        || reason.len() > MAX_REASON_BYTES
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let sig = hex::decode(id).map_err(|_| StatusCode::BAD_REQUEST)?;
    let outcome = api
        .evict_pending_deploy(sig)
        .await
        .map_err(|error| {
            tracing::error!(%error, "Mempool eviction failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let status = match outcome {
        MempoolEviction::Removed | MempoolEviction::AlreadyEvicted => StatusCode::OK,
        MempoolEviction::AlreadyIncluded => StatusCode::CONFLICT,
        MempoolEviction::NotFound => StatusCode::NOT_FOUND,
    };
    let may_already_be_in_flight = matches!(
        outcome,
        MempoolEviction::Removed | MempoolEviction::AlreadyEvicted
    );
    tracing::info!(deploy_id = %id, ?outcome, ?reason, "Operator requested mempool eviction");
    Ok((
        status,
        Json(EvictResponse {
            outcome,
            may_already_be_in_flight,
        }),
    ))
}
