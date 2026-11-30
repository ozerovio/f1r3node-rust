use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::{fs, io};

use axum::extract::{DefaultBodyLimit, Path as RoutePath, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use deploy_queue::engine::{EngineHandle, EvictionOutcome, OperatorDeploy};
use serde::{Deserialize, Serialize};
use tokio::net::UnixListener;

const MAX_EVICTION_REQUEST_BYTES: usize = 1024;
const DEFAULT_PENDING_PAGE_SIZE: usize = 50;

pub struct SocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl Drop for SocketPath {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path) {
            if metadata.file_type().is_socket()
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

pub fn bind(path: &Path) -> io::Result<(UnixListener, SocketPath)> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir() || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the admin socket directory must be private",
        ));
    }
    let listener = UnixListener::bind(path)?;
    let metadata = fs::symlink_metadata(path)?;
    let socket = SocketPath {
        path: path.to_owned(),
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok((listener, socket))
}

pub fn router(engine: EngineHandle) -> Router {
    Router::new()
        .route("/admin/deploys", get(list))
        .route("/admin/deploys/{id}/evict", post(evict))
        .layer(DefaultBodyLimit::max(MAX_EVICTION_REQUEST_BYTES))
        .with_state(engine)
}

#[derive(Deserialize)]
struct ListQuery {
    limit: Option<usize>,
    after_sequence: Option<u64>,
}

async fn list(
    State(engine): State<EngineHandle>,
    Query(query): Query<ListQuery>,
) -> Result<Json<Vec<OperatorDeploy>>, StatusCode> {
    engine
        .pending_for_operator(
            query.limit.unwrap_or(DEFAULT_PENDING_PAGE_SIZE),
            query.after_sequence,
        )
        .await
        .map(Json)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvictRequest {
    reason: String,
}

#[derive(Serialize)]
struct EvictResponse {
    outcome: EvictionOutcome,
}

async fn evict(
    State(engine): State<EngineHandle>,
    RoutePath(id): RoutePath<String>,
    Json(request): Json<EvictRequest>,
) -> Result<(StatusCode, Json<EvictResponse>), StatusCode> {
    let id = id.strip_prefix("0x").unwrap_or(&id);
    let reason = request.reason.trim();
    if id.is_empty() || id.len() > 256 || reason.is_empty() || reason.len() > 256 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let sig = hex::decode(id).map_err(|_| StatusCode::BAD_REQUEST)?;
    let outcome = engine
        .evict(sig, reason.to_owned())
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let status = match outcome {
        EvictionOutcome::Removed | EvictionOutcome::RetriesStopped => StatusCode::OK,
        EvictionOutcome::AlreadyIncluded | EvictionOutcome::AlreadyDecided => StatusCode::CONFLICT,
        EvictionOutcome::NotFound => StatusCode::NOT_FOUND,
    };
    Ok((status, Json(EvictResponse { outcome })))
}
