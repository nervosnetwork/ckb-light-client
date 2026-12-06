use std::{fmt, result};

use thiserror::Error;

/// Classification of canonical chain / watched index state errors returned by queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalStateErrorKind {
    /// Transient inconsistency (for example, an active background index write or a
    /// chain/index revision change during a query). Repeating the same request after
    /// the write settles should succeed.
    Retry,
    /// Watched coverage for the queried scope is being reindexed in place. Repeating
    /// the request once in-place reindexing finishes should succeed.
    RepairPending,
    /// Watched index coverage is interrupted or unverified and requires repair before
    /// queries can be served.
    RebuildRequired,
}

impl CanonicalStateErrorKind {
    /// Returns the stable machine-readable tag for this canonical-state error kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Retry => "retry",
            Self::RepairPending => "repair_pending",
            Self::RebuildRequired => "rebuild_required",
        }
    }
}

#[derive(Error, Debug)]
pub enum Error {
    #[error("config error: {0}")]
    Config(String),
    // #[error("storage error: {0}")]
    // Storage(String),
    /// Canonical chain or watched index state prevented serving a consistent query result.
    #[error("runtime error: canonical_state:{kind}: {message}", kind = kind.as_str())]
    CanonicalState {
        /// Stable machine-readable classification of the canonical-state failure.
        kind: CanonicalStateErrorKind,
        /// Human-readable detail explaining why the query could not be served.
        message: String,
    },
    #[error("runtime error: {0}")]
    Runtime(String),

    #[cfg(all(not(target_arch = "wasm32"), feature = "rocksdb"))]
    #[error("db error: {0}")]
    Db(#[from] rocksdb::Error),

    #[cfg(all(not(target_arch = "wasm32"), feature = "sqlite"))]
    #[error("db error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[cfg(target_arch = "wasm32")]
    #[error("db error: {0}")]
    Indexdb(String),
}

#[cfg(target_arch = "wasm32")]
impl From<idb::Error> for Error {
    fn from(value: idb::Error) -> Self {
        Error::Indexdb(value.to_string())
    }
}

/// Converts an [`enum@Error`] into a JavaScript string containing its [`fmt::Display`] text.
#[cfg(target_arch = "wasm32")]
impl From<Error> for wasm_bindgen::JsValue {
    fn from(error: Error) -> Self {
        wasm_bindgen::JsValue::from_str(&error.to_string())
    }
}

pub type Result<T> = result::Result<T, Error>;

impl Error {
    pub fn config<T: fmt::Display>(inner: T) -> Self {
        Self::Config(inner.to_string())
    }
    pub fn argument_should_exist(name: &str) -> Self {
        Self::Config(format!("argument {} should exist", name))
    }
    // pub(crate) fn storage<T: fmt::Display>(inner: T) -> Self {
    //     Self::Storage(inner.to_string())
    // }
    pub fn runtime<T: fmt::Display>(inner: T) -> Self {
        Self::Runtime(inner.to_string())
    }
    /// Constructs a retryable canonical-state error for transient write or revision conflicts.
    pub fn canonical_state_retry<T: fmt::Display>(inner: T) -> Self {
        Self::CanonicalState {
            kind: CanonicalStateErrorKind::Retry,
            message: inner.to_string(),
        }
    }
    /// Constructs a canonical-state error indicating in-place coverage repair is in progress.
    pub fn canonical_state_repair_pending<T: fmt::Display>(inner: T) -> Self {
        Self::CanonicalState {
            kind: CanonicalStateErrorKind::RepairPending,
            message: inner.to_string(),
        }
    }
    /// Constructs a canonical-state error indicating unverified state requiring repair.
    pub fn canonical_state_rebuild_required<T: fmt::Display>(inner: T) -> Self {
        Self::CanonicalState {
            kind: CanonicalStateErrorKind::RebuildRequired,
            message: inner.to_string(),
        }
    }
}
