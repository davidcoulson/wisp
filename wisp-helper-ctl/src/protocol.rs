use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::{InternalHost, SessionNotice, SessionSpec, SessionStatus, WstunnelSpec};

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum ControlCmd {
    Start(Box<SessionSpec>),
    Stop(String),
    StopAll,
    QueryStatus,
    QueryVersion,
    DrainNotices,
    DetectInternal(Vec<InternalHost>),
    TestWstunnel(Box<WstunnelSpec>),
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum ControlResponse {
    Ok,
    Err(String),
    Status(Vec<SessionStatus>),
    Version(String),
    Notices(Vec<SessionNotice>),
    Internal(bool),
    /// Milliseconds a test took
    Millis(u64),
}

impl ControlResponse {
    pub(crate) fn into_ack(self) -> Result<()> {
        match self {
            Self::Ok => Ok(()),
            Self::Err(msg) => Err(anyhow!("{msg}")),
            other => Err(anyhow!("unexpected control response: {other:?}")),
        }
    }

    pub(crate) fn into_sessions(self) -> Vec<SessionStatus> {
        match self {
            Self::Status(sessions) => sessions,
            _ => Vec::new(),
        }
    }

    pub(crate) fn into_version(self) -> Option<String> {
        match self {
            Self::Version(ver) => Some(ver),
            _ => None,
        }
    }

    pub(crate) fn into_notices(self) -> Vec<SessionNotice> {
        match self {
            Self::Notices(notices) => notices,
            _ => Vec::new(),
        }
    }

    pub(crate) fn into_millis(self) -> Result<u64> {
        match self {
            Self::Millis(millis) => Ok(millis),
            Self::Err(msg) => Err(anyhow!("{msg}")),
            other => Err(anyhow!("unexpected control response: {other:?}")),
        }
    }

    pub(crate) fn into_internal(self) -> bool {
        matches!(self, Self::Internal(true))
    }
}
