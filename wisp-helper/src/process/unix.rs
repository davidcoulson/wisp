use anyhow::{Context, Result, anyhow};
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;

use super::{BoxedTask, ProcessMode};

/// Runs `task` inside a multi-threaded Tokio runtime and triggers `shutdown` on `SIGTERM` or `SIGINT`
pub fn run<F>(mode: ProcessMode, task: F) -> Result<()>
where
    F: FnOnce(CancellationToken) -> BoxedTask + Send + 'static,
{
    if mode == ProcessMode::Service {
        return Err(anyhow!("--service mode is only supported on Windows"));
    }

    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build()?;
    rt.block_on(async move {
        let mut sigterm = signal(SignalKind::terminate()).context("failed to register SIGTERM handler")?;
        let mut sigint = signal(SignalKind::interrupt()).context("failed to register SIGINT handler")?;
        let shutdown = CancellationToken::new();

        let signal_shutdown = shutdown.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = sigterm.recv() => log::info!("received SIGTERM, shutting down helper server"),
                _ = sigint.recv() => log::info!("received SIGINT, shutting down helper server"),
                _ = signal_shutdown.cancelled() => return,
            }
            signal_shutdown.cancel();
        });

        let result = task(shutdown.clone()).await;
        shutdown.cancel();
        result
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unix_process_rejects_service_mode() {
        let err = run(ProcessMode::Service, |_| Box::pin(async { Ok(()) })).unwrap_err();
        assert!(err.to_string().contains("--service"));
    }
}
