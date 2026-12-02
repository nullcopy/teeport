//! Reservations cover queued and executing NSS work, even after cancellation.
use crate::Error;
use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
};
use tokio::sync::Semaphore;

const MAX_LOOKUPS: usize = 4;
static SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();

pub(crate) async fn lookup<F>(operation: F) -> Result<Vec<SocketAddr>, Error>
where
    F: FnOnce() -> Result<Vec<SocketAddr>, Error> + Send + 'static,
{
    let permit = SLOTS
        .get_or_init(|| Arc::new(Semaphore::new(MAX_LOOKUPS)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| Error::ResourceLimit)?;
    tokio::task::spawn_blocking(move || {
        // The closure, not its awaiting future or acquisition context, owns this
        // permit. Dropping the JoinHandle cannot replenish the NSS allowance.
        let _permit = permit;
        operation()
    })
    .await
    .map_err(|_| Error::Unavailable)?
}
