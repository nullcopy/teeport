use crate::{preflight, Error, JsonLimits, PreparedSchema, SchemaLimits};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;
use teeport_helper::{Limits, Runner};

// One slot per daemon process matches the foundation's full 256 MiB reservation.
static ACTIVE: AtomicBool = AtomicBool::new(false);

struct Slot;
impl Slot {
    fn acquire() -> Result<Self, Error> {
        ACTIVE
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map(|_| Self)
            .map_err(|_| Error::Resource)
    }
}
impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

/// Immutable administrator-selected launcher and worker, never request paths.
/// The worker is stateless and cold-started for each compilation/evaluation.
#[derive(Clone)]
pub struct SchemaWorker {
    runner: Arc<Runner>,
}

/// A schema whose cold compilation completed under the resource boundary.
/// This is not an admission, and it cannot release model content or tool calls.
pub struct IsolatedSchema {
    worker: SchemaWorker,
    prepared: PreparedSchema,
    original: Vec<u8>,
    steps: u32,
}

impl SchemaWorker {
    /// Both paths must name reviewed root-owned read-only Nix store artifacts.
    pub fn new(launcher: PathBuf, worker: PathBuf) -> Result<Self, Error> {
        let runner = Runner::for_worker(
            launcher,
            worker,
            Limits {
                request_bytes: 131081,
                reply_bytes: 18,
                time: Duration::from_secs(3),
            },
        )
        .map_err(|_| Error::Worker)?;
        Ok(Self {
            runner: Arc::new(runner),
        })
    }

    pub fn prepare(&self, input: &[u8], limits: SchemaLimits) -> Result<IsolatedSchema, Error> {
        self.prepare_with(input, limits, None)
    }

    pub fn prepare_cancellable(
        &self,
        input: &[u8],
        limits: SchemaLimits,
        cancelled: &AtomicBool,
    ) -> Result<IsolatedSchema, Error> {
        self.prepare_with(input, limits, Some(cancelled))
    }

    fn prepare_with(
        &self,
        input: &[u8],
        limits: SchemaLimits,
        cancelled: Option<&AtomicBool>,
    ) -> Result<IsolatedSchema, Error> {
        let prepared = preflight(input, limits)?;
        let steps = u32::try_from(limits.validation_steps).map_err(|_| Error::Work)?;
        if !self.exchange(input, &[], steps, cancelled)? {
            return Err(Error::Engine);
        }
        Ok(IsolatedSchema {
            worker: self.clone(),
            prepared,
            original: input.to_vec(),
            steps,
        })
    }

    fn exchange(
        &self,
        schema: &[u8],
        argument: &[u8],
        steps: u32,
        cancelled: Option<&AtomicBool>,
    ) -> Result<bool, Error> {
        let _slot = Slot::acquire()?;
        let mut request = Vec::with_capacity(9 + schema.len() + argument.len());
        request.push(1);
        request.extend_from_slice(&steps.to_be_bytes());
        request.extend_from_slice(&(schema.len() as u32).to_be_bytes());
        request.extend_from_slice(schema);
        request.extend_from_slice(argument);
        let reply = match cancelled {
            Some(flag) => self.runner.run_cancellable(&request, flag),
            None => self.runner.run(&request),
        }
        .map_err(|_| Error::Worker)?;
        decode_reply(&reply)
    }
}

impl IsolatedSchema {
    /// Numeric/domain/work checks run before spawning another process. Only the
    /// boolean engine API runs in that process; failed transport never yields a
    /// successful validation verdict.
    pub fn is_valid(&self, input: &[u8], limits: JsonLimits) -> Result<bool, Error> {
        checked_argument(&self.prepared, input, limits, || {
            self.worker
                .exchange(&self.original, input, self.steps, None)
        })
    }

    pub fn is_valid_cancellable(
        &self,
        input: &[u8],
        limits: JsonLimits,
        cancelled: &AtomicBool,
    ) -> Result<bool, Error> {
        checked_argument(&self.prepared, input, limits, || {
            self.worker
                .exchange(&self.original, input, self.steps, Some(cancelled))
        })
    }
}

fn checked_argument(
    schema: &PreparedSchema,
    input: &[u8],
    limits: JsonLimits,
    exchange: impl FnOnce() -> Result<bool, Error>,
) -> Result<bool, Error> {
    schema.check_instance(input, limits)?;
    exchange()
}

fn decode_reply(reply: &[u8]) -> Result<bool, Error> {
    if reply.len() != 18 || reply[0] != 1 || reply[1] > 1 {
        return Err(Error::Worker);
    }
    let allocations = u64::from_be_bytes(reply[2..10].try_into().map_err(|_| Error::Worker)?);
    let cpu_micros = u64::from_be_bytes(reply[10..18].try_into().map_err(|_| Error::Worker)?);
    if allocations == 0 || allocations > 64 * 1024 * 1024 || cpu_micros >= 2_000_000 {
        return Err(Error::Worker);
    }
    Ok(reply[1] == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn numeric_and_work_rejections_never_start_a_worker() {
        let schema = preflight(br#"{"type":"object"}"#, SchemaLimits::default()).unwrap();
        let called = Cell::new(0);
        for input in [
            br#"{"x":1.00000000000000000001}"#.as_slice(),
            b"[]",
            b"{",
            br#"{"a":0,"a":1}"#,
        ] {
            assert!(
                checked_argument(&schema, input, JsonLimits::argument(), || {
                    called.set(called.get() + 1);
                    Ok(true)
                })
                .is_err()
            );
        }
        assert_eq!(called.get(), 0);
        let schema = preflight(
            br#"{"type":"object"}"#,
            SchemaLimits {
                validation_steps: 3,
                ..SchemaLimits::default()
            },
        )
        .unwrap();
        assert_eq!(
            checked_argument(&schema, b"{}", JsonLimits::argument(), || {
                called.set(called.get() + 1);
                Ok(true)
            }),
            Err(Error::Work)
        );
        assert_eq!(called.get(), 0);
    }

    #[test]
    fn strict_reply_version_shape_status_and_resource_counters() {
        let mut reply = [0; 18];
        reply[0] = 1;
        reply[1] = 1;
        reply[2..10].copy_from_slice(&1u64.to_be_bytes());
        assert_eq!(decode_reply(&reply), Ok(true));
        for length in 0..18 {
            assert_eq!(decode_reply(&reply[..length]), Err(Error::Worker));
        }
        for (offset, value) in [(0, 2), (1, 2), (2, 255), (10, 255)] {
            let mut bad = reply;
            bad[offset] = value;
            assert_eq!(decode_reply(&bad), Err(Error::Worker));
        }
        reply[1] = 0;
        assert_eq!(decode_reply(&reply), Ok(false));
        reply[2..10].copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(decode_reply(&reply), Err(Error::Worker));
    }

    #[test]
    fn concurrent_worker_reservations_fail_closed_and_release_the_slot() {
        let slot = Slot::acquire().unwrap();
        assert!(matches!(Slot::acquire(), Err(Error::Resource)));
        drop(slot);
        assert!(Slot::acquire().is_ok());
    }
}
