//! Process-wide resource bounds, not inference admission or a serving daemon.
//!
//! Reserve before body capture, acquire after bounded body reception, and retain
//! the non-cloneable request permit through the final local response write.
//! Dispatch and release additionally need the policy owner's actual route and
//! lease checks. Resource checks never return an authorization or time proof.
//!
//! ```compile_fail
//! # use teeport_runtime::RequestPermit;
//! fn duplicate(permit: RequestPermit) { let another = permit.clone(); }
//! ```
//! ```compile_fail
//! # use teeport_runtime::ContextId;
//! fn log_id(id: &ContextId) { println!("{id:?}"); }
//! ```
#![forbid(unsafe_code)]

use rand_core::{OsRng, RngCore};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use teeport_foundation::{
    clock::{sample_clock, ClockSample},
    limits::{Limits, MemoryReservation},
};
use tokio::{
    sync::{watch, Notify, OwnedSemaphorePermit, Semaphore, TryAcquireError},
    time::{sleep_until, Instant},
};

#[cfg(test)]
mod tests;

static PROCESS_RUNTIME: AtomicBool = AtomicBool::new(false);

/// Fixed errors only. No caller data, library error, URL or credential is held.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("runtime_configuration_invalid")]
    Configuration,
    #[error("runtime_already_exists")]
    AlreadyRunning,
    #[error("runtime_capacity_exceeded")]
    Capacity,
    #[error("runtime_queue_expired")]
    QueueTimeout,
    #[error("runtime_body_expired")]
    BodyTimeout,
    #[error("runtime_request_expired")]
    Deadline,
    #[error("runtime_phase_expired")]
    PhaseTimeout,
    #[error("runtime_cancelled")]
    Cancelled,
    #[error("runtime_context_invalidated")]
    Invalidated,
    #[error("runtime_stopping")]
    Shutdown,
    #[error("runtime_shutdown_expired")]
    ShutdownTimeout,
    #[error("runtime_time_untrusted")]
    TimeUntrusted,
    #[error("runtime_randomness_unavailable")]
    Randomness,
    #[error("runtime_state_unavailable")]
    State,
}

/// Fresh 32-byte process-local request partition, not a credential fingerprint.
/// No formatting, serialization, public constructor or stable derivation.
#[derive(Clone, Eq, PartialEq, Hash)]
pub struct ContextId([u8; 32]);

/// Phase waits are always capped by the original outer request deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Connect,
    Verification,
    UpstreamHeaders,
    UpstreamIdle,
    Release,
}

struct ProcessSlot;
impl ProcessSlot {
    fn acquire() -> Result<Self, Error> {
        PROCESS_RUNTIME
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| Error::AlreadyRunning)
    }
}
impl Drop for ProcessSlot {
    fn drop(&mut self) {
        PROCESS_RUNTIME.store(false, Ordering::Release);
    }
}

#[derive(Clone, Copy)]
struct State {
    generation: u64,
    stopping: bool,
    shutdown_deadline: Option<Instant>,
}

struct Inner {
    limits: Limits,
    reservation: MemoryReservation,
    capacity: usize,
    intake: Arc<Semaphore>,
    active: Arc<Semaphore>,
    queue: Arc<Semaphore>,
    state: Mutex<State>,
    changed: watch::Sender<State>,
    previous_clock: Mutex<Option<ClockSample>>,
    released: Notify,
    #[cfg(test)]
    clock_source: Option<Arc<dyn Fn() -> Result<ClockSample, Error> + Send + Sync>>,
    _process_slot: ProcessSlot,
}

/// Cloneable handle to the single immutable process-wide resource pool.
/// Construct once at service initialization, never per request.
#[derive(Clone)]
pub struct Runtime {
    inner: Arc<Inner>,
}

struct Context {
    runtime: Runtime,
    id: ContextId,
    generation: u64,
    cancel: watch::Sender<bool>,
}

/// A cancellation-only handle. Cloning it never clones a resource permit.
/// Global invalidation/shutdown also wakes every context waiter.
#[derive(Clone)]
pub struct Cancellation {
    context: Arc<Context>,
}

struct IntakeSlot {
    inner: Arc<Inner>,
    permit: Option<OwnedSemaphorePermit>,
}
impl Drop for IntakeSlot {
    fn drop(&mut self) {
        drop(self.permit.take());
        self.inner.released.notify_waiters();
    }
}

/// Bounded pre-body ownership. The API validates the original HTTP head/auth
/// first, reserves before capturing the body, then calls `acquire` exactly once.
pub struct PendingRequest {
    slot: IntakeSlot,
    context: Arc<Context>,
    body_deadline: Instant,
    received: Option<Instant>,
}

/// Resource ownership only; not a route, policy appraisal or inference permit.
/// Keep alive through buffering, validation and the entire local replay.
pub struct RequestPermit {
    // Active capacity is returned before the intake slot announces drain.
    _active: OwnedSemaphorePermit,
    _slot: IntakeSlot,
    context: Arc<Context>,
    deadline: Instant,
}

impl Runtime {
    /// Rechecks the foundation's finite limits and complete checked reservation,
    /// including explicit runtime headroom, before creating any resource pool.
    pub fn new(
        limits: Limits,
        memory_budget_bytes: u64,
        headroom_bytes: u64,
    ) -> Result<Self, Error> {
        let reservation = limits
            .validate_memory(memory_budget_bytes, headroom_bytes)
            .map_err(|_| Error::Configuration)?;
        let capacity = limits
            .concurrent_requests
            .checked_add(limits.queue_requests)
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n <= Semaphore::MAX_PERMITS)
            .ok_or(Error::Configuration)?;
        let now = Instant::now();
        for millis in [limits.body_ms, limits.request_ms, limits.shutdown_ms] {
            now.checked_add(Duration::from_millis(millis))
                .ok_or(Error::Configuration)?;
        }
        let process_slot = ProcessSlot::acquire()?;
        let state = State {
            generation: 0,
            stopping: false,
            shutdown_deadline: None,
        };
        let (changed, _) = watch::channel(state);
        Ok(Self {
            inner: Arc::new(Inner {
                active: Arc::new(Semaphore::new(limits.concurrent_requests as usize)),
                queue: Arc::new(Semaphore::new(limits.queue_requests as usize)),
                intake: Arc::new(Semaphore::new(capacity)),
                limits,
                reservation,
                capacity,
                state: Mutex::new(state),
                changed,
                previous_clock: Mutex::new(None),
                released: Notify::new(),
                #[cfg(test)]
                clock_source: None,
                _process_slot: process_slot,
            }),
        })
    }

    pub fn limits(&self) -> &Limits {
        &self.inner.limits
    }
    pub fn memory_reservation(&self) -> MemoryReservation {
        self.inner.reservation
    }

    /// Never waits and never allocates request state before the finite intake
    /// slot exists. Full capacity rejects before the caller buffers a body.
    pub fn reserve(&self) -> Result<PendingRequest, Error> {
        let permit = self
            .inner
            .intake
            .clone()
            .try_acquire_owned()
            .map_err(semaphore_error)?;
        let slot = IntakeSlot {
            inner: self.inner.clone(),
            permit: Some(permit),
        };
        let body_deadline = Instant::now()
            .checked_add(Duration::from_millis(self.limits().body_ms))
            .ok_or(Error::Configuration)?;
        let id =
            fresh_context_id(|bytes| OsRng.try_fill_bytes(bytes).map_err(|_| Error::Randomness))?;
        let state = self.state()?;
        if state.stopping {
            return Err(Error::Shutdown);
        }
        let (cancel, _) = watch::channel(false);
        let context = Arc::new(Context {
            runtime: self.clone(),
            id,
            generation: state.generation,
            cancel,
        });
        Ok(PendingRequest {
            slot,
            context,
            body_deadline,
            received: None,
        })
    }

    /// Invalidate resource contexts, for example when the policy owner observes
    /// a generation change. This does not install, authenticate or approve policy.
    /// New requests get fresh contexts; old contexts can never be restored.
    pub fn invalidate(&self) -> Result<(), Error> {
        let mut state = self.inner.state.lock().map_err(|_| Error::State)?;
        if state.stopping {
            return Err(Error::Shutdown);
        }
        match state.generation.checked_add(1) {
            Some(next) => state.generation = next,
            None => {
                self.stop_locked(&mut state);
                return Err(Error::State);
            }
        }
        self.inner.changed.send_replace(*state);
        Ok(())
    }

    /// Idempotently stop new/queued work and signal every in-flight context.
    /// Repeated shutdown/drain calls cannot extend the original shutdown budget.
    pub fn shutdown(&self) -> Result<(), Error> {
        let mut state = self.inner.state.lock().map_err(|_| Error::State)?;
        self.stop_locked(&mut state);
        Ok(())
    }

    fn stop_locked(&self, state: &mut State) {
        if !state.stopping {
            let now = Instant::now();
            state.stopping = true;
            state.shutdown_deadline = Some(
                now.checked_add(Duration::from_millis(self.limits().shutdown_ms))
                    .unwrap_or(now),
            );
            self.inner.changed.send_replace(*state);
            self.inner.intake.close();
            self.inner.active.close();
            self.inner.queue.close();
        }
    }

    /// Wait for resource owners to drop after cancellation, not for inference
    /// to complete. Timeout never pretends that retained resources were freed.
    /// The service owner must enforce process exit if cleanup misses this bound.
    pub async fn drain(&self) -> Result<(), Error> {
        self.shutdown()?;
        let deadline = self.state()?.shutdown_deadline.ok_or(Error::State)?;
        loop {
            let notified = self.inner.released.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if Instant::now() >= deadline {
                return Err(Error::ShutdownTimeout);
            }
            if self.inner.intake.available_permits() == self.inner.capacity {
                return Ok(());
            }
            tokio::select! {
                biased;
                _ = sleep_until(deadline) => return Err(Error::ShutdownTimeout),
                _ = &mut notified => {}
            }
        }
    }

    fn state(&self) -> Result<State, Error> {
        self.inner
            .state
            .lock()
            .map(|s| *s)
            .map_err(|_| Error::State)
    }

    fn sample_time(&self) -> Result<(), Error> {
        // Serialize actual samples, not merely assessment, so concurrent callers
        // cannot reverse the foundation's continuity ordering.
        let mut previous = self.inner.previous_clock.lock().map_err(|_| Error::State)?;
        let current = self.read_clock();
        match current.and_then(|sample| {
            sample
                .assess(previous.as_ref())
                .map_err(|_| Error::TimeUntrusted)?;
            Ok(sample)
        }) {
            Ok(sample) => {
                *previous = Some(sample);
                Ok(())
            }
            Err(_) => {
                *previous = None;
                // A clock fault invalidates every existing resource context.
                // Health recovery requires a fresh baseline and new contexts.
                let _ = self.invalidate();
                Err(Error::TimeUntrusted)
            }
        }
    }

    fn read_clock(&self) -> Result<ClockSample, Error> {
        #[cfg(test)]
        if let Some(source) = &self.inner.clock_source {
            return source();
        }
        sample_clock().map_err(|_| Error::TimeUntrusted)
    }
}

fn semaphore_error(error: TryAcquireError) -> Error {
    match error {
        TryAcquireError::Closed => Error::Shutdown,
        TryAcquireError::NoPermits => Error::Capacity,
    }
}

fn fresh_context_id(
    random: impl FnOnce(&mut [u8]) -> Result<(), Error>,
) -> Result<ContextId, Error> {
    let mut bytes = [0; 32];
    random(&mut bytes)?;
    Ok(ContextId(bytes))
}

impl Context {
    fn state_error(&self) -> Result<(), Error> {
        let state = self.runtime.state()?;
        if state.stopping {
            return Err(Error::Shutdown);
        }
        if state.generation != self.generation {
            return Err(Error::Invalidated);
        }
        if *self.cancel.borrow() {
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    fn check(&self, deadline: Instant, expired: Error) -> Result<(), Error> {
        self.state_error()?;
        if Instant::now() >= deadline {
            self.cancel.send_replace(true);
            return Err(expired);
        }
        self.runtime.sample_time()?;
        self.state_error()?;
        if Instant::now() >= deadline {
            self.cancel.send_replace(true);
            return Err(expired);
        }
        Ok(())
    }

    async fn stopped(&self, deadline: Instant, expired: Error) -> Error {
        let mut global = self.runtime.inner.changed.subscribe();
        let mut cancel = self.cancel.subscribe();
        loop {
            // Register before checking current state: a concurrent send between
            // the check and select remains visible to changed().
            let state = *global.borrow_and_update();
            let cancelled = *cancel.borrow_and_update();
            if state.stopping {
                return Error::Shutdown;
            }
            if state.generation != self.generation {
                return Error::Invalidated;
            }
            if cancelled {
                return Error::Cancelled;
            }
            if Instant::now() >= deadline {
                self.cancel.send_replace(true);
                return expired;
            }
            tokio::select! {
                biased;
                _ = global.changed() => {}
                _ = cancel.changed() => {}
                _ = sleep_until(deadline) => {
                    self.cancel.send_replace(true);
                    return expired;
                }
            }
        }
    }

    async fn run<F: Future>(
        &self,
        deadline: Instant,
        expired: Error,
        operation: F,
    ) -> Result<F::Output, Error> {
        self.check(deadline, expired)?;
        let value = tokio::select! {
            biased;
            error = self.stopped(deadline, expired) => return Err(error),
            result = operation => result,
        };
        self.check(deadline, expired)?;
        Ok(value)
    }
}

impl Cancellation {
    pub fn cancel(&self) {
        self.context.cancel.send_replace(true);
    }
    pub fn context_id(&self) -> &ContextId {
        &self.context.id
    }
}

impl PendingRequest {
    pub fn cancellation(&self) -> Cancellation {
        Cancellation {
            context: self.context.clone(),
        }
    }
    pub fn context_id(&self) -> &ContextId {
        &self.context.id
    }
    pub fn body_deadline(&self) -> Instant {
        self.body_deadline
    }

    /// Run once under body-time/cancellation bounds; drop the owned operation
    /// future on failure. The caller owns bounded body parsing and transport.
    pub async fn during_body<F: Future>(&self, operation: F) -> Result<F::Output, Error> {
        self.context.state_error()?;
        if Instant::now() >= self.body_deadline {
            return Err(Error::BodyTimeout);
        }
        let value = tokio::select! {
            biased;
            error = self.context.stopped(self.body_deadline, Error::BodyTimeout) => return Err(error),
            result = operation => result,
        };
        self.context.state_error()?;
        if Instant::now() >= self.body_deadline {
            return Err(Error::BodyTimeout);
        }
        Ok(value)
    }

    /// Start the immutable outer deadline immediately after bounded reception,
    /// before JSON/codec/model validation. This cannot extend a previous marker.
    pub fn body_received(mut self) -> Result<Self, Error> {
        self.context.state_error()?;
        let now = Instant::now();
        if self.received.is_some() || now >= self.body_deadline {
            return Err(Error::BodyTimeout);
        }
        self.received = Some(now);
        Ok(self)
    }

    /// Call immediately after complete body reception. Queue time consumes this
    /// single outer request budget; no method resets it for later operations.
    pub async fn acquire(self) -> Result<RequestPermit, Error> {
        let queue_start = Instant::now();
        let start = self.received.unwrap_or(queue_start);
        let deadline = start
            .checked_add(Duration::from_millis(
                self.context.runtime.limits().request_ms,
            ))
            .ok_or(Error::Configuration)?;
        if self.received.is_none() {
            self.context.check(self.body_deadline, Error::BodyTimeout)?;
        } else {
            self.context.check(deadline, Error::Deadline)?;
        }
        let runtime = &self.context.runtime;
        let active = match runtime.inner.active.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(TryAcquireError::Closed) => return Err(Error::Shutdown),
            Err(TryAcquireError::NoPermits) => {
                // Zero queue capacity means immediate rejection: no optimistic
                // wait and no inference/body reexecution.
                let queue = runtime
                    .inner
                    .queue
                    .clone()
                    .try_acquire_owned()
                    .map_err(semaphore_error)?;
                let queue_deadline = queue_start
                    .checked_add(Duration::from_millis(runtime.limits().queue_ms))
                    .ok_or(Error::Configuration)?
                    .min(deadline);
                let expired = if queue_deadline == deadline {
                    Error::Deadline
                } else {
                    Error::QueueTimeout
                };
                let permit = tokio::select! {
                    biased;
                    error = self.context.stopped(queue_deadline, expired) => return Err(error),
                    permit = runtime.inner.active.clone().acquire_owned() => permit.map_err(|_| Error::Shutdown)?,
                };
                self.context.check(queue_deadline, expired)?;
                drop(queue);
                permit
            }
        };
        self.context.check(deadline, Error::Deadline)?;
        Ok(RequestPermit {
            _active: active,
            _slot: self.slot,
            context: self.context,
            deadline,
        })
    }
}

impl RequestPermit {
    /// Blocking helpers retain the actual resource owner until cleanup finishes,
    /// even if the awaiting caller disconnects. The operation must honor the
    /// request-local cancellation flag and its own finite helper limits.
    pub async fn blocking<T, F>(self, operation: F) -> Result<(Self, T), Error>
    where
        T: Send + 'static,
        F: FnOnce(&Self, &AtomicBool) -> T + Send + 'static,
    {
        struct CancelOnDrop(Arc<AtomicBool>);
        impl Drop for CancelOnDrop {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        self.check()?;
        let flag = Arc::new(AtomicBool::new(false));
        let guard = CancelOnDrop(flag.clone());
        let context = self.context.clone();
        let deadline = self.deadline;
        let mut job = tokio::task::spawn_blocking(move || {
            let result = operation(&self, &flag);
            (self, result)
        });
        let result = tokio::select! {
            biased;
            error = context.stopped(deadline, Error::Deadline) => {
                drop(guard);
                // No detached resource owner can admit/release after cancellation.
                let _ = job.await;
                return Err(error);
            }
            result = &mut job => result.map_err(|_| Error::State)?,
        };
        drop(guard);
        result.0.check()?;
        Ok(result)
    }
    pub fn context_id(&self) -> &ContextId {
        &self.context.id
    }
    pub fn cancellation(&self) -> Cancellation {
        Cancellation {
            context: self.context.clone(),
        }
    }
    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Fresh host sampling and resource-context checks, not route authorization.
    /// Call at actual dispatch and release boundaries alongside policy/lease
    /// checks. A successful return is not a reusable health/validity proof.
    pub fn check(&self) -> Result<(), Error> {
        self.context.check(self.deadline, Error::Deadline)
    }

    pub async fn cancelled(&self) -> Error {
        self.context.stopped(self.deadline, Error::Deadline).await
    }

    /// Run the supplied operation once. No task is spawned, and a
    /// cancellation/expiry drops the operation future, never retries it.
    pub async fn run<F: Future>(&self, operation: F) -> Result<F::Output, Error> {
        self.context
            .run(self.deadline, Error::Deadline, operation)
            .await
    }

    pub fn phase_deadline(&self, phase: Phase) -> Result<Instant, Error> {
        let limits = self.context.runtime.limits();
        let millis = match phase {
            Phase::Connect => limits.connect_ms,
            Phase::Verification => limits.verification_ms,
            Phase::UpstreamHeaders => limits.upstream_header_ms,
            Phase::UpstreamIdle => limits.upstream_idle_ms,
            Phase::Release => limits.release_ms,
        };
        Instant::now()
            .checked_add(Duration::from_millis(millis))
            .map(|deadline| deadline.min(self.deadline))
            .ok_or(Error::Configuration)
    }

    /// Enclose the whole phase, including any independently permitted auxiliary
    /// attempts, in one call. Do not restart a phase budget for each attempt.
    pub async fn run_phase<F: Future>(
        &self,
        phase: Phase,
        operation: F,
    ) -> Result<F::Output, Error> {
        let deadline = self.phase_deadline(phase)?;
        let expired = if deadline == self.deadline {
            Error::Deadline
        } else {
            Error::PhaseTimeout
        };
        self.context.run(deadline, expired, operation).await
    }

    /// Consume the permit only when the entire replay operation ends or is
    /// cancelled. This never accepts provisional model output or authorizes it.
    pub async fn replay<F: Future>(self, operation: F) -> Result<F::Output, Error> {
        self.run_phase(Phase::Release, operation).await
    }
}
