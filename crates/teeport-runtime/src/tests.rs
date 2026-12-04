use super::*;
use std::{
    collections::HashSet,
    sync::atomic::{AtomicU64, AtomicUsize},
};
use teeport_foundation::clock::{ElapsedWindow, KernelClockStatus};
use tokio::time::advance;

// Every test uses the real process-wide singleton and permit implementation.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const MEMORY: u64 = 16 * 1024 * 1024 * 1024;
const HEADROOM: u64 = 512 * 1024 * 1024;

#[tokio::test(start_paused = true)]
async fn received_body_starts_outer_deadline_before_validation_without_rechecking_body_timeout() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let pending = runtime.reserve().unwrap();
    let received = Instant::now();
    let pending = pending.body_received().unwrap();
    advance(Duration::from_secs(16)).await;
    let held = pending.acquire().await.unwrap();
    assert_eq!(
        held.deadline(),
        received + Duration::from_millis(runtime.limits().request_ms)
    );
    drop(held);
    runtime.shutdown().unwrap();
    runtime.drain().await.unwrap();
}

#[tokio::test]
async fn bounded_reception_does_not_authorize_or_require_a_healthy_clock() {
    let _serial = SERIAL.lock().await;
    let mut runtime = Runtime::new(single(0), MEMORY, HEADROOM).unwrap();
    Arc::get_mut(&mut runtime.inner).unwrap().clock_source =
        Some(Arc::new(|| Err(Error::TimeUntrusted)));
    let pending = runtime.reserve().unwrap();
    pending.during_body(async {}).await.unwrap();
    let pending = pending.body_received().unwrap();
    assert_eq!(pending.acquire().await.err(), Some(Error::TimeUntrusted));
    runtime.shutdown().unwrap();
    runtime.drain().await.unwrap();
}

fn sample(tick: u64) -> ClockSample {
    let elapsed = Duration::from_secs(1000) + Duration::from_millis(tick);
    let utc = Duration::from_secs(2_000_000_000) + Duration::from_millis(tick);
    ClockSample {
        utc_before: utc,
        utc,
        elapsed: ElapsedWindow {
            monotonic_before: elapsed,
            monotonic_after: elapsed,
            boottime_before: elapsed + Duration::from_secs(10),
            boottime_after: elapsed + Duration::from_secs(10),
        },
        kernel: KernelClockStatus {
            state: 0,
            flags: 0,
            maxerror_micros: 1000,
        },
    }
}

fn runtime(limits: Limits) -> Runtime {
    let mut runtime = Runtime::new(limits, MEMORY, HEADROOM).unwrap();
    let ticks = AtomicU64::new(0);
    Arc::get_mut(&mut runtime.inner).unwrap().clock_source = Some(Arc::new(move || {
        Ok(sample(ticks.fetch_add(1, Ordering::Relaxed)))
    }));
    runtime
}

fn single(queue: u64) -> Limits {
    Limits {
        concurrent_requests: 1,
        queue_requests: queue,
        ..Limits::default()
    }
}

async fn permit(runtime: &Runtime) -> RequestPermit {
    runtime.reserve().unwrap().acquire().await.unwrap()
}

async fn until_queued(runtime: &Runtime, remaining: usize) {
    for _ in 0..1000 {
        if runtime.inner.queue.available_permits() == remaining {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("queue not reached");
}

async fn acquire_registered(
    pending: PendingRequest,
    registered: tokio::sync::oneshot::Sender<Instant>,
) -> Result<RequestPermit, Error> {
    let mut acquire = std::pin::pin!(pending.acquire());
    let mut registered = Some(registered);
    std::future::poll_fn(|cx| {
        let result = acquire.as_mut().poll(cx);
        // acquire owns the real queue permit before its first Pending return.
        if result.is_pending() {
            if let Some(registered) = registered.take() {
                registered.send(Instant::now()).unwrap();
            }
        }
        result
    })
    .await
}

fn four_thread_executor() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
}

#[tokio::test(start_paused = true)]
async fn configuration_checks_memory_relationships_and_process_singleton() {
    let _serial = SERIAL.lock().await;
    assert_eq!(
        Runtime::new(Limits::default(), 1, 1).err(),
        Some(Error::Configuration)
    );
    let invalid = Limits {
        concurrent_requests: 0,
        ..Limits::default()
    };
    assert_eq!(
        Runtime::new(invalid, MEMORY, HEADROOM).err(),
        Some(Error::Configuration)
    );
    let invalid = Limits {
        queue_ms: 180001,
        ..Limits::default()
    };
    assert_eq!(
        Runtime::new(invalid, MEMORY, HEADROOM).err(),
        Some(Error::Configuration)
    );
    let runtime = runtime(single(0));
    assert_eq!(
        runtime.memory_reservation(),
        runtime.limits().memory_reservation().unwrap()
    );
    assert_eq!(
        Runtime::new(Limits::default(), MEMORY, HEADROOM).err(),
        Some(Error::AlreadyRunning)
    );
    drop(runtime);
    assert!(Runtime::new(Limits::default(), MEMORY, HEADROOM).is_ok());
}

#[tokio::test(start_paused = true)]
async fn body_capture_is_bounded_before_any_active_or_queue_wait() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(2));
    let a = runtime.reserve().unwrap();
    let b = runtime.reserve().unwrap();
    let c = runtime.reserve().unwrap();
    assert_eq!(runtime.reserve().err(), Some(Error::Capacity));
    assert_eq!(runtime.inner.active.available_permits(), 1);
    assert_eq!(runtime.inner.queue.available_permits(), 2);
    drop(b);
    let replacement = runtime.reserve().unwrap();
    assert!(a.context_id() != replacement.context_id());
    drop((a, c, replacement));
    assert_eq!(runtime.inner.intake.available_permits(), 3);
}

#[tokio::test(start_paused = true)]
async fn zero_queue_rejects_busy_without_waiting_or_optimistic_reservation() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    let before = Instant::now();
    assert_eq!(runtime.reserve().err(), Some(Error::Capacity));
    assert_eq!(before, Instant::now());
    assert_eq!(runtime.inner.queue.available_permits(), 0);
    drop(held);
    assert!(runtime.reserve().is_ok());
}

#[tokio::test(start_paused = true)]
async fn queue_capacity_is_finite_and_active_release_wakes_waiter() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(1));
    let held = permit(&runtime).await;
    let pending = runtime.reserve().unwrap();
    let waiter = tokio::spawn(pending.acquire());
    until_queued(&runtime, 0).await;
    assert_eq!(runtime.reserve().err(), Some(Error::Capacity));
    assert!(!waiter.is_finished());
    drop(held);
    let acquired = waiter.await.unwrap().unwrap();
    assert_eq!(runtime.inner.active.available_permits(), 0);
    assert_eq!(runtime.inner.queue.available_permits(), 1);
    drop(acquired);
    assert_eq!(runtime.inner.intake.available_permits(), 2);
}

#[tokio::test(start_paused = true)]
async fn queue_timeout_releases_both_reservations_without_dispatch() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(1));
    let held = permit(&runtime).await;
    let pending = runtime.reserve().unwrap();
    let waiter = tokio::spawn(pending.acquire());
    until_queued(&runtime, 0).await;
    advance(Duration::from_millis(runtime.limits().queue_ms)).await;
    assert_eq!(waiter.await.unwrap().err(), Some(Error::QueueTimeout));
    assert_eq!(runtime.inner.queue.available_permits(), 1);
    assert_eq!(runtime.inner.intake.available_permits(), 1);
    held.check().unwrap();
}

#[tokio::test(start_paused = true)]
async fn request_deadline_beats_equal_queue_deadline() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(Limits {
        queue_ms: 180000,
        ..single(1)
    });
    let held = permit(&runtime).await;
    let waiter = tokio::spawn(runtime.reserve().unwrap().acquire());
    until_queued(&runtime, 0).await;
    advance(Duration::from_secs(180)).await;
    assert_eq!(waiter.await.unwrap().err(), Some(Error::Deadline));
    assert_eq!(held.check(), Err(Error::Deadline));
}

#[tokio::test(start_paused = true)]
async fn cancelling_sixty_four_queued_requests_returns_all_capacity() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(64));
    let held = permit(&runtime).await;
    let mut waiters = Vec::new();
    let mut cancellations = Vec::new();
    for _ in 0..64 {
        let pending = runtime.reserve().unwrap();
        cancellations.push(pending.cancellation());
        waiters.push(tokio::spawn(pending.acquire()));
    }
    until_queued(&runtime, 0).await;
    assert_eq!(runtime.reserve().err(), Some(Error::Capacity));
    for cancellation in &cancellations {
        cancellation.cancel();
    }
    for waiter in waiters {
        assert_eq!(waiter.await.unwrap().err(), Some(Error::Cancelled));
    }
    assert_eq!(runtime.inner.queue.available_permits(), 64);
    assert_eq!(runtime.inner.intake.available_permits(), 64);
    drop(held);
    assert_eq!(runtime.inner.intake.available_permits(), 65);
}

#[tokio::test(start_paused = true)]
async fn dropping_a_queued_acquire_future_cleans_up_immediately() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(1));
    let _held = permit(&runtime).await;
    let waiter = tokio::spawn(runtime.reserve().unwrap().acquire());
    until_queued(&runtime, 0).await;
    waiter.abort();
    assert!(waiter.await.err().unwrap().is_cancelled());
    assert_eq!(runtime.inner.queue.available_permits(), 1);
    assert_eq!(runtime.inner.intake.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn body_deadline_is_distinct_and_does_not_start_the_outer_budget_early() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let pending = runtime.reserve().unwrap();
    advance(Duration::from_secs(14)).await;
    let held = pending.acquire().await.unwrap();
    assert_eq!(
        held.deadline().duration_since(Instant::now()),
        Duration::from_secs(180)
    );
    held.check().unwrap();
    drop(held);
    let pending = runtime.reserve().unwrap();
    advance(Duration::from_secs(15)).await;
    assert_eq!(pending.acquire().await.err(), Some(Error::BodyTimeout));
    assert_eq!(runtime.inner.intake.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn body_cancellation_drops_owned_operation_and_returns_resources_on_drop() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let pending = runtime.reserve().unwrap();
    let cancellation = pending.cancellation();
    cancellation.cancel();
    let polled = AtomicUsize::new(0);
    assert_eq!(
        pending
            .during_body(async {
                polled.fetch_add(1, Ordering::Relaxed);
            })
            .await,
        Err(Error::Cancelled)
    );
    assert_eq!(polled.load(Ordering::Relaxed), 0);
    assert_eq!(pending.acquire().await.err(), Some(Error::Cancelled));
    assert_eq!(runtime.inner.intake.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn body_timeout_and_timed_operation_drop_are_enforced() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let pending = runtime.reserve().unwrap();
    let result = pending.during_body(std::future::pending::<()>()).await;
    assert_eq!(result, Err(Error::BodyTimeout));
    assert_eq!(pending.acquire().await.err(), Some(Error::Cancelled));
    assert_eq!(runtime.inner.intake.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn generation_completion_keeps_slot_until_entire_replay_returns() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    assert_eq!(held.run(async { 7 }).await, Ok(7));
    assert_eq!(runtime.reserve().err(), Some(Error::Capacity));
    let (finish, done) = tokio::sync::oneshot::channel::<()>();
    let replay = tokio::spawn(held.replay(async {
        let _ = done.await;
    }));
    tokio::task::yield_now().await;
    assert_eq!(runtime.reserve().err(), Some(Error::Capacity));
    finish.send(()).unwrap();
    replay.await.unwrap().unwrap();
    assert!(runtime.reserve().is_ok());
}

#[tokio::test(start_paused = true)]
async fn cancellation_suppresses_release_and_drops_operation_without_retry() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    let cancellation = held.cancellation();
    let started = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicUsize::new(0));
    struct DropCounter(Arc<AtomicUsize>);
    impl Drop for DropCounter {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    let counter = DropCounter(dropped.clone());
    let count = started.clone();
    let running = tokio::spawn(async move {
        held.replay(async move {
            let _counter = counter;
            count.fetch_add(1, Ordering::Relaxed);
            std::future::pending::<()>().await;
        })
        .await
    });
    tokio::task::yield_now().await;
    cancellation.cancel();
    assert_eq!(running.await.unwrap(), Err(Error::Cancelled));
    assert_eq!(started.load(Ordering::Relaxed), 1);
    assert_eq!(dropped.load(Ordering::Relaxed), 1);
    assert!(runtime.reserve().is_ok());
}

#[tokio::test(start_paused = true)]
async fn cancellation_after_operation_completion_still_rejects_result() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    let cancellation = held.cancellation();
    assert_eq!(
        held.run(async {
            cancellation.cancel();
            "not released"
        })
        .await,
        Err(Error::Cancelled)
    );
    assert_eq!(held.check(), Err(Error::Cancelled));
}

#[tokio::test(start_paused = true)]
async fn deadline_never_extends_on_phases_or_repeated_operations() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    let original = held.deadline();
    advance(Duration::from_secs(179)).await;
    assert_eq!(held.phase_deadline(Phase::Verification), Ok(original));
    assert_eq!(held.run(async { 1 }).await, Ok(1));
    assert_eq!(held.deadline(), original);
    advance(Duration::from_secs(1)).await;
    assert_eq!(held.run(async { 2 }).await, Err(Error::Deadline));
    assert_eq!(held.check(), Err(Error::Cancelled));
    assert_eq!(held.deadline(), original);
}

#[tokio::test(start_paused = true)]
async fn queue_time_consumes_the_original_request_budget() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(Limits {
        queue_ms: 10000,
        ..single(1)
    });
    let held = permit(&runtime).await;
    let start = Instant::now();
    let queued = tokio::spawn(runtime.reserve().unwrap().acquire());
    until_queued(&runtime, 0).await;
    advance(Duration::from_secs(9)).await;
    drop(held);
    let held = queued.await.unwrap().unwrap();
    assert_eq!(held.deadline(), start + Duration::from_secs(180));
    assert_eq!(
        held.deadline().duration_since(Instant::now()),
        Duration::from_secs(171)
    );
}

#[tokio::test(start_paused = true)]
async fn phase_timeouts_cancel_the_request_without_releasing_ownership_early() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    assert_eq!(
        held.run_phase(Phase::Connect, std::future::pending::<()>())
            .await,
        Err(Error::PhaseTimeout)
    );
    assert_eq!(held.check(), Err(Error::Cancelled));
    assert_eq!(runtime.reserve().err(), Some(Error::Capacity));
    drop(held);
    assert!(runtime.reserve().is_ok());
}

#[tokio::test(start_paused = true)]
async fn contexts_are_fresh_and_cancellation_does_not_cross_requests() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(Limits::default());
    let mut ids = HashSet::new();
    for _ in 0..256 {
        let pending = runtime.reserve().unwrap();
        assert!(ids.insert(pending.context_id().clone()));
    }
    let a = permit(&runtime).await;
    let b = permit(&runtime).await;
    a.cancellation().cancel();
    assert_eq!(a.check(), Err(Error::Cancelled));
    b.check().unwrap();
}

#[tokio::test(start_paused = true)]
async fn invalidation_wakes_old_queues_and_operations_but_new_contexts_work() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(1));
    let held = permit(&runtime).await;
    let queued = tokio::spawn(runtime.reserve().unwrap().acquire());
    until_queued(&runtime, 0).await;
    runtime.invalidate().unwrap();
    assert_eq!(queued.await.unwrap().err(), Some(Error::Invalidated));
    assert_eq!(held.check(), Err(Error::Invalidated));
    assert_eq!(held.cancelled().await, Error::Invalidated);
    drop(held);
    permit(&runtime).await.check().unwrap();
}

#[tokio::test(start_paused = true)]
async fn shutdown_wakes_every_queue_and_inflight_wait_and_prevents_new_work() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(64));
    let held = permit(&runtime).await;
    let mut queued = Vec::new();
    for _ in 0..64 {
        queued.push(tokio::spawn(runtime.reserve().unwrap().acquire()));
    }
    until_queued(&runtime, 0).await;
    runtime.shutdown().unwrap();
    assert_eq!(runtime.reserve().err(), Some(Error::Shutdown));
    assert_eq!(held.cancelled().await, Error::Shutdown);
    assert_eq!(held.check(), Err(Error::Shutdown));
    for waiter in queued {
        assert_eq!(waiter.await.unwrap().err(), Some(Error::Shutdown));
    }
    drop(held);
    runtime.drain().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn shutdown_drops_cooperative_operations_and_drain_finishes() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    let running = tokio::spawn(async move { held.run(std::future::pending::<()>()).await });
    tokio::task::yield_now().await;
    runtime.shutdown().unwrap();
    assert_eq!(running.await.unwrap(), Err(Error::Shutdown));
    runtime.drain().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn shutdown_deadline_is_fixed_and_retained_owners_are_not_falsely_drained() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    runtime.shutdown().unwrap();
    let deadline = runtime.state().unwrap().shutdown_deadline.unwrap();
    advance(Duration::from_secs(9)).await;
    runtime.shutdown().unwrap();
    assert_eq!(runtime.state().unwrap().shutdown_deadline, Some(deadline));
    assert_eq!(runtime.drain().await, Err(Error::ShutdownTimeout));
    assert_eq!(Instant::now(), deadline);
    assert_eq!(runtime.drain().await, Err(Error::ShutdownTimeout));
    drop(held);
    assert_eq!(runtime.inner.intake.available_permits(), 1);
    assert_eq!(runtime.drain().await, Err(Error::ShutdownTimeout));
}

#[tokio::test(start_paused = true)]
async fn cancellation_and_slot_release_interleaving_never_acquires_cancelled_context() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(1));
    for _ in 0..128 {
        let held = permit(&runtime).await;
        let pending = runtime.reserve().unwrap();
        let cancellation = pending.cancellation();
        let queued = tokio::spawn(pending.acquire());
        until_queued(&runtime, 0).await;
        cancellation.cancel();
        drop(held);
        assert_eq!(queued.await.unwrap().err(), Some(Error::Cancelled));
    }
}

#[tokio::test(start_paused = true)]
async fn invalidation_after_operation_completion_suppresses_result() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    assert_eq!(
        held.run(async {
            runtime.invalidate().unwrap();
            1
        })
        .await,
        Err(Error::Invalidated)
    );
}

#[tokio::test(start_paused = true)]
async fn clock_fault_invalidates_all_contexts_and_fresh_sampling_cannot_restore_old_ones() {
    let _serial = SERIAL.lock().await;
    let tick = Arc::new(AtomicU64::new(0));
    let unhealthy = Arc::new(AtomicBool::new(false));
    let mut runtime = runtime(Limits::default());
    let state = unhealthy.clone();
    let ticks = tick.clone();
    Arc::get_mut(&mut runtime.inner).unwrap().clock_source = Some(Arc::new(move || {
        let mut s = sample(ticks.fetch_add(1, Ordering::Relaxed));
        if state.load(Ordering::Acquire) {
            s.kernel.flags = 0x40;
        }
        Ok(s)
    }));
    let a = permit(&runtime).await;
    let b = permit(&runtime).await;
    unhealthy.store(true, Ordering::Release);
    assert_eq!(a.check(), Err(Error::TimeUntrusted));
    assert_eq!(b.check(), Err(Error::Invalidated));
    unhealthy.store(false, Ordering::Release);
    permit(&runtime).await.check().unwrap();
    assert_eq!(a.check(), Err(Error::Invalidated));
}

#[tokio::test(start_paused = true)]
async fn suspend_wall_rollback_and_excessive_uncertainty_fail_closed_at_guard() {
    let _serial = SERIAL.lock().await;
    for mutation in 0..3 {
        let broken = Arc::new(AtomicBool::new(false));
        let ticks = AtomicU64::new(0);
        let mut runtime = runtime(single(0));
        let source = broken.clone();
        Arc::get_mut(&mut runtime.inner).unwrap().clock_source = Some(Arc::new(move || {
            let mut s = sample(ticks.fetch_add(1, Ordering::Relaxed));
            if source.load(Ordering::Acquire) {
                match mutation {
                    0 => {
                        s.elapsed.boottime_before += Duration::from_secs(1);
                        s.elapsed.boottime_after += Duration::from_secs(1);
                    }
                    1 => {
                        s.utc_before -= Duration::from_secs(1);
                        s.utc -= Duration::from_secs(1);
                    }
                    _ => s.kernel.maxerror_micros = 30_000_001,
                }
            }
            Ok(s)
        }));
        let held = permit(&runtime).await;
        broken.store(true, Ordering::Release);
        assert_eq!(held.check(), Err(Error::TimeUntrusted));
        assert_eq!(held.check(), Err(Error::Invalidated));
        drop(held);
        drop(runtime);
    }
}

#[tokio::test(start_paused = true)]
async fn clock_is_sampled_before_and_after_operations_and_on_each_guard() {
    let _serial = SERIAL.lock().await;
    let calls = Arc::new(AtomicU64::new(0));
    let source = calls.clone();
    let mut runtime = runtime(single(0));
    Arc::get_mut(&mut runtime.inner).unwrap().clock_source = Some(Arc::new(move || {
        Ok(sample(source.fetch_add(1, Ordering::Relaxed)))
    }));
    let held = permit(&runtime).await;
    let before = calls.load(Ordering::Relaxed);
    held.check().unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), before + 1);
    held.run(async {}).await.unwrap();
    assert_eq!(calls.load(Ordering::Relaxed), before + 3);
}

#[tokio::test]
async fn production_host_sampling_has_no_permissive_override() {
    let _serial = SERIAL.lock().await;
    let runtime = Runtime::new(single(0), MEMORY, HEADROOM).unwrap();
    assert!(runtime.inner.clock_source.is_none());
    match runtime.reserve() {
        Ok(pending) => match pending.acquire().await {
            Ok(held) => assert!(matches!(held.check(), Ok(()) | Err(Error::TimeUntrusted))),
            Err(error) => assert_eq!(error, Error::TimeUntrusted),
        },
        Err(error) => assert_eq!(error, Error::TimeUntrusted),
    }
}

#[tokio::test(start_paused = true)]
async fn cancelled_ready_operation_is_not_polled_and_errors_are_content_free() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    held.cancellation().cancel();
    let mut ran = false;
    assert_eq!(
        held.run(async {
            ran = true;
        })
        .await,
        Err(Error::Cancelled)
    );
    assert!(!ran);
    for error in [
        Error::Configuration,
        Error::AlreadyRunning,
        Error::Capacity,
        Error::QueueTimeout,
        Error::BodyTimeout,
        Error::Deadline,
        Error::PhaseTimeout,
        Error::Cancelled,
        Error::Invalidated,
        Error::Shutdown,
        Error::ShutdownTimeout,
        Error::TimeUntrusted,
        Error::Randomness,
        Error::State,
    ] {
        assert!(error.to_string().starts_with("runtime_"));
        assert!(!format!("{error:?} {error}").contains("synthetic_sensitive_canary"));
    }
}

#[test]
fn context_entropy_failure_denies_instead_of_using_a_seed_or_counter() {
    assert!(matches!(
        fresh_context_id(|_| Err(Error::Randomness)),
        Err(Error::Randomness)
    ));
    let id = fresh_context_id(|bytes| {
        bytes.fill(0xab);
        Ok(())
    })
    .unwrap();
    assert!(id.0 == [0xab; 32]);
}

#[tokio::test(start_paused = true)]
async fn runtime_instance_remains_global_until_last_resource_owner_drops() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    drop(runtime);
    assert_eq!(
        Runtime::new(single(0), MEMORY, HEADROOM).err(),
        Some(Error::AlreadyRunning)
    );
    drop(held);
    assert!(Runtime::new(single(0), MEMORY, HEADROOM).is_ok());
}

#[tokio::test(start_paused = true)]
async fn clock_query_failure_cancels_old_contexts_including_waiting_body_receivers() {
    let _serial = SERIAL.lock().await;
    let fail = Arc::new(AtomicBool::new(false));
    let state = fail.clone();
    let ticks = AtomicU64::new(0);
    let mut runtime = runtime(single(1));
    Arc::get_mut(&mut runtime.inner).unwrap().clock_source = Some(Arc::new(move || {
        if state.load(Ordering::Acquire) {
            return Err(Error::TimeUntrusted);
        }
        Ok(sample(ticks.fetch_add(1, Ordering::Relaxed)))
    }));
    let held = permit(&runtime).await;
    let pending = runtime.reserve().unwrap();
    let body = tokio::spawn(async move { pending.during_body(std::future::pending::<()>()).await });
    tokio::task::yield_now().await;
    fail.store(true, Ordering::Release);
    assert_eq!(held.check(), Err(Error::TimeUntrusted));
    assert_eq!(body.await.unwrap(), Err(Error::Invalidated));
}

#[tokio::test(start_paused = true)]
async fn exactly_expired_queue_never_acquires_a_newly_released_slot() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(1));
    let held = permit(&runtime).await;
    let queued = tokio::spawn(runtime.reserve().unwrap().acquire());
    until_queued(&runtime, 0).await;
    advance(Duration::from_millis(2000)).await;
    drop(held);
    assert_eq!(queued.await.unwrap().err(), Some(Error::QueueTimeout));
    assert_eq!(runtime.inner.intake.available_permits(), 2);
}

#[tokio::test(start_paused = true)]
async fn invalidated_and_shutdown_ready_operations_are_not_polled() {
    let _serial = SERIAL.lock().await;
    let runtime = runtime(single(0));
    let held = permit(&runtime).await;
    runtime.invalidate().unwrap();
    let ran = AtomicBool::new(false);
    assert_eq!(
        held.run(async {
            ran.store(true, Ordering::Relaxed);
        })
        .await,
        Err(Error::Invalidated)
    );
    assert!(!ran.load(Ordering::Relaxed));
    drop(held);
    let held = permit(&runtime).await;
    runtime.shutdown().unwrap();
    assert_eq!(
        held.run(async {
            ran.store(true, Ordering::Relaxed);
        })
        .await,
        Err(Error::Shutdown)
    );
    assert!(!ran.load(Ordering::Relaxed));
}

#[test]
fn real_executor_contention_preserves_global_capacity_and_cancellation() {
    // LIFO teardown keeps serialization until all executor-owned tasks are dropped.
    let _serial = SERIAL.blocking_lock();
    let executor = four_thread_executor();
    executor.block_on(async {
        let runtime = runtime(Limits {
            concurrent_requests: 4,
            queue_requests: 64,
            ..Limits::default()
        });
        let mut held = Vec::new();
        for _ in 0..4 {
            held.push(permit(&runtime).await);
        }
        let mut queued = Vec::new();
        let mut cancel_tasks = Vec::new();
        let mut receipts = Vec::new();
        let barrier = Arc::new(tokio::sync::Barrier::new(65));
        let registered_by = Instant::now() + Duration::from_millis(runtime.limits().queue_ms);
        for _ in 0..64 {
            let pending = runtime.reserve().unwrap();
            let cancel = pending.cancellation();
            let barrier = barrier.clone();
            let (registered, receipt) = tokio::sync::oneshot::channel();
            receipts.push(receipt);
            queued.push(tokio::spawn(acquire_registered(pending, registered)));
            cancel_tasks.push(tokio::spawn(async move {
                barrier.wait().await;
                cancel.cancel();
            }));
        }
        tokio::time::timeout_at(registered_by, async {
            for receipt in receipts {
                assert!(receipt.await.unwrap() < registered_by);
            }
        })
        .await
        .expect("all 64 acquires must register within the original queue budget");
        assert!(Instant::now() < registered_by);
        assert_eq!(runtime.inner.queue.available_permits(), 0);
        assert_eq!(runtime.inner.active.available_permits(), 0);
        assert_eq!(runtime.inner.intake.available_permits(), 0);
        assert_eq!(runtime.reserve().err(), Some(Error::Capacity));
        barrier.wait().await;
        for task in cancel_tasks {
            task.await.unwrap();
        }
        drop(held);
        for task in queued {
            assert_eq!(task.await.unwrap().err(), Some(Error::Cancelled));
        }
        assert_eq!(runtime.inner.active.available_permits(), 4);
        assert_eq!(runtime.inner.queue.available_permits(), 64);
        assert_eq!(runtime.inner.intake.available_permits(), 68);
    });
}

#[test]
fn yield_count_is_not_registration_but_first_pending_poll_is() {
    let _serial = SERIAL.blocking_lock();
    let executor = four_thread_executor();
    executor.block_on(async {
        let runtime = runtime(single(1));
        let held = permit(&runtime).await;
        let pending = runtime.reserve().unwrap();
        let cancel = pending.cancellation();
        let (start, scheduled) = tokio::sync::oneshot::channel();
        let (registered, receipt) = tokio::sync::oneshot::channel();
        // Only this scheduling control delays the first poll; the contention test
        // sends acquires directly to the real executor without a start gate.
        let queued = tokio::spawn(async move {
            scheduled.await.unwrap();
            acquire_registered(pending, registered).await
        });
        let control_runtime = runtime.clone();
        let control = tokio::spawn(async move { until_queued(&control_runtime, 0).await });
        let budget = Duration::from_millis(runtime.limits().queue_ms);
        let failure = tokio::time::timeout(budget, control)
            .await
            .unwrap()
            .unwrap_err();
        assert!(failure.is_panic());
        let payload = failure.into_panic();
        assert_eq!(
            payload.downcast_ref::<&str>().copied(),
            Some("queue not reached")
        );
        assert_eq!(runtime.inner.queue.available_permits(), 1);
        assert_eq!(runtime.inner.active.available_permits(), 0);
        assert_eq!(runtime.inner.intake.available_permits(), 0);
        assert_eq!(runtime.reserve().err(), Some(Error::Capacity));

        let registered_by = Instant::now() + budget;
        start.send(()).unwrap();
        let observed = tokio::time::timeout_at(registered_by, receipt)
            .await
            .unwrap()
            .unwrap();
        assert!(observed < registered_by);
        assert!(Instant::now() < registered_by);
        assert_eq!(runtime.inner.queue.available_permits(), 0);
        assert_eq!(runtime.reserve().err(), Some(Error::Capacity));
        cancel.cancel();
        assert_eq!(queued.await.unwrap().err(), Some(Error::Cancelled));
        drop((held, cancel));
        assert_eq!(runtime.inner.active.available_permits(), 1);
        assert_eq!(runtime.inner.queue.available_permits(), 1);
        assert_eq!(runtime.inner.intake.available_permits(), 2);
    });
}

#[test]
fn panic_teardown_drops_last_task_owner_before_serial_unlock() {
    let _serial = SERIAL.blocking_lock();
    let mut last_owner = None;
    let unwind = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let executor = four_thread_executor();
        let body = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            executor.block_on(async {
                let runtime = runtime(single(0));
                let held = permit(&runtime).await;
                last_owner = Some(Arc::downgrade(&runtime.inner));
                let (started, receipt) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    started.send(()).unwrap();
                    std::future::pending::<()>().await;
                    drop(held);
                });
                tokio::time::timeout(Duration::from_millis(runtime.limits().queue_ms), receipt)
                    .await
                    .unwrap()
                    .unwrap();
                drop(runtime);
                panic!("controlled test-body unwind");
            });
        }));
        let payload = body.expect_err("the body must unwind while a child owns the permit");
        assert!(last_owner.as_ref().unwrap().upgrade().is_some());
        assert_eq!(
            Runtime::new(single(0), MEMORY, HEADROOM).err(),
            Some(Error::AlreadyRunning)
        );
        assert!(SERIAL.try_lock().is_err());
        // Unwinding drops the executor and its children before the outer guard.
        std::panic::resume_unwind(payload);
    }));
    let payload = unwind.expect_err("the executor scope must propagate the controlled panic");
    assert_eq!(
        payload.downcast_ref::<&str>().copied(),
        Some("controlled test-body unwind")
    );
    assert!(last_owner.unwrap().upgrade().is_none());
    assert!(SERIAL.try_lock().is_err());
    assert!(Runtime::new(single(0), MEMORY, HEADROOM).is_ok());
}
