//! One cold compiler/meta-validator/evaluator per process; no inference or admission.

#[path = "support/resource.rs"]
mod resource;

use std::io::{Read, Write};
use teeport_schema::{preflight, JsonLimits, SchemaLimits};

#[global_allocator]
static ALLOCATOR: resource::BoundedAllocator = resource::BoundedAllocator;

// Outer u32 BE frame. Payload: version u8, steps u32 BE, schema length u32 BE,
// schema JSON bytes, then zero or one object instance's original JSON bytes.
// An empty instance requests compilation only. No options can raise ceilings.
const MAX_PAYLOAD: usize = 1 + 4 + 4 + 65536 * 2;

fn evaluate(payload: &[u8]) -> Result<u8, ()> {
    if payload.len() < 9 || payload[0] != 1 {
        return Err(());
    }
    let steps = u32::from_be_bytes(payload[1..5].try_into().map_err(|_| ())?) as u64;
    let length = u32::from_be_bytes(payload[5..9].try_into().map_err(|_| ())?) as usize;
    if length > 65536 || length == 0 || payload.len() < 9 + length {
        return Err(());
    }
    let schema = preflight(
        &payload[9..9 + length],
        SchemaLimits {
            validation_steps: steps,
            ..SchemaLimits::default()
        },
    )
    .map_err(|_| ())?;
    let argument = &payload[9 + length..];
    if argument.len() > 65536 {
        return Err(());
    }
    if !argument.is_empty() {
        schema
            .check_instance(argument, JsonLimits::argument())
            .map_err(|_| ())?;
    }
    let validator = schema.compile().map_err(|_| ())?;
    if argument.is_empty() {
        return Ok(1);
    }
    validator
        .is_valid(argument, JsonLimits::argument())
        .map(u8::from)
        .map_err(|_| ())
}

fn run() -> Result<(), ()> {
    resource::confine()?;
    let mut input = std::io::stdin().lock();
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix).map_err(|_| ())?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > MAX_PAYLOAD {
        return Err(());
    }
    let mut payload = vec![0; length];
    input.read_exact(&mut payload).map_err(|_| ())?;
    let mut trailing = [0; 1];
    if input.read(&mut trailing).map_err(|_| ())? != 0 {
        return Err(());
    }
    let status = evaluate(&payload)?;
    // Fixed-size, content-free qualification counters; never echo schemas,
    // instances, property names, library errors or retrieved resource bodies.
    let mut reply = [0u8; 18];
    reply[0] = 1;
    reply[1] = status;
    reply[2..10].copy_from_slice(&(resource::allocated_bytes() as u64).to_be_bytes());
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err(());
    }
    let usage = unsafe { usage.assume_init() };
    let micros = (usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) as u64 * 1_000_000
        + (usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) as u64;
    reply[10..18].copy_from_slice(&micros.to_be_bytes());
    let mut output = std::io::stdout().lock();
    output
        .write_all(&(reply.len() as u32).to_be_bytes())
        .map_err(|_| ())?;
    output.write_all(&reply).map_err(|_| ())?;
    output.flush().map_err(|_| ())
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    if teeport_helper::harden_process().is_err() {
        std::process::exit(teeport_helper::HARDENING_FAILURE_EXIT);
    }
    if std::env::args_os().nth(1).is_some() || run().is_err() {
        // The supervisor observes failure, not nested library messages.
        std::process::exit(1);
    }
}
