//! Finite resource defaults and checked buffer reservation.

use serde::Deserialize;
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum LimitError {
    #[error("limit_out_of_range")]
    OutOfRange,
    #[error("limit_relationship_invalid")]
    Relationship,
    #[error("limit_arithmetic_overflow")]
    Overflow,
    #[error("memory_budget_exceeded")]
    MemoryBudget,
}

macro_rules! limits {
    ($($name:ident = $value:literal),+ $(,)?) => {
        #[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
        #[serde(default, deny_unknown_fields)]
        pub struct Limits {
            $(pub $name: u64,)+
            pub queue_requests: u64,
        }

        impl Default for Limits {
            fn default() -> Self {
                Self { $($name: $value,)+ queue_requests: 8 }
            }
        }

        impl Limits {
            fn validate_integers(&self) -> Result<(), LimitError> {
                $(
                    if self.$name == 0 || self.$name > isize::MAX as u64 {
                        return Err(LimitError::OutOfRange);
                    }
                    usize::try_from(self.$name).map_err(|_| LimitError::OutOfRange)?;
                )+
                if self.queue_requests > isize::MAX as u64 {
                    return Err(LimitError::OutOfRange);
                }
                usize::try_from(self.queue_requests).map_err(|_| LimitError::OutOfRange)?;
                Ok(())
            }
        }
    };
}

limits! {
    header_bytes = 16384,
    header_count = 64,
    credential_bytes = 4096,
    body_bytes = 2097152,
    json_depth = 64,
    messages = 1024,
    tools = 64,
    message_bytes = 262144,
    tool_definitions_bytes = 262144,
    schema_bytes = 65536,
    schema_nodes = 16384,
    schema_nodes_per_tool = 1024,
    schema_depth = 32,
    schema_validation_steps = 100000,
    schema_properties = 128,
    schema_collection_entries = 128,
    schema_reference_edges = 64,
    schema_reference_hops = 32,
    argument_bytes = 65536,
    argument_depth = 32,
    argument_nodes = 4096,
    schema_string_bytes = 8192,
    argument_string_bytes = 65536,
    argument_container_entries = 128,
    number_token_bytes = 256,
    number_mantissa_digits = 64,
    number_exponent_abs = 64,
    transcript_bytes = 1048576,
    context_tokens = 32768,
    default_output_tokens = 4096,
    output_tokens = 8192,
    upstream_bytes = 16777216,
    plaintext_bytes = 1048576,
    local_response_bytes = 33554432,
    http_frame_bytes = 1048576,
    sse_event_bytes = 2097152,
    sse_line_bytes = 2097152,
    sse_events = 16384,
    replay_chunk_bytes = 16384,
    connections = 32,
    concurrent_requests = 4,
    header_ms = 5000,
    body_ms = 15000,
    queue_ms = 2000,
    connect_ms = 5000,
    upstream_header_ms = 30000,
    upstream_idle_ms = 30000,
    verification_ms = 30000,
    request_ms = 180000,
    release_ms = 10000,
    shutdown_ms = 10000,
    catalog_bytes = 4194304,
    evidence_bytes = 8388608,
    collateral_bytes = 8388608,
    verification_bytes = 16777216,
    certificate_chain_depth = 8,
    evidence_entries = 64,
    evidence_cache_bytes = 33554432,
    evidence_ttl_ms = 60000,
    collateral_entries = 128,
    collateral_cache_bytes = 67108864,
    collateral_ttl_ms = 3600000,
    verification_fetches = 16,
    verification_fetch_concurrency = 4,
    safe_fetch_attempts = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MemoryReservation {
    pub requests_bytes: u64,
    pub connections_bytes: u64,
    pub caches_bytes: u64,
    pub verifiers_bytes: u64,
    /// One active cold schema worker, including its complete address-space cap.
    pub schema_worker_bytes: u64,
    /// Buffer reservation, excluding the explicit runtime headroom.
    pub total_bytes: u64,
}

fn sum(values: &[u64]) -> Result<u64, LimitError> {
    values.iter().try_fold(0_u64, |total, value| {
        total.checked_add(*value).ok_or(LimitError::Overflow)
    })
}

fn product(left: u64, right: u64) -> Result<u64, LimitError> {
    left.checked_mul(right).ok_or(LimitError::Overflow)
}

impl Limits {
    fn validate_codec_ceilings(&self) -> Result<(), LimitError> {
        // These ceilings define the serial codec's supported resource/numeric
        // domain. Raising them requires a separately versioned codec profile.
        let ceilings = Self::default();
        macro_rules! check {
            ($($field:ident),+ $(,)?) => {
                if $(self.$field > ceilings.$field)||+ {
                    return Err(LimitError::OutOfRange);
                }
            };
        }
        check!(
            json_depth,
            messages,
            tools,
            message_bytes,
            tool_definitions_bytes,
            schema_bytes,
            schema_nodes,
            schema_nodes_per_tool,
            schema_depth,
            schema_validation_steps,
            schema_properties,
            schema_collection_entries,
            schema_reference_edges,
            schema_reference_hops,
            argument_bytes,
            argument_depth,
            argument_nodes,
            schema_string_bytes,
            argument_string_bytes,
            argument_container_entries,
            number_token_bytes,
            number_mantissa_digits,
            number_exponent_abs,
            transcript_bytes,
            plaintext_bytes,
        );
        Ok(())
    }

    pub fn validate(&self) -> Result<(), LimitError> {
        self.validate_integers()?;
        self.validate_codec_ceilings()?;
        let relationships = [
            (self.credential_bytes, self.header_bytes),
            (self.message_bytes, self.body_bytes),
            (self.tool_definitions_bytes, self.body_bytes),
            (self.schema_bytes, self.tool_definitions_bytes),
            (self.schema_string_bytes, self.schema_bytes),
            (self.argument_string_bytes, self.argument_bytes),
            (self.argument_bytes, self.plaintext_bytes),
            (self.transcript_bytes, self.body_bytes),
            (self.plaintext_bytes, self.upstream_bytes),
            (self.http_frame_bytes, self.upstream_bytes),
            (self.sse_event_bytes, self.upstream_bytes),
            (self.sse_line_bytes, self.sse_event_bytes),
            (self.replay_chunk_bytes, self.local_response_bytes),
            (self.evidence_bytes, self.evidence_cache_bytes),
            (self.collateral_bytes, self.collateral_cache_bytes),
            (self.catalog_bytes, self.verification_bytes),
            (self.evidence_bytes, self.verification_bytes),
            (self.collateral_bytes, self.verification_bytes),
            (self.schema_depth, self.json_depth),
            (self.argument_depth, self.json_depth),
            (self.schema_nodes_per_tool, self.schema_nodes),
            (self.schema_properties, self.schema_nodes_per_tool),
            (self.schema_collection_entries, self.schema_nodes_per_tool),
            (self.schema_reference_edges, self.schema_nodes_per_tool),
            (self.schema_reference_hops, self.schema_nodes_per_tool),
            (self.argument_container_entries, self.argument_nodes),
            (self.number_mantissa_digits, self.number_token_bytes),
            (self.default_output_tokens, self.output_tokens),
            (self.output_tokens, self.context_tokens),
            (self.concurrent_requests, self.connections),
            (self.safe_fetch_attempts, self.verification_fetches),
        ];
        if relationships.iter().any(|(small, large)| small > large) {
            return Err(LimitError::Relationship);
        }
        for phase in [
            self.header_ms,
            self.body_ms,
            self.queue_ms,
            self.connect_ms,
            self.upstream_header_ms,
            self.upstream_idle_ms,
            self.verification_ms,
            self.release_ms,
        ] {
            if phase > self.request_ms {
                return Err(LimitError::Relationship);
            }
        }
        Ok(())
    }

    /// Reserves full buffer sets for active and queued requests, connection
    /// receive buffers, both caches, per-request verification acquisition and
    /// process-wide fetch buffers, and one cold schema worker's address space.
    /// Other runtime metadata, parsed trees, stacks and verifier implementation
    /// allocations must stay within explicit headroom.
    pub fn memory_reservation(&self) -> Result<MemoryReservation, LimitError> {
        self.validate()?;
        let per_request = sum(&[
            self.body_bytes,
            self.transcript_bytes,
            self.upstream_bytes,
            self.plaintext_bytes,
            self.local_response_bytes,
            self.http_frame_bytes,
            self.sse_event_bytes,
            self.sse_line_bytes,
            self.replay_chunk_bytes,
            self.schema_bytes,
            self.argument_bytes,
            self.tool_definitions_bytes,
            self.credential_bytes,
        ])?;
        let requests_bytes = product(
            sum(&[self.concurrent_requests, self.queue_requests])?,
            per_request,
        )?;
        let connections_bytes = product(
            self.connections,
            sum(&[self.header_bytes, self.body_bytes])?,
        )?;
        let caches_bytes = sum(&[self.evidence_cache_bytes, self.collateral_cache_bytes])?;
        let verifiers_bytes = sum(&[
            product(self.concurrent_requests, self.verification_bytes)?,
            product(
                self.verification_fetch_concurrency,
                sum(&[
                    self.evidence_bytes,
                    self.collateral_bytes,
                    self.catalog_bytes,
                ])?,
            )?,
        ])?;
        Ok(MemoryReservation {
            requests_bytes,
            connections_bytes,
            caches_bytes,
            verifiers_bytes,
            schema_worker_bytes: 256 * 1024 * 1024,
            total_bytes: sum(&[
                requests_bytes,
                connections_bytes,
                caches_bytes,
                verifiers_bytes,
                256 * 1024 * 1024,
            ])?,
        })
    }

    pub fn validate_memory(
        &self,
        budget_bytes: u64,
        headroom_bytes: u64,
    ) -> Result<MemoryReservation, LimitError> {
        if budget_bytes == 0 || headroom_bytes == 0 || budget_bytes > isize::MAX as u64 {
            return Err(LimitError::OutOfRange);
        }
        let reservation = self.memory_reservation()?;
        if sum(&[reservation.total_bytes, headroom_bytes])? > budget_bytes {
            return Err(LimitError::MemoryBudget);
        }
        Ok(reservation)
    }
}
