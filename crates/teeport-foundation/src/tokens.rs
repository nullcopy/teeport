//! Conservative `utf8-bytes-v1` accounting, not an upstream tokenizer.

use crate::limits::LimitError;

pub const TOKEN_ESTIMATOR: &str = "utf8-bytes-v1";
pub const FRAMING_TOKENS: u64 = 256;
pub const MAX_TOKEN_CEILING: u64 = (1 << 53) - 1;

/// Encoded bytes include the fixed system instruction and normalized transcript.
/// Reserve the full requested output, including when it came from a default.
pub fn check_budget(
    encoded_bytes: u64,
    max_tokens: u64,
    context_tokens: u64,
    input_tokens: u64,
    output_tokens: u64,
) -> Result<(), LimitError> {
    let input = encoded_bytes
        .checked_add(FRAMING_TOKENS)
        .ok_or(LimitError::Overflow)?;
    let total = input.checked_add(max_tokens).ok_or(LimitError::Overflow)?;
    if max_tokens == 0
        || max_tokens > output_tokens
        || input > input_tokens
        || total > context_tokens
    {
        return Err(LimitError::Relationship);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_edges_output_reservation_and_overflow_are_checked() {
        assert_eq!(check_budget(100, 20, 376, 356, 20), Ok(()));
        for (bytes, output, context, input, cap) in [
            (101, 20, 376, 356, 20),
            (100, 21, 376, 356, 20),
            (100, 20, 375, 356, 20),
            (100, 20, 376, 355, 20),
            (100, 0, 376, 356, 20),
            (u64::MAX, 1, u64::MAX, u64::MAX, 1),
            (u64::MAX - FRAMING_TOKENS, 1, u64::MAX, u64::MAX, 1),
        ] {
            assert!(check_budget(bytes, output, context, input, cap).is_err());
        }
    }
}
