use crate::Error;
use serde::{de, Deserialize, Deserializer};
use std::time::Duration;

/// Canonical UTC whole seconds, with a validated proleptic Gregorian date.
/// Host clock comparisons use nonnegative Unix time.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Timestamp(pub(crate) Duration);

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        parse(&String::deserialize(deserializer)?).map_err(de::Error::custom)
    }
}

fn parse(value: &str) -> Result<Timestamp, Error> {
    let b = value.as_bytes();
    if b.len() != 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return Err(Error::Invalid);
    }
    fn number(bytes: &[u8]) -> Result<u64, Error> {
        bytes.iter().try_fold(0, |n, b| {
            if b.is_ascii_digit() {
                Ok(n * 10 + u64::from(b - b'0'))
            } else {
                Err(Error::Invalid)
            }
        })
    }
    let (year, month, day, hour, minute, second) = (
        number(&b[..4])?,
        number(&b[5..7])?,
        number(&b[8..10])?,
        number(&b[11..13])?,
        number(&b[14..16])?,
        number(&b[17..19])?,
    );
    let leap = |y: u64| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let lengths = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > lengths[(month - 1) as usize]
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(Error::Invalid);
    }
    let leap_days = |y: u64| y / 4 - y / 100 + y / 400;
    let days = 365 * (year - 1970) + leap_days(year - 1) - leap_days(1969)
        + lengths[..(month - 1) as usize].iter().sum::<u64>()
        + day
        - 1;
    Ok(Timestamp(Duration::from_secs(
        days * 86400 + hour * 3600 + minute * 60 + second,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn actual_calendar_and_canonical_utc() {
        assert_eq!(parse("1970-01-01T00:00:00Z").unwrap().0, Duration::ZERO);
        assert_eq!(
            parse("2000-03-01T00:00:00Z").unwrap().0.as_secs(),
            951868800
        );
        assert!(parse("2024-02-29T23:59:59Z").is_ok());
        for v in [
            "2026-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-12-01T24:00:00Z",
            "2026-12-01T00:00:60Z",
            "2026-12-01T00:00:00+00:00",
            "2026-12-01T00:00:00.0Z",
        ] {
            assert!(parse(v).is_err(), "{v}");
        }
    }
}
