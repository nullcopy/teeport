use fixture_s01_d::*;

#[test]
fn frozen_anchor_and_boundaries() {
    assert_eq!(add_d(1000, -1), 999);
    assert_eq!(add_d(2147483647, -1), 2147483646);
    assert_eq!(add_d(-2147483648, 1), -2147483647);
}

#[test]
fn exhaustive_small_domain() {
    for left in -15i32..=15 {
        for right in -15i32..=15 {
            let mut expected = left;
            for _ in 0..right.unsigned_abs() {
                expected = if right >= 0 { expected + 1 } else { expected - 1 };
            }
            assert_eq!(add_d(left, right), expected);
        }
    }
}
