use fixture_s01_a::*;

#[test]
fn frozen_anchor_and_boundaries() {
    assert_eq!(add_a(2, 3), 5);
    assert_eq!(add_a(2147483647, 0), 2147483647);
    assert_eq!(add_a(-2147483648, 0), -2147483648);
}

#[test]
fn exhaustive_small_domain() {
    for left in -12i32..=12 {
        for right in -12i32..=12 {
            let mut expected = left;
            for _ in 0..right.unsigned_abs() {
                expected = if right >= 0 { expected + 1 } else { expected - 1 };
            }
            assert_eq!(add_a(left, right), expected);
        }
    }
}
