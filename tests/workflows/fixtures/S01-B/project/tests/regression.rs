use fixture_s01_b::*;

#[test]
fn frozen_anchor_and_boundaries() {
    assert_eq!(add_b(0, 7), 7);
    assert_eq!(add_b(0, -2147483648), -2147483648);
    assert_eq!(add_b(17, -17), 0);
}

#[test]
fn exhaustive_small_domain() {
    for left in -13i32..=13 {
        for right in -13i32..=13 {
            let mut expected = left;
            for _ in 0..right.unsigned_abs() {
                expected = if right >= 0 { expected + 1 } else { expected - 1 };
            }
            assert_eq!(add_b(left, right), expected);
        }
    }
}
