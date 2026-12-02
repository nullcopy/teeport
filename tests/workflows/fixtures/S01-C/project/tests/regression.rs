use fixture_s01_c::*;

#[test]
fn frozen_anchor_and_boundaries() {
    assert_eq!(add_c(-4, 9), 5);
    assert_eq!(add_c(-2147483648, 2147483647), -1);
    assert_eq!(add_c(-9, -6), -15);
}

#[test]
fn exhaustive_small_domain() {
    for left in -14i32..=14 {
        for right in -14i32..=14 {
            let mut expected = left;
            for _ in 0..right.unsigned_abs() {
                expected = if right >= 0 { expected + 1 } else { expected - 1 };
            }
            assert_eq!(add_c(left, right), expected);
        }
    }
}
