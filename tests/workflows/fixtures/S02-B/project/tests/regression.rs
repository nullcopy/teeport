use fixture_s02_b::*;

#[test]
fn frozen_0() {
    assert_eq!(slug_b(" A__B "), "a-b");
}

#[test]
fn frozen_1() {
    assert_eq!(slug_b("__BETA...42__"), "beta-42");
}

#[test]
fn frozen_2() {
    assert_eq!(slug_b("X / / Y"), "x-y");
}

#[test]
fn frozen_3() {
    assert_eq!(slug_b(""), "");
}

#[test]
fn frozen_4() {
    assert_eq!(slug_b("9Lives"), "9lives");
}

#[test]
fn frozen_5() {
    assert_eq!(slug_b("éAéB"), "a-b");
}
