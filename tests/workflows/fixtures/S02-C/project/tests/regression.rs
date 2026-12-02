use fixture_s02_c::*;

#[test]
fn frozen_0() {
    assert_eq!(slug_c("---"), "");
}

#[test]
fn frozen_1() {
    assert_eq!(slug_c("C__D"), "c-d");
}

#[test]
fn frozen_2() {
    assert_eq!(slug_c("x---y"), "x-y");
}

#[test]
fn frozen_3() {
    assert_eq!(slug_c(" "), "");
}

#[test]
fn frozen_4() {
    assert_eq!(slug_c("007"), "007");
}

#[test]
fn frozen_5() {
    assert_eq!(slug_c("λZ"), "z");
}
