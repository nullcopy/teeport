use fixture_s02_d::*;

#[test]
fn frozen_0() {
    assert_eq!(slug_d("V2.0 Notes"), "v2-0-notes");
}

#[test]
fn frozen_1() {
    assert_eq!(slug_d("..R2__D2.."), "r2-d2");
}

#[test]
fn frozen_2() {
    assert_eq!(slug_d("E\t\n F"), "e-f");
}

#[test]
fn frozen_3() {
    assert_eq!(slug_d(""), "");
}

#[test]
fn frozen_4() {
    assert_eq!(slug_d("9-0"), "9-0");
}

#[test]
fn frozen_5() {
    assert_eq!(slug_d("A☃B"), "a-b");
}
