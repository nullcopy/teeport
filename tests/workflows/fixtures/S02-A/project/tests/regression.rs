use fixture_s02_a::*;

#[test]
fn frozen_0() {
    assert_eq!(slug_a("Hello World"), "hello-world");
}

#[test]
fn frozen_1() {
    assert_eq!(slug_a("  RED___fox!!  "), "red-fox");
}

#[test]
fn frozen_2() {
    assert_eq!(slug_a("A--B__C"), "a-b-c");
}

#[test]
fn frozen_3() {
    assert_eq!(slug_a(""), "");
}

#[test]
fn frozen_4() {
    assert_eq!(slug_a("a9"), "a9");
}

#[test]
fn frozen_5() {
    assert_eq!(slug_a("café NOTES"), "caf-notes");
}
