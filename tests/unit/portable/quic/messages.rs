use super::*;

#[test]
fn only_plain_names_pass() {
    let longest = "a".repeat(NAME_LIMIT);
    for name in ["a", "Charon-7_b", &longest] {
        assert_eq!(check_name(name), Ok(name.as_bytes()));
    }
    let long = "a".repeat(NAME_LIMIT + 1);
    for name in ["", ".", "..", "a/b", r"a\b", "a.b", "a b", "a\0b", "*", "\u{e4}", &long] {
        assert_eq!(check_name(name), Err(invalid()), "{name:?}");
    }
}
