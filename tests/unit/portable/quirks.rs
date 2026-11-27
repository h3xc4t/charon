use super::*;

#[test]
fn the_default_opts_into_nothing() {
    assert_eq!(Quirks::default(), Quirks::empty());
}
