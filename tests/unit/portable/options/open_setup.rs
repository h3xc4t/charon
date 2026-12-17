use super::*;

#[test]
fn open_setup_defaults_to_cached_and_direct_sets_direct() {
    assert_eq!(OpenSetup::default(), OpenSetup::cached());
    assert_eq!(OpenSetup::new(), OpenSetup::cached());
    assert_eq!(OpenSetup::cached().cache, CacheMode::Cached);
    assert_eq!(OpenSetup::direct().cache, CacheMode::Direct);
    assert!(OpenSetup::cached().resolve.is_empty());
    assert_eq!(
        OpenSetup::cached().with_resolve(OpenResolve::BENEATH).resolve,
        OpenResolve::BENEATH
    );
}
