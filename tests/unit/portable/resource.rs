use super::*;

#[test]
fn kinds_round_trip() {
    let id = ResourceId::new(3, 7);
    for kind in ResourceKind::ALL {
        let resource = Resource::new(id, kind);
        assert_eq!(resource.kind(), kind);
        assert_eq!(resource.id(), id);
    }
}

#[test]
fn typed_checks_the_kind() {
    let resource = Resource::new(ResourceId::new(0, 1), ResourceKind::Directory);
    assert!(resource.typed::<Directory>().is_some());
    assert!(resource.typed::<Seekable>().is_none());
    assert!(resource.typed::<Listener>().is_none());
}
