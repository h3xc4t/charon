//! `Statx` on every Unix that has the route.

use super::*;

/// Describes `name` in `dir`, checking the operation succeeded, and
/// hands the buffer back.
fn describe_file<'e>(
    engine: &mut Engine<'e, Heap>,
    dir: Option<DirectoryDescriptor<'e, '_>>,
    name: &str,
    symlinks: Symlinks,
    buf: MetadataBuf,
) -> (Option<Metadata>, MetadataBuf, TerminalOutcome) {
    let _ticket =
        engine.submit(SyscallOp::Statx { dir, path: path(name), symlinks, buf }).expect("submit");
    let done = only(engine);
    let Done::Statx { metadata, path: back, buf } = done.done else {
        return (None, MetadataBuf::try_new().expect("allocate"), done.outcome);
    };
    assert_eq!(back.as_c_str().to_bytes(), name.as_bytes());
    (metadata, buf, done.outcome)
}

#[test]
fn files_are_described() {
    each(&ALL, |engine| {
        let scratch = Scratch::new("statx");
        std::fs::write(scratch.path.join("lethe"), b"forget").expect("write");
        std::os::unix::fs::symlink("lethe", scratch.path.join("river")).expect("symlink");
        let id = engine
            .register_as::<Directory>(scratch.dir.try_clone().expect("dup"))
            .expect("register");
        let dir = Some(scratch.dir.as_fd().into());

        let (metadata, buf, outcome) = describe_file(
            engine,
            dir,
            "lethe",
            Symlinks::DoNotFollow,
            MetadataBuf::try_new().expect("allocate"),
        );
        assert_eq!(outcome, TerminalOutcome::Completed(0));
        let file = metadata.expect("metadata");
        assert_eq!(file.kind, Some(FileKind::File));
        assert_eq!(file.size, Some(6));
        assert_eq!(file.links, Some(1));
        assert!(file.permissions.is_some_and(|bits| bits & 0o600 == 0o600), "{file:?}");
        assert!(file.inode.is_some() && file.modified.is_some());

        // The link itself, then what it points to; the buffer is reused.
        let (metadata, buf, _) = describe_file(engine, dir, "river", Symlinks::DoNotFollow, buf);
        assert_eq!(metadata.and_then(|link| link.kind), Some(FileKind::Symlink));
        let (metadata, buf, _) = describe_file(engine, dir, "river", Symlinks::Follow, buf);
        assert_eq!(
            metadata.map(|target| (target.kind, target.inode)),
            Some((file.kind, file.inode))
        );

        // An empty path describes the (registered) directory itself.
        let (metadata, buf, _) = describe_file(engine, Some(id.into()), "", Symlinks::Follow, buf);
        assert_eq!(metadata.and_then(|this| this.kind), Some(FileKind::Directory));

        let (metadata, buf, outcome) = describe_file(engine, None, "", Symlinks::DoNotFollow, buf);
        assert_eq!(outcome, TerminalOutcome::Completed(0));
        assert_eq!(metadata.and_then(|this| this.kind), Some(FileKind::Directory));

        let (metadata, _, outcome) = describe_file(engine, dir, "acheron", Symlinks::Follow, buf);
        assert_failed(outcome, ErrorKind::NotFound);
        assert_eq!(metadata, None);
        drop(engine.unregister(id).expect("unregister"));
    });
}
