use super::*;

#[cfg(target_os = "linux")]
#[test]
fn an_invalid_linked_offset_refuses_the_entire_chain() {
    each(&[URING], |engine| {
        let original = std::fs::File::from(scratch_file());
        let file =
            engine.register(original.try_clone().expect("share file")).expect("register").id();
        let write = |offset| SyscallOp::Write { target: file.into(), buf: filled(b"x"), offset };
        let rejected = engine
            .submit_chain([write(Some(0)), write(Some(u64::MAX))])
            .expect_err("invalid second offset");
        assert_eq!(rejected.error.kind(), ErrorKind::InvalidInput);
        assert!(engine.reap().is_none());
        assert_eq!(original.metadata().expect("file").len(), 0);
    });
}
