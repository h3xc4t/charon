use super::{AnySignal, RealtimeSignal, Signal, SignalSet};

/// An operation reports every registration it names, its output's
/// first: what `Engine::detach` waits for.
#[test]
fn operations_report_the_registrations_they_name() {
    use core::time::Duration;

    use super::{DirectoryDescriptor, SyscallOp, TargetDescriptor};
    use crate::buf::Heap;
    use crate::resource::{Registered, ResourceId};

    type Op<'e> = SyscallOp<'e, 'static, Heap>;
    let (a, b) = (ResourceId::new(0, 1), ResourceId::new(1, 1));
    let tee: Op<'_> = SyscallOp::Tee {
        from: TargetDescriptor::Registered(a),
        to: TargetDescriptor::Registered(b),
        len: 1,
    };
    assert_eq!(tee.registrations(), [Some(b), Some(a)]);
    let rename: Op<'_> = SyscallOp::RenameAt {
        from_dir: None,
        from: c"f".to_owned().into(),
        to_dir: Some(DirectoryDescriptor::Registered(Registered::new(a))),
        to: c"t".to_owned().into(),
    };
    assert_eq!(rename.registrations(), [None, Some(a)]);
    let timeout: Op<'_> = SyscallOp::Timeout { duration: Duration::ZERO };
    assert_eq!(timeout.registrations(), [None, None]);
}

/// Only an operation that names nothing of its engine takes another
/// brand; one that does comes back as it was.
#[test]
fn rebranding_refuses_what_names_an_engine() {
    use core::num::NonZeroU32;
    use core::time::Duration;

    use super::{DirectoryDescriptor, SyscallOp, TargetDescriptor};
    use crate::buf::{Heap, IoBuf};
    use crate::resource::{Registered, ResourceId};
    use crate::vm::{VmId, VmRange};

    type Op<'e> = SyscallOp<'e, 'static, Heap>;
    let id = ResourceId::new(0, 1);
    let range = VmRange { region: VmId::new(0, 1), first: 0, count: NonZeroU32::MIN };
    let refused: [Op<'_>; 4] = [
        SyscallOp::Read {
            target: TargetDescriptor::Registered(id),
            buf: IoBuf::try_heap(8).expect("heap"),
            offset: None,
        },
        SyscallOp::Tee {
            from: TargetDescriptor::Registered(id),
            to: TargetDescriptor::Registered(id),
            len: 1,
        },
        SyscallOp::MkdirAt {
            dir: Some(DirectoryDescriptor::Registered(Registered::new(id))),
            path: c"d".to_owned().into(),
        },
        SyscallOp::VmCommit { range },
    ];
    for op in refused {
        let kind = op.kind();
        let back = op.rebrand::<'_>().expect_err("names an engine");
        assert_eq!(back.kind(), kind);
    }
    let moved: [Op<'_>; 2] = [
        SyscallOp::Timeout { duration: Duration::from_secs(1) },
        SyscallOp::MemAdvise {
            buf: IoBuf::try_heap(8).expect("heap"),
            advice: super::Advice::WillNeed,
            vouch: None,
        },
    ];
    for op in moved {
        let kind = op.kind();
        let op: Op<'_> = op.rebrand().expect("names no engine");
        assert_eq!(op.kind(), kind);
    }
}

fn realtime(offset: u8) -> RealtimeSignal {
    RealtimeSignal::new(offset).expect("in range")
}

/// `with_any` adds a signal of either kind, as `with` and
/// `with_realtime` do.
#[test]
fn with_any_adds_either_kind() {
    let set = SignalSet::EMPTY
        .with_any(Signal::Terminate.into())
        .with_any(AnySignal::Realtime(realtime(3)));
    assert_eq!(set, SignalSet::of(Signal::Terminate).with_realtime(realtime(3)));
    assert_eq!(set.iter().count(), 2);
    // Adding one already there changes nothing.
    assert_eq!(set.with_any(Signal::Terminate.into()), set);
}

/// Sets intersect only where they share a signal of the same kind.
#[test]
fn sets_intersect_on_a_shared_signal() {
    let term = SignalSet::of(Signal::Terminate);
    let rt = SignalSet::of_realtime(realtime(0));
    assert!(term.intersects(term.with(Signal::Hangup)));
    assert!(rt.intersects(rt.with(Signal::Terminate)));
    // Controls: disjoint sets, of one kind and of both, and empty ones.
    assert!(!term.intersects(SignalSet::of(Signal::Hangup)));
    assert!(!term.intersects(rt));
    assert!(!rt.intersects(SignalSet::of_realtime(realtime(1))));
    assert!(!term.intersects(SignalSet::EMPTY));
    assert!(!SignalSet::EMPTY.intersects(SignalSet::EMPTY));
}

#[test]
fn difference_removes_only_the_other_sets_signals() {
    let both = SignalSet::of(Signal::Terminate).with_realtime(realtime(0));
    let term = SignalSet::of(Signal::Terminate);
    assert_eq!(both.difference(term), SignalSet::of_realtime(realtime(0)));
    assert_eq!(both.difference(both), SignalSet::EMPTY);
    // Controls: a disjoint or empty other set removes nothing.
    assert_eq!(both.difference(SignalSet::of(Signal::Hangup)), both);
    assert_eq!(both.difference(SignalSet::EMPTY), both);
    assert!(term.is_subset(both));
    assert!(SignalSet::EMPTY.is_subset(term));
    assert!(!both.is_subset(term), "control: a larger set");
    assert!(!term.is_subset(SignalSet::of(Signal::Hangup)), "control: disjoint");
}
