use super::*;

#[test]
fn events_map_to_their_signals() {
    assert_eq!(signal_of(CTRL_C), Some(Signal::Interrupt));
    assert_eq!(signal_of(CTRL_BREAK), Some(Signal::Quit));
    assert_eq!(signal_of(CTRL_CLOSE), Some(Signal::Hangup));
    assert_eq!(signal_of(CTRL_LOGOFF), Some(Signal::Terminate));
    assert_eq!(signal_of(CTRL_SHUTDOWN), Some(Signal::Terminate));
    // Controls: the unused numbers between them, and one past.
    assert_eq!(signal_of(3), None);
    assert_eq!(signal_of(4), None);
    assert_eq!(signal_of(7), None);
}

#[test]
fn only_console_sets_are_supported() {
    assert!(supported(SignalSet::of(Signal::Interrupt)));
    assert!(supported(CONSOLE));
    assert!(!supported(SignalSet::EMPTY), "control: empty");
    assert!(!supported(SignalSet::of(Signal::Interrupt).with(Signal::User1)), "control");
    let realtime = crate::op::RealtimeSignal::new(0).expect("offset");
    assert!(!supported(SignalSet::of(Signal::Quit).with_realtime(realtime)), "control");
}

#[test]
fn each_opt_in_is_required_by_its_signals() {
    let (end, unseen) = (Quirks::CONSOLE_END_NOTIFY_ONLY, Quirks::CONSOLE_INTERRUPT_MAY_NEVER_COME);
    assert_eq!(required(SignalSet::of(Signal::Hangup)), end);
    assert_eq!(required(SignalSet::of(Signal::Quit).with(Signal::Terminate)), end);
    assert_eq!(required(SignalSet::of(Signal::Interrupt)), unseen);
    assert_eq!(required(SignalSet::of(Signal::Interrupt).with(Signal::Hangup)), end | unseen);
    assert_eq!(required(SignalSet::of(Signal::Quit)), Quirks::empty(), "control: Ctrl-Break");
    assert_eq!(required(SignalSet::EMPTY), Quirks::empty(), "control: empty");
    assert!(ending(SignalSet::of(Signal::Terminate)));
    assert!(!ending(SignalSet::of(Signal::Interrupt).with(Signal::Quit)), "control");
}

#[test]
fn events_round_trip() {
    for signal in CONSOLE.iter() {
        let set = SignalSet::EMPTY.with_any(signal);
        assert_eq!(events_of(set).bits().count_ones(), 1);
        assert_eq!(set_of(events_of(set)), set);
    }
    assert_eq!(set_of(events_of(CONSOLE)), CONSOLE);
    assert_eq!(events_of(SignalSet::of(Signal::User1)), Events::empty(), "control: dropped");
}

#[test]
fn the_blocked_set_only_grows() {
    let block = Block::new();
    assert!(!block.blocked(SignalSet::of(Signal::Quit)));
    block.block(SignalSet::of(Signal::Quit));
    block.block(SignalSet::of(Signal::Interrupt));
    assert!(block.blocked(SignalSet::of(Signal::Quit).with(Signal::Interrupt)));
    block.block(SignalSet::EMPTY);
    assert!(block.blocked(SignalSet::of(Signal::Quit)), "control: still blocked");
    assert!(!block.blocked(SignalSet::of(Signal::Hangup)), "control: never blocked");
}

#[test]
fn the_blocked_set_keeps_every_thread_s_block() {
    let block = Block::new();
    std::thread::scope(|scope| {
        for signal in [Signal::Interrupt, Signal::Quit, Signal::Hangup, Signal::Terminate] {
            let block = &block;
            scope.spawn(move || block.block(SignalSet::of(signal)));
        }
    });
    assert!(block.blocked(CONSOLE));
}

#[test]
fn a_delivered_signal_wakes_every_port_and_is_taken_once() {
    let block = Block::new();
    block.block(SignalSet::of(Signal::Interrupt));
    block.listen(10).expect("listen");
    block.listen(20).expect("listen");
    let mut posted = heapless::Vec::<_, 2>::new();
    assert!(block.deliver(Signal::Interrupt, |port| posted.push(port).expect("two ports")));
    assert_eq!(posted, [10, 20]);
    let set = SignalSet::of(Signal::Interrupt).with(Signal::Quit);
    assert_eq!(block.take(set), Some(Signal::Interrupt.into()));
    assert_eq!(block.take(set), None, "control: taken once");
}

#[test]
fn an_unwanted_signal_is_left_to_the_default() {
    let block = Block::new();
    block.listen(10).expect("listen");
    let mut posted = 0_u32;
    assert!(!block.deliver(Signal::Quit, |_| posted = posted.wrapping_add(1)), "not blocked");
    assert!(!block.deliver(Signal::Hangup, |_| posted = posted.wrapping_add(1)), "not armed");
    assert_eq!(posted, 0);
    assert_eq!(block.take(CONSOLE), None);
}

#[test]
fn arming_counts_waits() {
    let block = Block::new();
    let both = SignalSet::of(Signal::Hangup).with(Signal::Terminate);
    block.arm(both);
    block.arm(SignalSet::of(Signal::Hangup));
    block.disarm(both);
    assert!(block.wanted(Signal::Hangup), "one wait still arms it");
    assert!(!block.wanted(Signal::Terminate));
    block.disarm(SignalSet::of(Signal::Hangup));
    block.disarm(SignalSet::of(Signal::Hangup));
    assert!(!block.wanted(Signal::Hangup), "control: a count at zero stays there");
    block.arm(SignalSet::of(Signal::Hangup));
    assert!(block.wanted(Signal::Hangup));
}

#[test]
fn an_unlistened_port_is_not_posted_to() {
    let block = Block::new();
    block.block(SignalSet::of(Signal::Quit));
    block.listen(10).expect("listen");
    block.listen(20).expect("listen");
    block.unlisten(10);
    let mut posted = heapless::Vec::<_, 1>::new();
    assert!(block.deliver(Signal::Quit, |port| posted.push(port).expect("one port")));
    assert_eq!(posted, [20]);
}

#[test]
fn take_removes_one_pending_signal_of_the_set() {
    let mut pending = SignalSet::of(Signal::Interrupt).with(Signal::Quit);
    let set = SignalSet::of(Signal::Quit).with(Signal::Hangup);
    assert_eq!(take(&mut pending, set), Some(Signal::Quit.into()));
    assert_eq!(pending, SignalSet::of(Signal::Interrupt), "the other stays pending");
    // Controls: nothing of the set is pending any more.
    assert_eq!(take(&mut pending, set), None);
    assert_eq!(pending, SignalSet::of(Signal::Interrupt), "a miss changes nothing");
}
