//! QUIC through shared memory. A peer process gets the memory as its standard
//! error and the doorbells as its standard input and output.
#![expect(unsafe_code, reason = "the tests vouch for memory only queues touch")]

use std::io::{Read, Write};
use std::process::Stdio;

use super::{
    Channel, Peer, exercise, hang, kind, peer_argument, peer_command, read, request, serve,
    wait_for,
};
use crate::buf::KernelSource;
#[cfg(windows)]
use crate::buf::{HandleSource, MemorySection};
#[cfg(unix)]
use crate::buf::{OpaqueSource, SharedMemory};
use crate::error::{Error, ErrorKind};
use crate::quic::{PACKET_LIMIT, SharedQueue, Wake};
#[cfg(windows)]
use crate::slab::PageSize;

const SLOTS: u32 = 4;
const SIZE: usize = SharedQueue::<Mapping<'static>>::size_for(4).expect("a power of two");

#[cfg(unix)]
type Object = SharedMemory;
#[cfg(unix)]
type Mapping<'a> = SharedMemory;
#[cfg(windows)]
type Object = MemorySection;
#[cfg(windows)]
type Mapping<'a> = crate::buf::SectionMapping<'a>;

fn object() -> Object {
    #[cfg(unix)]
    return SharedMemory::try_new(SIZE).expect("memory");
    #[cfg(windows)]
    return MemorySection::try_new(SIZE, PageSize::Base).expect("memory");
}

/// Another mapping of the same memory.
fn map(object: &Object) -> Mapping<'_> {
    #[cfg(windows)]
    return object.map().expect("mapping");
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        let descriptor = object.as_fd().try_clone_to_owned().expect("descriptor");
        // SAFETY: the tests shrink nothing.
        unsafe { SharedMemory::from_fd(descriptor, object.capacity()) }.expect("mapping")
    }
}

/// The memory for a peer's standard error.
fn share(object: &Object) -> Stdio {
    #[cfg(unix)]
    let owned = std::os::fd::AsFd::as_fd(object).try_clone_to_owned();
    #[cfg(windows)]
    let owned = object.descriptor().try_clone_to_owned();
    owned.expect("descriptor").into()
}

/// The memory the parent passed.
fn inherited() -> Object {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        let descriptor = std::io::stderr().as_fd().try_clone_to_owned().expect("descriptor");
        // SAFETY: the tests shrink nothing.
        unsafe { SharedMemory::from_fd(descriptor, SIZE) }.expect("mapping")
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        let handle = std::io::stderr().as_handle().try_clone_to_owned().expect("handle");
        // SAFETY: the parent created this section with this size.
        unsafe { MemorySection::from_handle(handle, SIZE, PageSize::Base) }.expect("section")
    }
}

fn create(object: &Object) -> SharedQueue<Mapping<'_>> {
    // SAFETY: only queues touch the memory, and nothing shrinks it.
    unsafe { SharedQueue::create(map(object)) }.expect("fresh memory")
}

fn join(object: &Object) -> SharedQueue<Mapping<'_>> {
    // SAFETY: as in `create`.
    unsafe { SharedQueue::join(map(object)) }.expect("queues to join")
}

/// An end and what rings the other one.
struct End<S: KernelSource, W: Write>(SharedQueue<S>, W);

impl<S: KernelSource, W: Write> End<S, W> {
    fn ring(&mut self) {
        self.1.write_all(&[1]).and_then(|()| self.1.flush()).expect("ring");
    }
}

impl<S: KernelSource, W: Write> Channel for End<S, W> {
    fn send(&mut self, packet: &[u8]) -> Result<(), Error> {
        if self.0.send(packet)? == Wake::Needed {
            self.ring();
        }
        Ok(())
    }
    fn recv<'a>(&mut self, buffer: &'a mut [u8]) -> Result<&'a [u8], Error> {
        let (packet, wake) = self.0.recv(buffer)?;
        if wake == Wake::Needed {
            self.ring();
        }
        Ok(packet)
    }
}

/// Repeat `attempt`, sleeping until the doorbell rings while it would block.
fn sleep_until<T>(
    bell: &mut impl Read,
    mut attempt: impl FnMut() -> Result<T, Error>,
) -> Result<T, Error> {
    loop {
        match attempt() {
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                let rings = bell.read(&mut [0; 64]).expect("doorbell");
                assert!(rings != 0, "the peer died");
            }
            result => return result,
        }
    }
}

/// A peer that has the memory, and its doorbells.
fn spawn(
    test: &str,
    object: &Object,
) -> (Peer, std::process::ChildStdin, std::process::ChildStdout) {
    let mut command = peer_command(&format!("shared_queues::{test}"), "shared");
    command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(share(object));
    // relibc logs to standard error, which is the memory here.
    #[cfg(target_os = "redox")]
    command.env("RELIBC_LOG_LEVEL", "OFF");
    let mut child = command.spawn().expect("start the peer");
    let bells = (child.stdin.take().expect("stdin"), child.stdout.take().expect("stdout"));
    (Peer(child), bells.0, bells.1)
}

#[test]
fn quic_through_two_mappings() {
    let object = object();
    let (a, b) = (create(&object), join(&object));
    assert_eq!((a.slots(), b.slots()), (SLOTS, SLOTS));
    let (mut a, mut b) = (End(a, std::io::sink()), End(b, std::io::sink()));
    assert_eq!(exercise(&mut a, &mut b), SLOTS);
    // One pair of ends for each region, whoever asks.
    for open in [SharedQueue::create, SharedQueue::join] {
        // SAFETY: as in `create`.
        let (error, _memory) = unsafe { open(map(&object)) }.expect_err("a used region");
        assert_eq!(error.kind(), ErrorKind::Busy);
    }
    a.send(b"last").expect("send");
    drop(a);
    assert_eq!(kind(b.send(b"late")), ErrorKind::BrokenPipe);
    assert_eq!(read(&mut b), Ok(b"last".to_vec()));
    assert_eq!(kind(read(&mut b)), ErrorKind::BrokenPipe);
}

#[test]
#[cfg_attr(target_os = "redox", ignore = "a process that started another one can hang here")]
fn quic_between_processes() {
    if peer_argument().is_some() {
        let object = inherited();
        return serve(&mut End(join(&object), std::io::stdout()));
    }
    let object = object();
    let mut queue = End(create(&object), std::io::sink());
    let (peer, bell, mut rings) = spawn("quic_between_processes", &object);
    // Both ends poll here, so nobody listens.
    let reader = std::thread::scope(|scope| {
        let drain = std::thread::Builder::new()
            .spawn_scoped(scope, || std::io::copy(&mut rings, &mut std::io::sink()))
            .expect("thread");
        request(&mut queue, peer);
        drain.join().expect("drain")
    });
    reader.expect("doorbell");
    drop(bell);
}

/// Both processes sleep on their doorbells whenever a queue is full or empty, so a
/// lost wakeup hangs the test.
#[test]
#[cfg_attr(target_os = "redox", ignore = "a process that started another one can hang here")]
fn doorbells_wake_the_other_process() {
    if peer_argument().is_some() {
        let object = inherited();
        let mut queue = End(join(&object), std::io::stdout());
        let mut bell = std::io::stdin();
        loop {
            match sleep_until(&mut bell, || read(&mut queue)) {
                Ok(packet) => sleep_until(&mut bell, || queue.send(&packet)).expect("echo"),
                Err(error) => {
                    assert_eq!(error.kind(), ErrorKind::BrokenPipe);
                    return;
                }
            }
        }
    }
    let object = object();
    let queue = create(&object);
    let (mut peer, bell, mut rings) = spawn("doorbells_wake_the_other_process", &object);
    let mut queue = End(queue, bell);
    let packet = |at: u32| [at.to_ne_bytes().as_slice(), &[7; PACKET_LIMIT - 4]].concat();
    for burst in 0..2000_u32 {
        // Up to both queues' room, so that either end can find either state.
        let count = burst % SLOTS + 1;
        for at in 0..count {
            sleep_until(&mut rings, || queue.send(&packet(at))).expect("send");
        }
        for at in 0..count {
            assert_eq!(sleep_until(&mut rings, || read(&mut queue)), Ok(packet(at)));
        }
    }
    let End(queue, mut bell) = queue;
    drop(queue);
    bell.write_all(&[1]).expect("ring after closing");
    let status = wait_for("the peer's end", || peer.0.try_wait().expect("status"));
    assert!(status.success(), "the peer failed");
}

/// The memory does not tell that a peer died. Its doorbell does.
#[test]
#[cfg_attr(target_os = "redox", ignore = "a process that started another one can hang here")]
fn a_killed_peer_hangs_up_its_doorbell() {
    if peer_argument().is_some() {
        let object = inherited();
        return hang(&mut End(join(&object), std::io::stdout()));
    }
    let object = object();
    let mut queue = End(create(&object), std::io::sink());
    let (mut peer, _bell, mut rings) = spawn("a_killed_peer_hangs_up_its_doorbell", &object);
    let ready = sleep_until(&mut rings, || read(&mut queue));
    assert_eq!(ready, Ok(b"ready".to_vec()));
    // Redox can lose a kill.
    wait_for("the peer's death", || {
        peer.0.kill().expect("kill");
        peer.0.try_wait().expect("status")
    });
    rings.read_to_end(&mut Vec::new()).expect("the end of the doorbell");
    assert_eq!(kind(read(&mut queue)), ErrorKind::WouldBlock);
    for _ in 0..SLOTS {
        queue.send(b"nobody").expect("room");
    }
    assert_eq!(kind(queue.send(b"nobody")), ErrorKind::WouldBlock);
}
