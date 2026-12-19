use super::*;
use crate::buf::IoBuf;

#[test]
fn secret_refuses_empty_and_overflowing_sizes() {
    assert_eq!(SecretMemory::try_new(0).expect_err("empty").kind(), ErrorKind::InvalidInput);
    assert_eq!(
        SecretMemory::try_new(usize::MAX).expect_err("oversized").kind(),
        ErrorKind::InvalidInput
    );
}

#[test]
#[ignore = "requires enabled Linux memfd_secret and memlock allowance"]
fn secret_memory_is_writable_and_forbids_pin_routes() {
    let memory = SecretMemory::try_new(4096).expect("secret memory");
    let mut buffer = IoBuf::new(memory);
    assert_eq!(buffer.pin_policy(), PinPolicy::NoPin);
    assert!(buffer.initialized_slice().iter().all(|&byte| byte == 0));
    assert_eq!(buffer.fill_from(b"secret"), 6);
    assert_eq!(buffer.as_slice(), b"secret");
    let (reader, writer) = rustix::pipe::pipe().expect("pipe");
    assert_eq!(rustix::io::write(&writer, buffer.as_slice()).expect("copy out"), 6);
    buffer.as_mut_slice().fill(0);
    assert_eq!(rustix::io::read(&reader, buffer.as_mut_slice()).expect("copy in"), 6);
    assert_eq!(buffer.as_slice(), b"secret");
}
