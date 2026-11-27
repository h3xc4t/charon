use super::*;
/// The key that counts a socket's registrations names its open file
/// description: duplicates share it, another socket, even of another
/// family, has its own.
#[test]
fn socket_keys_name_the_open_file_description() {
    use rustix::net::{AddressFamily, SocketType};
    let key = |fd: &std::os::fd::OwnedFd| {
        socket_key(std::os::fd::AsFd::as_fd(fd), &rustix::fs::fstat(fd).expect("fstat"))
            .expect("key")
    };
    let socket = |family| rustix::net::socket(family, SocketType::STREAM, None).expect("socket");
    let first = socket(AddressFamily::INET);
    let duplicate = first.try_clone().expect("dup");
    assert_eq!(key(&first), key(&duplicate));
    for other in [socket(AddressFamily::INET), socket(AddressFamily::UNIX)] {
        assert_ne!(key(&first), key(&other));
    }
}
