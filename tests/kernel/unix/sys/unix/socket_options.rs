use super::*;
/// The key that counts a socket's registrations names its open file
/// description: duplicates share it, another socket, even of another
/// family, has its own. NetBSD and OpenBSD identify Unix-domain sockets
/// and refuse blocking internet sockets (`Unsupported`).
#[test]
fn socket_keys_name_the_open_file_description() {
    use rustix::net::{AddressFamily, SocketType};
    let key = |fd: &std::os::fd::OwnedFd| {
        socket_key(std::os::fd::AsFd::as_fd(fd), &rustix::fs::fstat(fd).expect("fstat"))
    };
    let socket = |family| rustix::net::socket(family, SocketType::STREAM, None).expect("socket");

    // Non-IP (Unix-domain) socket identity holds across all supported targets.
    let unix_first = socket(AddressFamily::UNIX);
    let unix_dup = unix_first.try_clone().expect("dup unix");
    let unix_other = socket(AddressFamily::UNIX);
    assert_eq!(key(&unix_first).expect("unix key"), key(&unix_dup).expect("unix dup key"));
    assert_ne!(key(&unix_first).expect("unix key"), key(&unix_other).expect("unix other key"));

    // Non-socket descriptors (pipes) are not probed as sockets.
    let (pipe_r, _pipe_w) = std::io::pipe().expect("pipe");
    assert!(SocketModeProbe::socket(std::os::fd::AsFd::as_fd(&pipe_r)).expect("probe").is_none());

    // Internet socket identity: exact/hashed on Linux/macOS/FreeBSD/DragonFly,
    // Unsupported (st_ino == 0) on NetBSD and OpenBSD.
    let inet_first = socket(AddressFamily::INET);
    if cfg!(any(target_os = "netbsd", target_os = "openbsd")) {
        assert_eq!(key(&inet_first).expect_err("no inet key").kind(), ErrorKind::Unsupported);
    } else {
        let inet_dup = inet_first.try_clone().expect("dup inet");
        let inet_other = socket(AddressFamily::INET);
        assert_eq!(key(&inet_first).expect("inet key"), key(&inet_dup).expect("inet dup key"));
        assert_ne!(key(&inet_first).expect("inet key"), key(&inet_other).expect("inet other key"));
        assert_ne!(key(&inet_first).expect("inet key"), key(&unix_first).expect("unix key"));
    }
}
