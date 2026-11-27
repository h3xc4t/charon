use super::*;

#[cfg(target_vendor = "apple")]
#[test]
fn direct_mode_follows_the_open_file_description() {
    let scratch = DirectScratch::new("cache-mode");
    let path = scratch.path.join("data");
    let file = std::fs::File::create(&path).expect("create file");
    let separate = std::fs::File::open(path).expect("open same inode");
    let duplicate = file.try_clone().expect("duplicate fd");
    for enabled in [false, true, false] {
        rustix::fs::fcntl_nocache(&file, enabled).expect("set cache mode");
        for fd in [&file, &duplicate] {
            assert_eq!(crate::sys::os::probe_direct(fd.as_fd()).expect("probe").is_some(), enabled);
        }
        assert_eq!(crate::sys::os::probe_direct(separate.as_fd()).expect("independent open"), None);
    }
}
