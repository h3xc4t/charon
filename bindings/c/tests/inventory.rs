//! Every operation of charon is in `inventory.txt`, with its C function or `-`.

use charon::op::SyscallOpKind;

#[test]
fn every_operation_is_listed_and_every_function_exists() {
    let list = include_str!("../inventory.txt");
    let header = include_str!("../include/charon.h");
    let lines = list.lines().filter(|line| !line.starts_with('#'));
    let rows: Vec<_> =
        lines.map(|line| line.split_once(' ').expect("a name and a C name")).collect();
    let listed: Vec<_> = rows.iter().map(|&(name, _)| name.to_owned()).collect();
    let real: Vec<_> = SyscallOpKind::ALL.iter().map(|kind| format!("{kind:?}")).collect();
    assert_eq!(listed, real, "update inventory.txt");
    for (name, function) in rows {
        assert!(function == "-" || header.contains(&format!(" {function}(")), "{name}: {function}");
    }
}

#[expect(unsafe_code, reason = "reads the C strings that the library returns")]
/// `ErrorKind` is not exhaustive, so the compiler does not report a kind without a number.
#[test]
fn every_error_kind_has_a_name_and_a_number() {
    let source = include_str!("../../../src/error.rs");
    let (_, body) = source.split_once("pub enum ErrorKind {").expect("the enum");
    let (body, _) = body.split_once("\n}").expect("its end");
    let kinds: Vec<_> = body
        .lines()
        .filter_map(|line| line.trim().strip_suffix(','))
        .filter(|name| name.chars().all(char::is_alphanumeric))
        .collect();
    assert!(kinds.len() > 20);
    let count = u32::try_from(kinds.len()).expect("few kinds");
    let mut named: Vec<_> = (1..=count)
        .map(|kind| {
            // SAFETY: the function returns a constant string that ends with a zero byte.
            unsafe { core::ffi::CStr::from_ptr(charon_c::ffi::charon_error_name(kind)) }
                .to_str()
                .expect("ASCII")
        })
        .collect();
    let mut kinds = kinds;
    kinds.sort_unstable();
    named.sort_unstable();
    assert_eq!(named, kinds, "update the error table in src/ffi.rs");
}
