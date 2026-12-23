use super::*;

fn command(program: &str) -> ChildCommand {
    let program = alloc::ffi::CString::new(program).expect("no NUL");
    ChildCommand::try_new(KernelPath::from(program)).expect("allocation")
}

/// Reads a block back as text.
fn text(block: &[Unit]) -> String {
    block.iter().map(|&unit| char::from_u32(u32::from(unit)).expect("ASCII")).collect()
}

#[test]
fn variables_are_sorted_and_replaced() {
    let mut command = command("/bin/true");
    for (name, value) in [("b", "2"), ("c", "3"), ("a", "1"), ("b", ""), ("=C:", "d=e")] {
        command.env(name, value).expect("valid variable");
    }
    assert_eq!(text(&command.parts().env), "=C:=d=e\0a=1\0b=\0c=3\0");
    for name in ["", "a=b", "nul\0"] {
        let error = command.env(name, "x").expect_err("invalid name");
        assert_eq!(error.kind(), ErrorKind::InvalidInput);
    }
    assert_eq!(command.arg("a\0b").expect_err("interior NUL").kind(), ErrorKind::InvalidInput);
    assert_eq!(text(&command.parts().env), "=C:=d=e\0a=1\0b=\0c=3\0");
    assert_eq!(command.parts().args, []);
}

#[cfg(windows)]
#[test]
fn variable_names_ignore_case() {
    let mut command = command("a.exe");
    command.env("Path", "1").expect("valid variable");
    command.env("PATH", "2").expect("valid variable");
    assert_eq!(text(&command.parts().env), "PATH=2\0");
}

#[test]
fn a_relative_program_needs_no_directory() {
    let mut command = command("bin/tool");
    command.check().expect("resolved by the system");
    command.current_dir(KernelPath::from(c"/".to_owned()));
    assert_eq!(command.check().expect_err("ambiguous").kind(), ErrorKind::InvalidInput);
}

#[test]
fn debug_hides_arguments() {
    let mut command = command("tool");
    command.arg("secret").expect("valid argument");
    assert_eq!(format!("{command:?}"), "ChildCommand { .. }");
}

#[test]
fn batch_files_are_recognised() {
    for name in ["a.bat", r"c:\x\A.CMD", "a.bat. .", "a.cmd "] {
        assert!(is_batch(name), "{name}");
    }
    for name in ["a.exe", "bat", "a.bat.exe", ""] {
        assert!(!is_batch(name), "{name}");
    }
}

#[test]
fn only_special_arguments_are_quoted() {
    for (arg, expected) in [
        ("", r#""""#),
        ("plain", "plain"),
        (r"c:\dir\", r"c:\dir\"),
        (r"c:\a dir\", r#""c:\a dir\\""#),
        (r#"a\"b"#, r#""a\\\"b""#),
    ] {
        let mut line = Vec::new();
        quote(&mut line, &arg.encode_utf16().collect::<Vec<_>>());
        assert_eq!(String::from_utf16(&line).expect("UTF-16"), expected);
    }
}

/// `CommandLineToArgvW` reads back every argument of up to five characters
/// over the ones that matter, next to another argument.
#[cfg(all(windows, not(miri)))]
#[test]
fn the_system_reads_back_every_quoted_argument() {
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn CommandLineToArgvW(line: *const u16, count: *mut i32) -> *mut *mut u16;
    }
    const ALPHABET: [u16; 6] = [0x61, 0x20, 0x09, 0x22, 0x5c, 0x0a];
    let mut args = vec![Vec::new()];
    let mut first = 0;
    for _ in 0..5 {
        let last = args.len();
        for index in first..last {
            for unit in ALPHABET {
                let mut arg = args[index].clone();
                arg.push(unit);
                args.push(arg);
            }
        }
        first = last;
    }
    for arg in &args {
        let mut line: Vec<u16> = "\"p q\"".encode_utf16().collect();
        append_arg(&mut line, arg).expect("allocation");
        append_arg(&mut line, &[0x7a]).expect("allocation");
        line.push(0);
        let mut count = 0;
        // SAFETY: `line` ends in NUL and `count` is writable.
        let parsed = unsafe { CommandLineToArgvW(line.as_ptr(), &raw mut count) };
        assert!(!parsed.is_null());
        assert_eq!(count, 3, "{line:?}");
        // SAFETY: the array has `count` strings, so the second is live.
        let second = unsafe { parsed.add(1) };
        // SAFETY: as above.
        let start = unsafe { *second };
        // One that reads back longer or shorter meets its NUL elsewhere.
        // SAFETY: the array's block ends with every string and its NUL, and
        // two more characters follow this one.
        let read = unsafe { core::slice::from_raw_parts(start, arg.len() + 1) };
        assert_eq!(read.split_last(), Some((&0, arg.as_slice())), "{line:?}");
        // SAFETY: the array is one `LocalAlloc` block, freed once.
        unsafe { windows_sys::Win32::Foundation::LocalFree(parsed.cast()) };
    }
}
