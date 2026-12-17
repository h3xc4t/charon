use core::fmt::Write as _;

use windows_sys::Win32::Networking::WinSock::RIO_EXTENSION_FUNCTION_TABLE;
use windows_sys::Win32::Storage::FileSystem::{
    IORING_OP_CANCEL, IORING_OP_FLUSH, IORING_OP_NOP, IORING_OP_READ, IORING_OP_REGISTER_BUFFERS,
    IORING_OP_REGISTER_FILES, IORING_OP_WRITE,
};

use super::tests::shown;

macro_rules! ioring_ops {
    ($($op:ident => $disposition:literal),+ $(,)?) => {
        [$(($op, stringify!($op), $disposition)),+]
    };
}

#[test]
fn the_ioring_inventory_in_the_docs_is_current() {
    let ops = ioring_ops![
        IORING_OP_NOP => "Internal",
        IORING_OP_READ => "`Read`",
        IORING_OP_REGISTER_FILES => "Internal registration",
        IORING_OP_REGISTER_BUFFERS => "Internal registration",
        IORING_OP_CANCEL => "Internal cancellation (`AsyncCancel`)",
        IORING_OP_WRITE => "`Write`",
        IORING_OP_FLUSH => "Refused. Flush blocks inside `SubmitIoRing`. `FsSync` uses the pool",
    ];
    let mut rendered = String::from("| Operation | Disposition |\n|---|---|\n");
    for (number, (code, name, disposition)) in (0..).zip(ops) {
        assert_eq!(code, number, "{name} out of order");
        writeln!(rendered, "| `{name}` | {disposition} |").expect("write");
    }
    assert_eq!(shown("win-ioring"), rendered);
}

macro_rules! rio_ops {
    ($($entry:ident => $disposition:literal),+ $(,)?) => {{
        // Exhaustive destructuring makes a changed SDK table fail compilation.
        let RIO_EXTENSION_FUNCTION_TABLE { cbSize: _, $($entry: _),+ } =
            RIO_EXTENSION_FUNCTION_TABLE::default();
        [$((stringify!($entry), $disposition)),+]
    }};
}

#[test]
fn the_rio_inventory_in_the_docs_is_current() {
    let ops = rio_ops![
        RIOReceive => "`Recv`",
        RIOReceiveEx => "Planned `RecvMsg` route",
        RIOSend => "`Send`",
        RIOSendEx => "Planned `SendMsg` route",
        RIOCloseCompletionQueue => "Internal queue management",
        RIOCreateCompletionQueue => "Internal queue management",
        RIOCreateRequestQueue => "Internal queue management",
        RIODequeueCompletion => "Internal completion drain",
        RIODeregisterBuffer => "Internal registration",
        RIONotify => "Internal wakeup",
        RIORegisterBuffer => "Internal registration",
        RIOResizeCompletionQueue => "Unused internal queue management",
        RIOResizeRequestQueue => "Unused internal queue management",
    ];
    let mut rendered = String::from("| Function | Disposition |\n|---|---|\n");
    for (name, disposition) in ops {
        writeln!(rendered, "| `{name}` | {disposition} |").expect("write");
    }
    assert_eq!(shown("win-rio"), rendered);
}
