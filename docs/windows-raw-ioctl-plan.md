# Windows buffered device control

The first Windows `RawIoctl` route uses `SyscallOp::DeviceIoControl` and IOCP.
Build with `--cfg charon_hazmat` and construct the operation with
`unsafe { charon::hazmat::device_io_control(target, code, out) }`. The
constructor keeps the driver's safety obligations tied to its target and
output. See [raw controls](options.md#raw-controls) and [coverage](coverage.md).

## Admission and completion

- The sole admitted code is the read-only `METHOD_BUFFERED`
  `FSCTL_GET_COMPRESSION`. It takes no input and uses the first two bytes
  of a writable output buffer. Other codes and incompatible handles are
  returned intact with `Unsupported`. Invalid output is `InvalidInput` and
  a stale registration is `BadDescriptor`.
- Register a disk file or directory opened with `FILE_FLAG_OVERLAPPED` on
  the engine's completion port. The route refuses a borrowed or synchronous
  handle, a handle whose completion flags cannot be checked, or one with
  `FILE_SKIP_COMPLETION_PORT_ON_SUCCESS`. The caller keeps aliases from
  changing the completion mode or interfering with the request.
- Both immediate success and `ERROR_IO_PENDING` settle from the completion
  packet. Immediate errors settle once with the Win32 error code. Failure
  and cancellation expose an empty output. Success exposes exactly two
  initialized bytes containing the little-endian compression format.
- The engine retains the registered handle, output buffer and slot
  `OVERLAPPED` through the terminal result. Cancellation targets the
  outstanding request with `CancelIoEx`. Its result still comes from the
  terminal packet. The cancel may lose to success. Teardown cancels and
  drains outstanding requests before releasing their memory.

[DeviceIoControl](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-deviceiocontrol) ·
[FSCTL_GET_COMPRESSION](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_get_compression) ·
[Notification modes](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-setfilecompletionnotificationmodes) ·
[CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex)

## Native verification

Run on Windows with a writable NTFS scratch directory and a writable FAT
scratch directory. Set `CHARON_TEST_NTFS_DIR` and
`CHARON_TEST_NO_COMPRESSION_DIR` to those paths. Repeat with `--release`.

```powershell
$cfg = "target.'cfg(all())'.rustflags=['--cfg=charon_hazmat']"
cargo --config $cfg test --locked --test windows_device_control
cargo --config $cfg test --locked --test windows_device_control -- --ignored
cargo --config $cfg test --locked --lib buffered_control_pending_slot
```

The NTFS test compares Win32's compression format against the engine and
checks single completion, registration retention, capacity-one reuse and
teardown. The negative controls check intact refusal and preservation of the
FAT driver's error. A controlled overlapped read from an empty named pipe
exercises the shared IOCP request state with a real pending request and
`CancelIoEx`. This fixture makes no claim that the NTFS compression query
itself pended. Record the target, Windows build, filesystems and tested
commit in the native verification checklist.
