# Windows raw device control plan

The Unix pool implements `RawIoctl` behind the T3 hazmat gate and the
blocking-control opt-in. Windows has no route today. The first Windows slice
will evaluate overlapped `DeviceIoControl` on an explicitly registered
handle, with one read-only buffered control as the native fixture.
See the [raw-control contract](options.md#raw-controls) and
[backend coverage](coverage.md).

## 1. Admit an overlapped handle and control

- [ ] Probe `FSCTL_GET_COMPRESSION` on a scratch file on NTFS opened with
  `FILE_FLAG_OVERLAPPED`. Compare the status, byte count and compression
  format with a direct Win32 baseline. Establish which handle registration
  and completion notification settings the route can support.
- [ ] Require positive evidence that the handle supports overlapped I/O and
  belongs to this engine's completion port. Refuse borrowed, stale,
  synchronous and incompatible handles before invoking the control.
- [ ] Limit this slice to the verified read-only `METHOD_BUFFERED` control.
  Reject other control codes and transfer methods intact. Keep the existing
  Unix request contract and keep synchronous Windows dispatch out of scope.

[DeviceIoControl](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-deviceiocontrol) ·
[Buffer transfer methods](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/buffer-descriptions-for-i-o-control-codes) ·
[FSCTL_GET_COMPRESSION](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_get_compression)

## 2. Define the T3 request and completion

- [ ] Define a Windows request that carries a control code and explicit buffer
  direction and length. The fixture needs only writable output. Check the
  required size and Windows length conversions before submission.
- [ ] Retain the registered handle, output and per-slot `OVERLAPPED` until
  terminal completion. Handle immediate success, immediate error and
  `ERROR_IO_PENDING` according to the notification mode. Publish exactly one
  terminal result for each accepted request.
- [ ] Cancel the specific request with `CancelIoEx` and use the terminal
  result to settle the race. Preserve the raw Windows status and any
  documented partial output. Expose only initialized bytes within the output
  capacity. Keep driver-specific memory and state obligations explicit under
  the T3 gate.

[CancelIoEx](https://learn.microsoft.com/en-us/windows/win32/api/ioapiset/nf-ioapiset-cancelioex) ·
[Charon opt-in policy](../AGENTS.md#18-opt-ins)

## 3. Verify on native Windows

- [ ] Run the NTFS query and check intact refusal of an unsupported code,
  undersized output and an incompatible handle. Test an immediate OS error.
- [ ] Use a controlled fixture to exercise a pending request, completion
  racing cancellation and engine teardown with I/O outstanding. Check slot
  reuse and verify that buffers and handles stay held until the request ends.
- [ ] Record the Windows build, filesystem, test fixture and active backend.
  Update coverage, options and quirks when the route lands. Report native
  execution separately from cross-target checks.
