```compile_fail,E0133
use charon::{state::KernelOnly, vm::Reservation};
fn lend(reservation: &Reservation<KernelOnly>) {
    let _ = reservation.lend(0, core::num::NonZeroU32::MIN); // the device's obligation is unstated
}
```

```compile_fail,E0505
use charon::{state::KernelOnly, vm::Reservation};
fn outlive(reservation: Reservation<KernelOnly>) {
    // SAFETY: no device uses the span.
    let lease = unsafe { reservation.lend(0, core::num::NonZeroU32::MIN) };
    drop(reservation); // still lent
    drop(lease);
}
```
