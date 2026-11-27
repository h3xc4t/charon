```compile_fail,E0521
# use core::num::NonZeroU32;
# use charon::engine::{Config, Engine};
# use charon::op::SyscallOp;
# use charon::process::ProcessControlBlock;
# use charon::slab::GranuleOrder;
# use charon::vm::{Reservation, VmRange, VmSlice};
static PCB: ProcessControlBlock = ProcessControlBlock::new();
let config = Config::default();
let reservation = Reservation::new(GranuleOrder::new(16).unwrap(), 1).unwrap();
Engine::<VmSlice<'_>>::scope(&PCB, &config, |outer| {
    let region = outer.register_reservation(&reservation).unwrap();
    let range = VmRange { region, first: 0, count: NonZeroU32::MIN };
    Engine::<VmSlice<'_>>::scope(&PCB, &config, |inner| {
        // `range` is branded with `outer`
        inner.submit(SyscallOp::VmCommit { range }).ok();
    })
    .ok();
})
.ok();
```
