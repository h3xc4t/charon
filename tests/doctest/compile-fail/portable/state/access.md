```compile_fail,E0277
use charon::buf::CpuAccessible;
use charon::state::KernelOnly;
use charon::vm::VmSlice;

fn load<S: CpuAccessible>(_: &S) {}
fn run(slice: &VmSlice<'_, KernelOnly>) {
    load(slice);
}
```
