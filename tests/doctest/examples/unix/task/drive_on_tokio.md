```
use charon::engine::{Config, Engine};
use charon::process::ProcessControlBlock;
use charon::task::drive_on_tokio;
use core::time::Duration;

static PCB: ProcessControlBlock = ProcessControlBlock::new();

let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
let slept = Engine::scope(&PCB, &Config::default(), |engine| {
    runtime.block_on(drive_on_tokio(engine, async |handle| {
        let sleep = handle.sleep(Duration::from_millis(1));
        tokio::spawn(sleep).await.is_ok_and(|slept| slept.is_ok())
    }))
})??;
assert!(slept);
# Ok::<(), Box<dyn core::error::Error>>(())
```
