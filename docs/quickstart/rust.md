# Rust quickstart

Needs Rust 1.100 or later. The crate will be published as `charon-io` and is
imported as `charon`. Until then, take it from a checkout, whose directory is
in the variable `CHARON`:

```sh
cargo new hello-charon && cd hello-charon
cargo add charon-io --path "$CHARON"
cargo add tokio --features macros,rt
```

Put this in `src/main.rs`:

```rust
use std::error::Error;
use std::path::Path;
use std::time::Duration;

use charon::buf::IoBuf;
use charon::engine::Config;
use charon::error::ErrorKind;
use charon::process::ProcessControlBlock;
use charon::task::EngineThread;
use charon::task::fs::File;

// The state that all engines of the process share.
static PCB: ProcessControlBlock = ProcessControlBlock::new();

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    // The engine runs on its own thread. Dropping `engine` ends it.
    let engine = EngineThread::start(&PCB, &Config::default())?;
    let handle = engine.handle();

    // An operation owns its buffer and gives it back when it ends.
    let file = File::create(&handle, Path::new("notes.txt")).await?;
    let mut buf = IoBuf::try_heap(64)?;
    buf.fill_from(b"hello from charon\n");
    let (_, buf) = file.write_at(buf, 0).await?;
    let (_, buf) = file.read_at(buf.reset(), 0).await?;
    print!("{}", std::str::from_utf8(buf.as_slice())?);

    // Dropping a future cancels its operation. `timeout` does that here.
    let sleep = handle.sleep(Duration::from_secs(60));
    match handle.timeout(Duration::from_millis(100), sleep).await {
        Err(error) if error.kind() == ErrorKind::TimedOut => println!("canceled after 100 ms"),
        other => println!("unexpected: {other:?}"),
    }
    Ok(())
}
```

```sh
cargo run
```

Any executor works: Tokio only polls the futures here. Without an executor,
use [`Engine` directly](../../README.md#example). The
[Cargo features](../../README.md#cargo-features) add QUIC, cryptography,
compression and more.

Next: [concepts](../concepts.md), [architecture](../architecture.md).
