//! The settings of an engine as plain numbers: [`Settings`], and names of quirks and backends.

use core::time::Duration;

use charon::backend::BackendMask;
use charon::engine::Config;
use charon::error::ErrorKind;
use charon::quirks::Quirks;

use super::HostError;

/// The settings of an engine. 0 takes the default of each.
#[derive(Debug, Clone, Copy, Default)]
pub struct Settings {
    /// The most operations that run at once, and the most open files.
    pub capacity: u32,
    /// Threads for calls that block.
    pub workers: u32,
    /// `CHARON_QUIRK_*`: what the engine may do that it refuses by default.
    pub quirks: u32,
    /// `CHARON_BACKEND_*`: what the engine may use. The default is all.
    pub backends: u32,
    /// Submission entries of io_uring.
    pub ring_entries: u32,
    /// Threads that the engine may add under load.
    pub elastic_workers: u32,
    /// How long such a thread waits for work before it ends.
    pub elastic_idle_ms: u32,
    /// How long the end of the engine waits under `CHARON_QUIRK_LEAK_UNRELEASED_ZERO_COPY`.
    pub release_grace_ms: u32,
    /// Buffers for receive and read streams, a power of two up to 32768. 0 means no such streams.
    pub stream_buffers: u32,
    /// The size of each.
    pub stream_buffer_size: u32,
}

impl Settings {
    /// The configuration for these numbers.
    ///
    /// # Errors
    ///
    /// `Unsupported` for a quirk or a backend that this library does not know.
    pub fn config(self) -> Result<Config, HostError> {
        let quirks = Quirks::from_bits(self.quirks).ok_or(ErrorKind::Unsupported)?;
        let mut config = Config::default().with_quirks(quirks);
        if self.backends != 0 {
            let backends = BackendMask::from_bits(self.backends).ok_or(ErrorKind::Unsupported)?;
            config = config.with_backends(backends);
        }
        if self.capacity != 0 {
            config = config.with_capacity(self.capacity);
        }
        if self.workers != 0 {
            config = config.with_workers(count(self.workers)?);
        }
        if self.ring_entries != 0 {
            config = config.with_ring_entries(self.ring_entries);
        }
        let idle = match self.elastic_idle_ms {
            0 => config.elastic_idle,
            idle => Duration::from_millis(idle.into()),
        };
        config = config.with_elastic_workers(count(self.elastic_workers)?, idle);
        if self.release_grace_ms != 0 {
            config = config.with_release_grace(Duration::from_millis(self.release_grace_ms.into()));
        }
        let buffers = u16::try_from(self.stream_buffers).map_err(|_| ErrorKind::InvalidInput)?;
        config = config.with_stream_buffers(buffers);
        if self.stream_buffer_size != 0 {
            config = config.with_stream_buffer_size(count(self.stream_buffer_size)?);
        }
        Ok(config)
    }
}

fn count(number: u32) -> Result<usize, HostError> {
    Ok(usize::try_from(number).map_err(|_| ErrorKind::InvalidInput)?)
}

/// The number for the names of quirks, which are those of [`Quirks`] in any case of letters.
///
/// # Errors
///
/// `InvalidInput` for an unknown name.
pub fn quirks<T: AsRef<str>>(names: impl IntoIterator<Item = T>) -> Result<u32, HostError> {
    names.into_iter().try_fold(0, |all, name| {
        let mut quirks = Quirks::all().iter_names();
        let found = quirks.find(|(known, _)| known.eq_ignore_ascii_case(name.as_ref()));
        Ok(all | found.ok_or(ErrorKind::InvalidInput)?.1.bits())
    })
}

/// The number for the names of backends, which are those of [`BackendMask`] in any case of letters.
///
/// # Errors
///
/// `InvalidInput` for an unknown name.
pub fn backends<T: AsRef<str>>(names: impl IntoIterator<Item = T>) -> Result<u32, HostError> {
    names.into_iter().try_fold(0, |all, name| {
        let mut backends = BackendMask::all().iter_names();
        let found = backends.find(|(known, _)| known.eq_ignore_ascii_case(name.as_ref()));
        Ok(all | found.ok_or(ErrorKind::InvalidInput)?.1.bits())
    })
}
