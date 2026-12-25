//! Serial lines, I²C adapters, changes of files, fences, and clients of named pipes.

use charon::error::Error;
use charon::op::{I2cControl, SerialControl, SerialEvents, SyscallOp, VnodeEvents};

use super::memory::Buffers;
use super::{FileId, Owner};

/// An operation on a device, or on what tells of a change.
#[derive(Debug, Clone, Copy)]
pub enum DeviceOperation {
    /// Set up a serial line, discard its bytes, or keep others from opening it.
    Serial(FileId, SerialControl),
    /// Wait until a serial line has sent everything.
    Drain(FileId),
    /// Wait for an event of a serial line. The output is a [`Value`](super::Output::Value).
    WaitSerial(FileId, SerialEvents),
    /// Use an I²C adapter. The output is a [`Value`](super::Output::Value).
    I2c(FileId, I2cControl),
    /// Wait for a change of a file. The output is a [`Value`](super::Output::Value).
    Watch(FileId, VnodeEvents),
    /// Wait for the work behind a Linux `sync_file`.
    Fence(FileId),
    /// Wait until a client opens a named pipe of Windows.
    ConnectPipe(FileId),
    /// Disconnect the client of a named pipe of Windows.
    DisconnectPipe(FileId),
}

impl<'env, 'r> Owner<'_, 'env, 'r> {
    /// The operation of the engine, without any effect yet.
    pub(super) fn device_op(
        &mut self,
        operation: DeviceOperation,
    ) -> Result<SyscallOp<'env, 'static, Buffers<'r>>, Error> {
        Ok(match operation {
            DeviceOperation::Serial(file, control) => {
                SyscallOp::SerialControl { target: self.target(file)?, control }
            }
            DeviceOperation::Drain(file) => SyscallOp::SerialDrain { target: self.target(file)? },
            DeviceOperation::WaitSerial(file, events) => {
                SyscallOp::SerialWait { target: self.target(file)?, events }
            }
            DeviceOperation::I2c(file, control) => {
                SyscallOp::I2cControl { target: self.target(file)?, control }
            }
            DeviceOperation::Watch(file, events) => {
                SyscallOp::WatchVnode { target: self.target(file)?, events }
            }
            DeviceOperation::Fence(file) => SyscallOp::FenceWait { target: self.target(file)? },
            DeviceOperation::ConnectPipe(file) => {
                SyscallOp::PipeConnect { target: self.target(file)? }
            }
            DeviceOperation::DisconnectPipe(file) => {
                SyscallOp::PipeDisconnect { target: self.target(file)? }
            }
        })
    }
}
