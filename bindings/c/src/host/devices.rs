//! Serial lines, I²C adapters, changes of files, fences, and clients of named pipes.

use charon::error::Error;
use charon::op::{I2cControl, SerialControl, SerialEvents, SyscallOp, VnodeEvents};

use super::{FileId, OperationId, Owner};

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

impl Owner<'_, '_, '_> {
    pub(super) fn submit_device(
        &mut self,
        operation: DeviceOperation,
        tag: u64,
    ) -> Result<OperationId, Error> {
        let op = match operation {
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
        };
        self.start(op, tag)
    }
}
