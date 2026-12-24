//! Linux process enumeration, identity, pipe inspection, and pidfd signalling
//! (section 4.4; implemented in Milestone 3).

use std::io;

use runleash_core::traits::{
    CommandLine, PipeId, ProbeError, ProcId, ProcInfo, ProcessControl, ProcessTable, RunMarker,
    Signal,
};

/// Linux `ProcessTable` backed by `/proc`.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxProcessTable;

impl ProcessTable for LinuxProcessTable {
    fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "LinuxProcessTable::snapshot not yet implemented",
        ))
    }

    fn lookup(&self, _pid: i32) -> Result<ProcInfo, ProbeError> {
        Err(ProbeError::Other(io::Error::new(
            io::ErrorKind::Unsupported,
            "LinuxProcessTable::lookup not yet implemented",
        )))
    }

    fn run_marker(&self, _id: ProcId) -> RunMarker {
        RunMarker::Unreadable
    }

    fn holds_pipe(&self, _id: ProcId, _pipes: &[PipeId]) -> Result<bool, ProbeError> {
        Err(ProbeError::Other(io::Error::new(
            io::ErrorKind::Unsupported,
            "LinuxProcessTable::holds_pipe not yet implemented",
        )))
    }

    fn command(&self, _id: ProcId) -> Option<CommandLine> {
        None
    }
}

/// Linux `ProcessControl` backed by `pidfd_open`/`pidfd_send_signal` with fallback.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxProcessControl;

impl ProcessControl for LinuxProcessControl {
    fn signal_group(&self, _pgid: i32, _signal: Signal) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "LinuxProcessControl::signal_group not yet implemented",
        ))
    }

    fn signal_process(&self, _id: ProcId, _signal: Signal) -> Result<(), ProbeError> {
        Err(ProbeError::Other(io::Error::new(
            io::ErrorKind::Unsupported,
            "LinuxProcessControl::signal_process not yet implemented",
        )))
    }
}
