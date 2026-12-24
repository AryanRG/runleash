//! macOS process enumeration, identity, pipe inspection, and verified signalling
//! (section 4.3; implemented in Milestone 3).

use std::io;

use runleash_core::traits::{
    CommandLine, PipeId, ProbeError, ProcId, ProcInfo, ProcessControl, ProcessTable, RunMarker,
    Signal,
};

/// macOS `ProcessTable` implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsProcessTable;

impl ProcessTable for MacOsProcessTable {
    fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsProcessTable::snapshot not yet implemented",
        ))
    }

    fn lookup(&self, _pid: i32) -> Result<ProcInfo, ProbeError> {
        Err(ProbeError::Other(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsProcessTable::lookup not yet implemented",
        )))
    }

    fn run_marker(&self, _id: ProcId) -> RunMarker {
        RunMarker::Unreadable
    }

    fn holds_pipe(&self, _id: ProcId, _pipes: &[PipeId]) -> Result<bool, ProbeError> {
        Err(ProbeError::Other(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsProcessTable::holds_pipe not yet implemented",
        )))
    }

    fn command(&self, _id: ProcId) -> Option<CommandLine> {
        None
    }
}

/// macOS `ProcessControl` implementation.
#[derive(Clone, Copy, Debug, Default)]
pub struct MacOsProcessControl;

impl ProcessControl for MacOsProcessControl {
    fn signal_group(&self, _pgid: i32, _signal: Signal) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsProcessControl::signal_group not yet implemented",
        ))
    }

    fn signal_process(&self, _id: ProcId, _signal: Signal) -> Result<(), ProbeError> {
        Err(ProbeError::Other(io::Error::new(
            io::ErrorKind::Unsupported,
            "MacOsProcessControl::signal_process not yet implemented",
        )))
    }
}
