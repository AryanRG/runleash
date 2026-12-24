//! Fakes for `ProcessTable`, `MemoryProbe`, `ProcessControl`, `LiveRuns`, and `SlotProbe`.

use std::collections::{HashMap, HashSet};
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;

use runleash_core::traits::{
    CommandLine, LiveRuns, MemoryProbe, MemorySample, PipeId, ProbeError, ProcId, ProcInfo,
    ProcessControl, ProcessTable, RunMarker, Signal, SlotCounts, SlotProbe,
};

/// In-memory fake `ProcessTable`.
#[derive(Debug, Default)]
pub struct FakeProcessTable {
    pub procs: HashMap<i32, ProcInfo>,
    pub markers: HashMap<ProcId, RunMarker>,
    pub pipes: HashMap<ProcId, HashSet<PipeId>>,
    pub commands: HashMap<ProcId, CommandLine>,
}

impl FakeProcessTable {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, info: ProcInfo) {
        self.procs.insert(info.id.pid, info);
    }
}

impl ProcessTable for FakeProcessTable {
    fn snapshot(&self) -> io::Result<Vec<ProcInfo>> {
        Ok(self.procs.values().cloned().collect())
    }

    fn lookup(&self, pid: i32) -> Result<ProcInfo, ProbeError> {
        self.procs.get(&pid).cloned().ok_or(ProbeError::Gone)
    }

    fn run_marker(&self, id: ProcId) -> RunMarker {
        self.markers
            .get(&id)
            .cloned()
            .unwrap_or(RunMarker::Unreadable)
    }

    fn holds_pipe(&self, id: ProcId, pipes: &[PipeId]) -> Result<bool, ProbeError> {
        let Some(info) = self.procs.get(&id.pid) else {
            return Err(ProbeError::Gone);
        };
        if info.id != id {
            return Err(ProbeError::Gone);
        }
        let held = self.pipes.get(&id);
        Ok(held.is_some_and(|set| pipes.iter().any(|p| set.contains(p))))
    }

    fn command(&self, id: ProcId) -> Option<CommandLine> {
        self.commands.get(&id).cloned()
    }
}

/// In-memory fake `MemoryProbe`.
#[derive(Debug)]
pub struct FakeMemoryProbe {
    pub probe_name: &'static str,
    pub samples: HashMap<ProcId, Result<MemorySample, io::ErrorKind>>,
}

impl Default for FakeMemoryProbe {
    fn default() -> Self {
        Self {
            probe_name: "fake-memory-probe",
            samples: HashMap::new(),
        }
    }
}

impl MemoryProbe for FakeMemoryProbe {
    fn name(&self) -> &'static str {
        self.probe_name
    }

    fn sample(&self, id: ProcId) -> Result<MemorySample, ProbeError> {
        match self.samples.get(&id) {
            Some(Ok(sample)) => Ok(*sample),
            Some(Err(io::ErrorKind::PermissionDenied)) => Err(ProbeError::Denied),
            Some(Err(kind)) => Err(ProbeError::Other(io::Error::new(*kind, "fake probe error"))),
            None => Err(ProbeError::Gone),
        }
    }
}

/// Recorded signal issued through `FakeProcessControl`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecordedSignal {
    Group { pgid: i32, signal: Signal },
    Process { id: ProcId, signal: Signal },
}

/// Recording fake `ProcessControl`.
#[derive(Debug, Default)]
pub struct FakeProcessControl {
    pub live_ids: HashSet<ProcId>,
    pub sent: Mutex<Vec<RecordedSignal>>,
}

impl FakeProcessControl {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn sent_signals(&self) -> Vec<RecordedSignal> {
        match self.sent.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }
}

impl ProcessControl for FakeProcessControl {
    fn signal_group(&self, pgid: i32, signal: Signal) -> io::Result<()> {
        let mut guard = self
            .sent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push(RecordedSignal::Group { pgid, signal });
        Ok(())
    }

    fn signal_process(&self, id: ProcId, signal: Signal) -> Result<(), ProbeError> {
        if id.start.is_none() {
            return Err(ProbeError::Denied);
        }
        if !self.live_ids.is_empty() && !self.live_ids.contains(&id) {
            return Err(ProbeError::Gone);
        }
        let mut guard = self
            .sent
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push(RecordedSignal::Process { id, signal });
        Ok(())
    }
}

/// In-memory fake `LiveRuns`.
#[derive(Clone, Debug, Default)]
pub struct FakeLiveRuns {
    pub dirs: Vec<PathBuf>,
}

impl LiveRuns for FakeLiveRuns {
    fn working_directories(&self) -> io::Result<Vec<PathBuf>> {
        Ok(self.dirs.clone())
    }
}

/// In-memory fake `SlotProbe`.
#[derive(Clone, Copy, Debug, Default)]
pub struct FakeSlotProbe {
    pub active: usize,
    pub waiting: usize,
}

impl SlotProbe for FakeSlotProbe {
    fn slot_counts(&self, configured_slots: usize) -> io::Result<SlotCounts> {
        Ok(SlotCounts {
            active: self.active,
            total: configured_slots,
            waiting: self.waiting,
        })
    }
}
