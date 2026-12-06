//! Architecture-agnostic trace ingestion, deduplication, and control-flow
//! recovery for trace-guided static recompilation.
//!
//! [`TraceDatabase`] merges one or more emulator traces and runtime fallback
//! miss logs into a deterministic knowledge base, then synthesizes an
//! [`AnalysisReport`] of discovered functions, indirect call targets, jump
//! tables, dynamic overlays, and syscall sites.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use recomp_trace_format::{Architecture, EventKind, TraceEvent, TraceFile};

/// Errors returned by [`TraceDatabase`] operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreError {
    /// Attempted to merge traces recorded for incompatible guest architectures.
    ArchitectureMismatch {
        /// Architecture currently stored in the database.
        expected: Architecture,
        /// Architecture encountered in the incoming trace.
        found: Architecture,
    },
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ArchitectureMismatch { expected, found } => write!(
                f,
                "cannot merge trace for architecture '{found}' into database for '{expected}'"
            ),
        }
    }
}

impl std::error::Error for CoreError {}

/// A dynamic code overlay observed at runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OverlayRegion {
    /// Guest virtual load address.
    pub base_addr: u64,
    /// Size of the loaded overlay in bytes.
    pub size: u64,
    /// FNV-1a 32-bit hash of the loaded code bytes.
    pub content_hash: u32,
}

impl OverlayRegion {
    /// Returns the exclusive upper guest virtual address of this overlay.
    pub const fn end_addr(self) -> u64 {
        self.base_addr.saturating_add(self.size)
    }

    /// Returns `true` if `addr` lies within `[base_addr, base_addr + size)`.
    pub const fn contains(self, addr: u64) -> bool {
        addr >= self.base_addr && addr < self.end_addr()
    }
}

/// A recovered indirect branch site (typically a compiled `switch` jump table
/// or indirect tail call).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JumpTableCandidate {
    /// Address of the indirect branch instruction (e.g. MIPS `JR`).
    pub branch_pc: u64,
    /// Sorted, deduplicated set of observed branch target addresses.
    pub targets: Vec<u64>,
}

/// A guest syscall invocation site observed at runtime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyscallSite {
    /// Program counter of the syscall instruction.
    pub callsite_pc: u64,
    /// Distinct syscall numbers observed at this site.
    pub syscall_ids: Vec<u64>,
}

/// High-level summary of control-flow facts extracted from one or more traces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnalysisReport {
    /// Target guest architecture.
    pub architecture: Architecture,
    /// Total raw trace events ingested before deduplication.
    pub total_events_ingested: u64,
    /// All discovered function entry points (direct calls, indirect calls, and fallback misses).
    pub discovered_functions: BTreeSet<u64>,
    /// Function targets discovered via indirect calls or runtime fallback misses.
    pub indirect_entry_points: BTreeSet<u64>,
    /// Recovered indirect branch sites and their target sets.
    pub jump_tables: Vec<JumpTableCandidate>,
    /// Distinct dynamic overlays observed during execution.
    pub overlays: Vec<OverlayRegion>,
    /// Observed guest OS syscall sites.
    pub syscall_sites: Vec<SyscallSite>,
    /// Unresolved cold-path misses captured by the recompiled runtime fallback.
    pub fallback_miss_count: usize,
}

/// Deterministic, mergeable database of runtime control-flow observations.
#[derive(Debug, Clone)]
pub struct TraceDatabase {
    architecture: Architecture,
    total_events_ingested: u64,
    direct_calls: BTreeMap<u64, BTreeSet<u64>>,
    indirect_calls: BTreeMap<u64, BTreeSet<u64>>,
    indirect_branches: BTreeMap<u64, BTreeSet<u64>>,
    function_returns: BTreeSet<u64>,
    overlays: BTreeSet<OverlayRegion>,
    syscalls: BTreeMap<u64, BTreeSet<u64>>,
    fallback_misses: BTreeMap<u64, BTreeSet<u64>>,
}

impl TraceDatabase {
    /// Creates an empty [`TraceDatabase`] for the given guest architecture.
    pub const fn new(architecture: Architecture) -> Self {
        Self {
            architecture,
            total_events_ingested: 0,
            direct_calls: BTreeMap::new(),
            indirect_calls: BTreeMap::new(),
            indirect_branches: BTreeMap::new(),
            function_returns: BTreeSet::new(),
            overlays: BTreeSet::new(),
            syscalls: BTreeMap::new(),
            fallback_misses: BTreeMap::new(),
        }
    }

    /// Returns the guest architecture tracked by this database.
    pub const fn architecture(&self) -> Architecture {
        self.architecture
    }

    /// Returns the total count of raw events ingested across all traces.
    pub const fn total_events_ingested(&self) -> u64 {
        self.total_events_ingested
    }

    /// Ingests all events from `trace`, deduplicating into deterministic maps.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::ArchitectureMismatch`] if `trace` has a different
    /// non-generic architecture than this database.
    pub fn ingest(&mut self, trace: &TraceFile) -> Result<(), CoreError> {
        if self.architecture == Architecture::Generic {
            self.architecture = trace.header.architecture;
        } else if trace.header.architecture != Architecture::Generic
            && trace.header.architecture != self.architecture
        {
            return Err(CoreError::ArchitectureMismatch {
                expected: self.architecture,
                found: trace.header.architecture,
            });
        }

        for ev in &trace.events {
            self.ingest_event(*ev);
        }
        Ok(())
    }

    /// Ingests a single [`TraceEvent`].
    pub fn ingest_event(&mut self, event: TraceEvent) {
        self.total_events_ingested = self.total_events_ingested.saturating_add(1);
        match event.kind {
            EventKind::DirectCall => {
                let _ = self
                    .direct_calls
                    .entry(event.src_pc)
                    .or_default()
                    .insert(event.dst_pc);
            }
            EventKind::IndirectCall => {
                let _ = self
                    .indirect_calls
                    .entry(event.src_pc)
                    .or_default()
                    .insert(event.dst_pc);
            }
            EventKind::IndirectBranch => {
                let _ = self
                    .indirect_branches
                    .entry(event.src_pc)
                    .or_default()
                    .insert(event.dst_pc);
            }
            EventKind::FunctionReturn => {
                let _ = self.function_returns.insert(event.src_pc);
            }
            EventKind::OverlayLoad => {
                let _ = self.overlays.insert(OverlayRegion {
                    base_addr: event.src_pc,
                    size: event.dst_pc,
                    content_hash: event.aux,
                });
            }
            EventKind::Syscall => {
                let _ = self
                    .syscalls
                    .entry(event.src_pc)
                    .or_default()
                    .insert(event.dst_pc);
            }
            EventKind::FallbackMiss => {
                let _ = self
                    .fallback_misses
                    .entry(event.src_pc)
                    .or_default()
                    .insert(event.dst_pc);
            }
        }
    }

    /// Produces a deterministic [`AnalysisReport`] from all ingested traces.
    pub fn analyze(&self) -> AnalysisReport {
        let mut discovered_functions = BTreeSet::new();
        let mut indirect_entry_points = BTreeSet::new();

        for targets in self.direct_calls.values() {
            for &target in targets {
                let _ = discovered_functions.insert(target);
            }
        }

        for targets in self.indirect_calls.values() {
            for &target in targets {
                let _ = discovered_functions.insert(target);
                let _ = indirect_entry_points.insert(target);
            }
        }

        let mut fallback_miss_count = 0usize;
        for targets in self.fallback_misses.values() {
            for &target in targets {
                fallback_miss_count += 1;
                let _ = discovered_functions.insert(target);
                let _ = indirect_entry_points.insert(target);
            }
        }

        let jump_tables = self
            .indirect_branches
            .iter()
            .map(|(&branch_pc, targets)| JumpTableCandidate {
                branch_pc,
                targets: targets.iter().copied().collect(),
            })
            .collect();

        let overlays = self.overlays.iter().copied().collect();

        let syscall_sites = self
            .syscalls
            .iter()
            .map(|(&callsite_pc, ids)| SyscallSite {
                callsite_pc,
                syscall_ids: ids.iter().copied().collect(),
            })
            .collect();

        AnalysisReport {
            architecture: self.architecture,
            total_events_ingested: self.total_events_ingested,
            discovered_functions,
            indirect_entry_points,
            jump_tables,
            overlays,
            syscall_sites,
            fallback_miss_count,
        }
    }

    /// Serializes the deduplicated database back into a compact canonical [`TraceFile`].
    pub fn to_deduplicated_trace(&self) -> TraceFile {
        let mut out = TraceFile::new(self.architecture);

        for (&src, targets) in &self.direct_calls {
            for &dst in targets {
                out.events
                    .push(TraceEvent::new(EventKind::DirectCall, src, dst, 0));
            }
        }
        for (&src, targets) in &self.indirect_calls {
            for &dst in targets {
                out.events
                    .push(TraceEvent::new(EventKind::IndirectCall, src, dst, 0));
            }
        }
        for (&src, targets) in &self.indirect_branches {
            for &dst in targets {
                out.events
                    .push(TraceEvent::new(EventKind::IndirectBranch, src, dst, 0));
            }
        }
        for &ret_pc in &self.function_returns {
            out.events
                .push(TraceEvent::new(EventKind::FunctionReturn, ret_pc, 0, 0));
        }
        for &ov in &self.overlays {
            out.events.push(TraceEvent::new(
                EventKind::OverlayLoad,
                ov.base_addr,
                ov.size,
                ov.content_hash,
            ));
        }
        for (&site, ids) in &self.syscalls {
            for &id in ids {
                out.events
                    .push(TraceEvent::new(EventKind::Syscall, site, id, 0));
            }
        }
        for (&src, targets) in &self.fallback_misses {
            for &dst in targets {
                out.events
                    .push(TraceEvent::new(EventKind::FallbackMiss, src, dst, 0));
            }
        }

        out
    }

    /// Returns a read-only view of observed function return addresses.
    pub const fn function_returns(&self) -> &BTreeSet<u64> {
        &self.function_returns
    }

    /// Returns a read-only view of observed indirect call sites (`callsite_pc -> targets`).
    pub const fn indirect_calls(&self) -> &BTreeMap<u64, BTreeSet<u64>> {
        &self.indirect_calls
    }

    /// Returns a read-only view of observed indirect branch sites (`branch_pc -> targets`).
    pub const fn indirect_branches(&self) -> &BTreeMap<u64, BTreeSet<u64>> {
        &self.indirect_branches
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deduplicates_and_recovers_indirect_targets() {
        let mut t1 = TraceFile::new(Architecture::MipsR5900);
        t1.events.push(TraceEvent::new(
            EventKind::DirectCall,
            0x0010_0100,
            0x0010_1000,
            0,
        ));
        t1.events.push(TraceEvent::new(
            EventKind::DirectCall,
            0x0010_0100,
            0x0010_1000,
            0,
        ));
        t1.events.push(TraceEvent::new(
            EventKind::IndirectBranch,
            0x0010_1040,
            0x0010_1080,
            2,
        ));
        t1.events.push(TraceEvent::new(
            EventKind::IndirectBranch,
            0x0010_1040,
            0x0010_10C0,
            2,
        ));

        let mut t2 = TraceFile::new(Architecture::MipsR5900);
        t2.events.push(TraceEvent::new(
            EventKind::FallbackMiss,
            0x0010_1200,
            0x0010_5000,
            1,
        ));

        let mut db = TraceDatabase::new(Architecture::MipsR5900);
        assert!(db.ingest(&t1).is_ok());
        assert!(db.ingest(&t2).is_ok());

        let report = db.analyze();
        assert_eq!(report.total_events_ingested, 5);
        assert!(report.discovered_functions.contains(&0x0010_1000));
        assert!(report.discovered_functions.contains(&0x0010_5000));
        assert!(report.indirect_entry_points.contains(&0x0010_5000));
        assert_eq!(report.jump_tables.len(), 1);
        assert_eq!(report.jump_tables[0].targets, vec![0x0010_1080, 0x0010_10C0]);

        let merged = db.to_deduplicated_trace();
        assert_eq!(merged.events.len(), 4);
    }

    #[test]
    fn rejects_mismatched_architecture() {
        let mut db = TraceDatabase::new(Architecture::MipsR5900);
        let gc_trace = TraceFile::new(Architecture::PowerPcGekko);
        let res = db.ingest(&gc_trace);
        assert!(matches!(res, Err(CoreError::ArchitectureMismatch { .. })));
    }
}
