//! Persistent display pool with per-interval deltas and inactive-item purge.

use crate::bpf::RawKey;
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub type RowId = RawKey;

/// One entry kept across ticks.
#[derive(Clone)]
pub struct PoolEntry {
    pub pid: u32,
    /// Last active interval's delta — shown in the table.
    pub r: u64,
    pub w: u64,
    pub reads: u64,
    pub writes: u64,
    /// Cumulative totals — written to CSV.
    pub total_r: u64,
    pub total_w: u64,
    pub total_reads: u64,
    pub total_writes: u64,
    pub path: String,
    pub comm: String,
    pub last_seen: Instant,
    pub dimmed: bool,
}

pub type Pool = HashMap<RowId, PoolEntry>;

/// Delta computed for one BPF tick.
pub struct DeltaEntry {
    pub r: u64,
    pub w: u64,
    pub reads: u64,
    pub writes: u64,
    pub path: String,
    pub comm: String,
}

/// Merge `delta` into `pool` and apply dimming / purge based on `now`.
pub fn refresh(
    pool: &mut Pool,
    delta: &HashMap<RowId, DeltaEntry>,
    now: Instant,
    purge_after: Duration,
) {
    for e in pool.values_mut() {
        e.r = 0;
        e.w = 0;
        e.reads = 0;
        e.writes = 0;
        e.dimmed = true;
    }

    for (id, d) in delta {
        let e = pool.entry(*id).or_insert_with(|| PoolEntry {
            pid: id.pid,
            r: 0,
            w: 0,
            reads: 0,
            writes: 0,
            total_r: 0,
            total_w: 0,
            total_reads: 0,
            total_writes: 0,
            path: d.path.clone(),
            comm: d.comm.clone(),
            last_seen: now,
            dimmed: false,
        });
        e.r = d.r;
        e.w = d.w;
        e.reads = d.reads;
        e.writes = d.writes;
        e.total_r = e.total_r.saturating_add(d.r);
        e.total_w = e.total_w.saturating_add(d.w);
        e.total_reads = e.total_reads.saturating_add(d.reads);
        e.total_writes = e.total_writes.saturating_add(d.writes);
        e.last_seen = now;
        e.dimmed = false;
    }

    pool.retain(|_, e| now.duration_since(e.last_seen) < purge_after);
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SortKey {
    Read,
    Write,
    Reads,
    Writes,
    Pid,
    Comm,
    File,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Dir {
    Desc,
    Asc,
}

#[derive(Clone)]
pub struct Sort {
    pub key: SortKey,
    pub dir: Dir,
}

impl Sort {
    pub fn flip(&mut self) {
        self.dir = if self.dir == Dir::Desc {
            Dir::Asc
        } else {
            Dir::Desc
        };
    }
}

#[cfg(test)]
pub fn sorted<'a>(pool: &'a Pool, sort: &Sort) -> Vec<(RowId, &'a PoolEntry)> {
    sorted_filtered(pool, sort, |_| true)
}

pub fn sorted_filtered<'a, F>(
    pool: &'a Pool,
    sort: &Sort,
    mut keep: F,
) -> Vec<(RowId, &'a PoolEntry)>
where
    F: FnMut(&PoolEntry) -> bool,
{
    let mut v: Vec<(RowId, &PoolEntry)> = pool
        .iter()
        .filter_map(|(k, v)| keep(v).then_some((*k, v)))
        .collect();
    let cmp = |a: &PoolEntry, b: &PoolEntry| match sort.key {
        SortKey::Read => a.total_r.cmp(&b.total_r),
        SortKey::Write => a.total_w.cmp(&b.total_w),
        SortKey::Reads => a.total_reads.cmp(&b.total_reads),
        SortKey::Writes => a.total_writes.cmp(&b.total_writes),
        SortKey::Pid => a.pid.cmp(&b.pid),
        SortKey::Comm => a.comm.cmp(&b.comm),
        SortKey::File => a.path.cmp(&b.path),
    };
    match sort.dir {
        Dir::Desc => v.sort_unstable_by(|a, b| cmp(b.1, a.1)),
        Dir::Asc => v.sort_unstable_by(|a, b| cmp(a.1, b.1)),
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_entry(pid: u32, ino: u32, r: u64, w: u64) -> (RowId, PoolEntry) {
        let id = RowId {
            pid,
            inode_lo: ino,
            dev: 0,
        };
        let e = PoolEntry {
            pid,
            r,
            w,
            reads: 0,
            writes: 0,
            total_r: r,
            total_w: w,
            total_reads: 0,
            total_writes: 0,
            path: format!("/f{ino}"),
            comm: "x".into(),
            last_seen: Instant::now(),
            dimmed: false,
        };
        (id, e)
    }

    #[test]
    fn refresh_zeroes_inactive_rate() {
        let now = Instant::now();
        let (id, mut entry) = make_entry(1, 1, 10, 20);
        entry.last_seen = now;
        let mut pool = Pool::from([(id, entry)]);

        refresh(
            &mut pool,
            &HashMap::new(),
            now + Duration::from_secs(1),
            Duration::from_secs(30),
        );

        let entry = &pool[&id];
        assert_eq!((entry.r, entry.w), (0, 0));
        assert_eq!((entry.total_r, entry.total_w), (10, 20));
        assert!(entry.dimmed);
    }

    #[test]
    fn refresh_purges_after_thirty_seconds() {
        let now = Instant::now();
        let (id, mut entry) = make_entry(1, 1, 10, 20);
        entry.last_seen = now;
        let mut pool = Pool::from([(id, entry)]);

        refresh(
            &mut pool,
            &HashMap::new(),
            now + Duration::from_secs(29),
            Duration::from_secs(30),
        );
        assert!(pool.contains_key(&id));

        refresh(
            &mut pool,
            &HashMap::new(),
            now + Duration::from_secs(30),
            Duration::from_secs(30),
        );
        assert!(!pool.contains_key(&id));
    }

    #[test]
    fn refresh_uses_custom_purge_timeout() {
        let now = Instant::now();
        let (id, mut entry) = make_entry(1, 1, 10, 20);
        entry.last_seen = now;
        let mut pool = Pool::from([(id, entry)]);

        refresh(
            &mut pool,
            &HashMap::new(),
            now + Duration::from_secs(4),
            Duration::from_secs(5),
        );
        assert!(pool.contains_key(&id));

        refresh(
            &mut pool,
            &HashMap::new(),
            now + Duration::from_secs(5),
            Duration::from_secs(5),
        );
        assert!(!pool.contains_key(&id));
    }

    #[test]
    fn sorted_desc_by_total_read() {
        let mut pool = Pool::new();
        let (id_a, mut e_a) = make_entry(1, 1, 10, 0);
        let (id_b, mut e_b) = make_entry(2, 2, 999, 0);
        e_a.r = 1000;
        e_b.r = 1;
        pool.insert(id_a, e_a);
        pool.insert(id_b, e_b);
        let s = Sort {
            key: SortKey::Read,
            dir: Dir::Desc,
        };
        let v = sorted(&pool, &s);
        assert_eq!(v[0].1.pid, 2);
        assert_eq!(v[1].1.pid, 1);
    }

    #[test]
    fn sorted_filtered_filters_before_sorting() {
        let mut pool = Pool::new();
        let (id_a, mut e_a) = make_entry(1, 1, 10, 0);
        let (id_b, mut e_b) = make_entry(2, 2, 999, 0);
        e_a.comm = "keep".into();
        e_b.comm = "drop".into();
        pool.insert(id_a, e_a);
        pool.insert(id_b, e_b);
        let s = Sort {
            key: SortKey::Read,
            dir: Dir::Desc,
        };

        let v = sorted_filtered(&pool, &s, |entry| entry.comm == "keep");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].1.pid, 1);
    }
}
