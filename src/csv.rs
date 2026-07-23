//! CSV snapshot of the current pool (pressed `s`).

use crate::bpf::RawKey;
use crate::pool::{Pool, PoolEntry};
use anyhow::Result;
use std::io::Write;
use std::path::PathBuf;
use std::time::SystemTime;

/// Write the full pool to `/tmp/filetop-rs-<unix_ts>.csv`, sorted by total
/// bytes descending.  Returns the path that was written.
pub fn dump(pool: &Pool) -> Result<PathBuf> {
    let ts = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs();
    let path = PathBuf::from(format!("/tmp/filetop-rs-{ts}.csv"));
    let mut f = std::fs::File::create(&path)?;

    writeln!(
        f,
        "pid,inode_lo,dev,comm,file,read_bytes,write_bytes,reads,writes,total_bytes,dimmed"
    )?;

    let mut entries: Vec<(&RawKey, &PoolEntry)> = pool.iter().collect();
    entries.sort_unstable_by(|a, b| {
        let ta = a.1.total_r.saturating_add(a.1.total_w);
        let tb = b.1.total_r.saturating_add(b.1.total_w);
        tb.cmp(&ta)
    });

    for (id, e) in entries {
        let dev = format!("{}:{}", (id.dev >> 8) & 0xff, id.dev & 0xff);
        writeln!(
            f,
            "{},{},{},{},{},{},{},{},{},{},{}",
            id.pid,
            id.inode_lo,
            dev,
            csv_field(&e.comm),
            csv_field(&e.path),
            e.total_r,
            e.total_w,
            e.total_reads,
            e.total_writes,
            e.total_r.saturating_add(e.total_w),
            e.dimmed,
        )?;
    }
    f.flush()?;
    Ok(path)
}

fn csv_field(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
