//! One bounded generation at a time. Never append to a generation once any
//! part of it might be visible as Parquet, including after a restart.
use super::{Record, WriteError, Writer};
use crate::ingest::{Queued, Stats};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::{Arc, atomic::Ordering::Relaxed};
use uuid::Uuid;

// Length, its complement (detect damaged lengths), and payload CRC32.
const HEADER: usize = 12;

pub struct Journal {
    writer: Writer,
    root: File,
    file: Option<File>,
    bytes: u64,
    limit: u64,
    reserve: u64,
    sealed: bool,
    stats: Arc<Stats>,
}

impl Journal {
    pub fn max_payload(limit: u64) -> u32 {
        limit.saturating_sub(HEADER as u64).min(u32::MAX as u64) as u32
    }

    pub fn open(writer: Writer, limit: u64, reserve: u64, retain_days: u32) -> Result<Self, WriteError> {
        let root = File::open(&writer.data_dir)?;
        root.try_lock().map_err(io::Error::from)?;
        let stats = writer.stats.clone().expect("journal requires collector statistics");
        let mut journal = Self {
            writer, root, file: None, bytes: 0, limit, reserve, sealed: false, stats,
        };
        for entry in fs::read_dir(&journal.writer.data_dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|s| s.strip_prefix(".hmonitor-"))
                .and_then(|s| s.strip_suffix(".wal")) else { continue };
            let generation = Uuid::parse_str(id).map_err(|_| io::Error::other("invalid WAL name"))?;
            if id != generation.to_string() || !entry.file_type()?.is_file() {
                return Err(io::Error::other("invalid WAL file").into());
            }
            journal.writer.generation = Some(generation);
            journal.replay(File::open(entry.path())?, retain_days)?;
            journal.flush_all()?;
        }
        Ok(journal)
    }

    fn replay(&mut self, file: File, retain_days: u32) -> Result<(), WriteError> {
        let mut remaining = file.metadata()?.len();
        if remaining > self.limit {
            return Err(io::Error::other("existing WAL exceeds APP_OBS_WAL_BYTES; restore previous limit for recovery").into());
        }
        let today = chrono::Utc::now().date_naive();
        let mut reader = BufReader::new(file);
        while remaining >= HEADER as u64 {
            let mut header = [0; HEADER];
            reader.read_exact(&mut header)?;
            let len = u32::from_le_bytes(header[..4].try_into().unwrap());
            if !len != u32::from_le_bytes(header[4..8].try_into().unwrap()) {
                return Err(io::Error::other("corrupt WAL frame length").into());
            }
            let size = u64::from(len) + HEADER as u64;
            if remaining < size { break; }
            let mut payload = vec![0; len as usize];
            reader.read_exact(&mut payload)?;
            if crc32fast::hash(&payload).to_le_bytes() != header[8..] {
                return Err(io::Error::other("corrupt WAL checksum").into());
            }
            let row: Record = serde_json::from_slice(&payload).map_err(io::Error::other)?;
            let ts = chrono::DateTime::from_timestamp_millis(row.ts_millis())
                .ok_or_else(|| io::Error::other("invalid WAL timestamp"))?;
            if !crate::retention::is_expired(ts.date_naive(), today, retain_days.into()) {
                self.writer.push(row)?;
                self.stats.replayed.fetch_add(1, Relaxed);
            }
            remaining -= size;
        }
        if remaining != 0 {
            tracing::warn!(bytes = remaining, "ignoring incomplete final WAL frame");
        }
        Ok(())
    }

    pub fn commit(&mut self, batch: &mut Vec<Queued>) -> Result<(), WriteError> {
        let before = self.stats.synced.load(Relaxed);
        let result = self.append(batch);
        if result.is_err() {
            let failed = batch.len() as u64 - (self.stats.synced.load(Relaxed) - before);
            self.stats.wal_failed.fetch_add(failed, Relaxed);
            self.stats.dropped.fetch_add(failed, Relaxed);
        }
        // Dropping an unconfirmed sender wakes HTTP with an error. This also
        // releases byte permits on every failure path, including disk full.
        batch.clear();
        result
    }

    fn append(&mut self, mut batch: &mut [Queued]) -> Result<(), WriteError> {
        // Retry a failed checkpoint on the flush timer, never at producer rate.
        if self.sealed {
            return Err(io::Error::other("WAL awaiting checkpoint retry").into());
        }
        while !batch.is_empty() {
            if self.writer.buffered.load(Relaxed) >= self.writer.flush_rows
                || self.bytes + (HEADER + batch[0].payload.len()) as u64 > self.limit {
                self.flush_all()?;
            }
            let mut bytes = 0;
            let mut count = 0;
            for row in batch.iter().take(self.writer.flush_rows - self.writer.buffered.load(Relaxed)) {
                let size = (HEADER + row.payload.len()) as u64;
                if self.bytes + bytes + size > self.limit { break; }
                bytes += size;
                count += 1;
            }
            let space = rustix::fs::fstatvfs(&self.root).map_err(io::Error::from)?;
            if count == 0 || space.f_bavail.saturating_mul(space.f_frsize) < self.reserve.saturating_add(bytes) {
                self.stats.disk_pressure.fetch_add(batch.len() as u64, Relaxed);
                return Err(io::Error::other("WAL byte limit or disk reserve reached").into());
            }
            if self.file.is_none() {
                let id = Uuid::new_v4();
                let path = self.writer.data_dir.join(format!(".hmonitor-{id}.wal"));
                let file = OpenOptions::new().create_new(true).append(true).mode(0o600).open(path)?;
                self.writer.generation = Some(id);
                self.file = Some(file);
                self.sealed = true;
                self.root.sync_all()?;
            }
            let (group, rest) = batch.split_at_mut(count);
            let file = self.file.as_ref().unwrap();
            // No new appends after an uncertain write. A checkpoint can
            // safely retire the prefix already acknowledged and in memory.
            self.sealed = true;
            let mut out = BufWriter::new(file);
            for row in group.iter() {
                let len = row.payload.len() as u32;
                out.write_all(&len.to_le_bytes())?;
                out.write_all(&(!len).to_le_bytes())?;
                out.write_all(&crc32fast::hash(&row.payload).to_le_bytes())?;
                out.write_all(&row.payload)?;
            }
            out.flush()?;
            file.sync_data()?;
            self.bytes += bytes;
            self.stats.wal_bytes.store(self.bytes, Relaxed);
            for row in group {
                self.writer.push(serde_json::from_slice(&row.payload).map_err(io::Error::other)?)?;
                if let Some(ack) = row.ack.take() { let _ = ack.send(()); }
            }
            self.stats.synced.fetch_add(count as u64, Relaxed);
            self.sealed = false;
            batch = rest;
        }
        Ok(())
    }

    pub fn flush_expired(&mut self) -> Result<usize, WriteError> {
        if self.sealed || self.writer.buffered.load(Relaxed) >= self.writer.flush_rows
            || self.writer.buffers.iter().any(|(k, b)| b.opened.elapsed() >= self.writer.interval_for(k.table)) {
            self.flush_all()
        } else {
            Ok(0)
        }
    }

    pub fn flush_all(&mut self) -> Result<usize, WriteError> {
        let Some(id) = self.writer.generation else { return Ok(0) };
        self.sealed = true;
        let result = (|| {
            let n = self.writer.flush_all()?;
            self.root.sync_all()?;
            let path = self.writer.data_dir.join(format!(".hmonitor-{id}.wal"));
            match fs::remove_file(path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                result => result?,
            }
            self.root.sync_all()?;
            Ok(n)
        })();
        if result.is_ok() {
            self.writer.generation = None;
            self.file = None;
            self.bytes = 0;
            self.stats.wal_bytes.store(0, Relaxed);
            self.sealed = false;
        } else {
            self.stats.checkpoint_failed.fetch_add(1, Relaxed);
        }
        result
    }
}
