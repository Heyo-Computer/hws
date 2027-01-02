//! Single writer under the manager's instance lock. Only metadata stays in
//! memory during an outage. A different destination must never inherit logs.
use super::Record;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;

const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BATCHES: usize = 4096;

#[derive(Clone)]
pub(super) struct Entry {
    path: PathBuf,
    bytes: u64,
    pub count: usize,
}

impl Entry {
    pub async fn read(&self) -> io::Result<Vec<Record>> {
        let data = tokio::fs::read(&self.path).await?;
        let rows: Vec<Record> = serde_json::from_slice(&data)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if rows.len() != self.count {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(rows)
    }
}

pub(super) struct Spool {
    dir: PathBuf,
    next: u64,
    bytes: u64,
    pub pending: VecDeque<Entry>,
}

impl Spool {
    pub fn open(root: PathBuf, endpoint: &str, host: Option<&str>) -> io::Result<Self> {
        let mut hash = Sha256::new();
        hash.update(endpoint);
        hash.update([0]);
        hash.update(host.unwrap_or_default());
        let dir = root.join(format!("{:x}", hash.finalize()));
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&dir)?;
        File::open(&root)?.sync_all()?;
        File::open(
            root.parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(std::path::Path::new(".")),
        )?
        .sync_all()?;
        let mut spool = Self {
            dir,
            next: 0,
            bytes: 0,
            pending: VecDeque::new(),
        };
        for item in fs::read_dir(&spool.dir)? {
            let item = item?;
            if item.file_name() == "writing" {
                fs::remove_file(item.path())?;
                continue;
            }
            let name = item.file_name();
            let Some((id, count)) = name.to_str().and_then(|n| n.split_once('-')) else {
                continue;
            };
            let (Ok(id), Ok(count)) = (id.parse::<u64>(), count.parse::<usize>()) else {
                continue;
            };
            if !item.file_type()?.is_file() {
                continue;
            }
            let bytes = item.metadata()?.len();
            spool.bytes += bytes;
            spool.next = spool.next.max(id + 1);
            spool.pending.push_back(Entry {
                path: item.path(),
                bytes,
                count,
            });
        }
        spool
            .pending
            .make_contiguous()
            .sort_by(|a, b| a.path.cmp(&b.path));
        Ok(spool)
    }

    pub async fn append(&mut self, rows: Vec<Record>) -> io::Result<()> {
        if self.pending.len() >= MAX_BATCHES {
            return Err(io::Error::other("journal full"));
        }
        let path = self.dir.join(format!("{:020}-{}", self.next, rows.len()));
        let dir = self.dir.clone();
        let available = MAX_BYTES.saturating_sub(self.bytes);
        let entry = tokio::task::spawn_blocking(move || -> io::Result<_> {
            let data = serde_json::to_vec(&rows)?;
            let bytes = data.len() as u64;
            if bytes > available {
                return Err(io::Error::other("journal full"));
            }
            let tmp = dir.join("writing");
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            if let Err(e) = file
                .write_all(&data)
                .and_then(|_| file.sync_all())
                .and_then(|_| fs::rename(&tmp, &path))
            {
                let _ = fs::remove_file(tmp);
                return Err(e);
            }
            Ok(Entry {
                path,
                bytes,
                count: rows.len(),
            })
        })
        .await??;
        self.next += 1;
        self.bytes += entry.bytes;
        self.pending.push_back(entry);
        self.sync().await
    }

    pub async fn sync(&self) -> io::Result<()> {
        tokio::fs::File::open(&self.dir).await?.sync_all().await
    }

    pub async fn retire(&mut self) -> io::Result<()> {
        let entry = self.pending.front().unwrap();
        match tokio::fs::remove_file(&entry.path).await {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        self.sync().await?;
        self.bytes -= entry.bytes;
        self.pending.pop_front();
        Ok(())
    }
}
