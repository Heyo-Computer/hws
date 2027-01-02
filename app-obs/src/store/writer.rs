//! Buffers records per partition and flushes them to parquet.
//!
//! Records arrive interleaved across deployments and, around an hour boundary,
//! across partitions. The writer keeps one buffer per partition and flushes a
//! buffer when it grows past `flush_rows` or has been open longer than
//! `flush_interval` — so a busy deployment produces reasonably sized files while
//! a quiet one still becomes queryable within a bounded delay.
//!
//! Files are written to a temporary name and renamed into place. A reader
//! listing the directory therefore only ever sees complete parquet files, which
//! matters because the query layer lists these directories concurrently with
//! writes and a half-written footer is not a recoverable parse error.

use super::partition::{PartitionError, PartitionKey};
use super::schema::{Record, Table};
use datafusion::arrow::array::{
    ArrayRef, BooleanBuilder, Float64Builder, StringBuilder, TimestampMillisecondBuilder, UInt32Builder,
    UInt64Builder,
};
use datafusion::arrow::datatypes::DataType;
use datafusion::arrow::record_batch::RecordBatch;
use datafusion::parquet::arrow::ArrowWriter;
use datafusion::parquet::basic::Compression;
use datafusion::parquet::file::properties::WriterProperties;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

mod wal;
pub use wal::Journal;

/// The longest a security partition sits unflushed. See [`Writer::interval_for`].
pub const SECURITY_FLUSH: Duration = Duration::from_secs(10);

/// A partition's pending rows.
struct Buffer {
    records: Vec<Record>,
    /// When the first record landed, for the age-based flush.
    opened: Instant,
}

pub struct Writer {
    data_dir: PathBuf,
    buffers: HashMap<PartitionKey, Buffer>,
    flush_rows: usize,
    flush_interval: Duration,
    /// Monotonically increasing suffix, so two files flushed inside the same
    /// millisecond cannot collide.
    sequence: u64,
    // A journal generation writes at most one file per partition. Replaying
    // a partially published checkpoint replaces those same files.
    generation: Option<uuid::Uuid>,
    /// Published for the API to read.
    ///
    /// An atomic rather than sharing the writer behind a lock: the writer runs
    /// alone in the drain task precisely so it never has to synchronise, and a
    /// dashboard poll must not be able to make a parquet flush wait.
    buffered: Arc<AtomicUsize>,
    stats: Option<Arc<crate::ingest::Stats>>,
}

#[derive(Debug)]
pub enum WriteError {
    Partition(PartitionError),
    Arrow(datafusion::arrow::error::ArrowError),
    Parquet(datafusion::parquet::errors::ParquetError),
    Io(std::io::Error),
}

impl std::fmt::Display for WriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Partition(e) => write!(f, "{e}"),
            Self::Arrow(e) => write!(f, "{e}"),
            Self::Parquet(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for WriteError {}

impl From<PartitionError> for WriteError {
    fn from(e: PartitionError) -> Self {
        Self::Partition(e)
    }
}
impl From<datafusion::arrow::error::ArrowError> for WriteError {
    fn from(e: datafusion::arrow::error::ArrowError) -> Self {
        Self::Arrow(e)
    }
}
impl From<datafusion::parquet::errors::ParquetError> for WriteError {
    fn from(e: datafusion::parquet::errors::ParquetError) -> Self {
        Self::Parquet(e)
    }
}
impl From<std::io::Error> for WriteError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl Writer {
    pub fn new(data_dir: impl Into<PathBuf>, flush_rows: usize, flush_interval: Duration) -> Self {
        Self {
            data_dir: data_dir.into(),
            buffers: HashMap::new(),
            // A zero threshold would flush every single row into its own file,
            // which is the small-files problem at its worst.
            flush_rows: flush_rows.max(1),
            flush_interval,
            sequence: 0,
            generation: None,
            buffered: Arc::new(AtomicUsize::new(0)),
            stats: None,
        }
    }

    pub fn with_stats(mut self, stats: Arc<crate::ingest::Stats>) -> Self {
        self.stats = Some(stats);
        self
    }

    /// A handle on the buffered-row count, for whoever reports status.
    pub fn buffered_handle(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.buffered)
    }

    /// Buffer one record, flushing its partition if that fills it.
    ///
    /// A record whose deployment id or timestamp is unusable is rejected here
    /// rather than at ingest, so every path into the writer gets the same
    /// validation.
    pub fn push(&mut self, record: Record) -> Result<(), WriteError> {
        let key = PartitionKey::new(record.table(), record.deployment(), record.ts_millis())
            .inspect_err(|_| {
                if let Some(stats) = &self.stats {
                    stats.flushed(std::slice::from_ref(&record), false);
                }
            })?;

        let buffer = self.buffers.entry(key.clone()).or_insert_with(|| Buffer {
            records: Vec::new(),
            opened: Instant::now(),
        });
        buffer.records.push(record);

        self.buffered.fetch_add(1, Ordering::Relaxed);
        if self.generation.is_none() && buffer.records.len() >= self.flush_rows {
            self.flush_partition(&key)?;
            self.publish();
        }
        Ok(())
    }

    /// Flush partitions whose buffer has been open longer than the interval.
    /// Called on a timer so a low-volume deployment doesn't sit unqueryable.
    #[cfg(test)]
    pub fn flush_expired(&mut self) -> Result<usize, WriteError> {
        let now = Instant::now();
        let expired: Vec<PartitionKey> = self
            .buffers
            .iter()
            .filter(|(k, b)| now.duration_since(b.opened) >= self.interval_for(k.table))
            .map(|(k, _)| k.clone())
            .collect();

        for key in &expired {
            self.flush_partition(key)?;
        }
        self.publish();
        Ok(expired.len())
    }

    /// Flush everything. Used on shutdown, where losing a partial buffer would
    /// mean losing logs that were already acknowledged to the sender.
    pub fn flush_all(&mut self) -> Result<usize, WriteError> {
        let keys: Vec<PartitionKey> = self.buffers.keys().cloned().collect();
        for key in &keys {
            self.flush_partition(key)?;
        }
        self.publish();
        Ok(keys.len())
    }

    /// How long a partition of `table` may sit unflushed.
    ///
    /// Security findings flush within [`SECURITY_FLUSH`] whatever the general
    /// interval: an agent polling for new findings waits out this delay, and
    /// their volume is bounded by app-lb's alert ceiling, so the extra small
    /// files are few and the compactor merges them.
    fn interval_for(&self, table: Table) -> Duration {
        match table {
            Table::Security => self.flush_interval.min(SECURITY_FLUSH),
            _ => self.flush_interval,
        }
    }

    /// Rows sitting in memory, not yet on disk.
    pub fn buffered_rows(&self) -> usize {
        self.buffers.values().map(|b| b.records.len()).sum()
    }

    /// Republish the buffered count.
    ///
    /// Recomputed rather than tracked incrementally: it is a sum over a handful
    /// of open partitions, and a count maintained by hand at every push, flush
    /// and rejection is exactly the kind of thing that drifts and then lies on a
    /// status page.
    fn publish(&self) {
        self.buffered.store(self.buffered_rows(), Ordering::Relaxed);
    }

    fn flush_partition(&mut self, key: &PartitionKey) -> Result<(), WriteError> {
        let Some(buffer) = self.buffers.remove(key) else {
            return Ok(());
        };
        if buffer.records.is_empty() {
            return Ok(());
        }

        let result = self.write_partition(key, &buffer);
        if let Some(stats) = &self.stats {
            stats.flushed(&buffer.records, result.is_ok());
        }
        if result.is_err() {
            self.buffers.insert(key.clone(), buffer);
            self.publish();
        }
        result
    }

    fn write_partition(&mut self, key: &PartitionKey, buffer: &Buffer) -> Result<(), WriteError> {
        let batch = build_batch(key.table, &buffer.records)?;
        let dir = key.dir(&self.data_dir);
        std::fs::create_dir_all(&dir)?;

        self.sequence += 1;
        let stem = match self.generation {
            // An uncertain sync can leave extra complete frames after the
            // checkpointed prefix. Older timestamps there must not rename it.
            Some(id) => format!("{:013x}-wal-{id}", buffer.records[0].ts_millis()),
            None => format!("{:013x}-{:06x}", key_millis(buffer), self.sequence),
        };
        let final_path = dir.join(format!("{stem}.parquet"));
        let tmp_path = dir.join(format!(".{stem}.parquet.tmp"));

        // Zstd over the default snappy: log messages are highly repetitive and
        // this is cold-ish storage that gets scanned far less often than it is
        // written, so trading a little CPU for a much smaller footprint (and
        // fewer bytes to ship to S3 later) is the right side of that deal.
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(Default::default()))
            .build();

        {
            let file = std::fs::File::create(&tmp_path)?;
            let mut writer = ArrowWriter::try_new(&file, key.table.schema(), Some(props))?;
            writer.write(&batch)?;
            // Explicit close so the footer is written and any error surfaces
            // here, while the file is still under its temporary name.
            writer.close()?;
            file.sync_all()?;
        }

        std::fs::rename(&tmp_path, &final_path)?;
        // Persist the rename and any newly created Hive directories before
        // retiring the WAL. The data root is synced by the checkpoint.
        for parent in dir.ancestors().take_while(|p| *p != self.data_dir) {
            std::fs::File::open(parent)?.sync_all()?;
        }
        tracing::debug!(
            path = %final_path.display(),
            rows = batch.num_rows(),
            "flushed partition",
        );
        Ok(())
    }
}

/// A stable, sortable prefix for the file name, taken from the oldest record.
/// Makes a directory listing roughly chronological, which helps when eyeballing
/// storage.
fn key_millis(buffer: &Buffer) -> i64 {
    buffer
        .records
        .iter()
        .map(Record::ts_millis)
        .min()
        .unwrap_or(0)
}

fn build_batch(table: Table, records: &[Record]) -> Result<RecordBatch, WriteError> {
    match table {
        Table::Logs => build_logs_batch(records),
        Table::Metrics => build_metrics_batch(records),
        Table::Security => build_security_batch(records),
    }
}

fn build_security_batch(records: &[Record]) -> Result<RecordBatch, WriteError> {
    let n = records.len();
    let mut ts = TimestampMillisecondBuilder::with_capacity(n);
    let mut ingested = TimestampMillisecondBuilder::with_capacity(n);
    let mut first = TimestampMillisecondBuilder::with_capacity(n);
    let mut event_id = StringBuilder::new();
    let mut seq = UInt64Builder::with_capacity(n);
    let mut rule = StringBuilder::new();
    let mut severity = StringBuilder::new();
    let mut severity_rank = UInt32Builder::with_capacity(n);
    let mut title = StringBuilder::new();
    let mut count = UInt64Builder::with_capacity(n);
    let mut client = StringBuilder::new();
    let mut path = StringBuilder::new();
    let mut technique = StringBuilder::new();
    let mut bot_agent = StringBuilder::new();
    let mut bot_class = StringBuilder::new();
    let mut bot_verification = StringBuilder::new();
    let mut host = StringBuilder::new();
    let mut fields = StringBuilder::new();
    let mut namespace = StringBuilder::new();

    for record in records {
        let Record::Security(r) = record else {
            unreachable!("non-security record in a security partition");
        };
        ts.append_value(r.ts_millis);
        ingested.append_value(r.ingested_ms);
        first.append_value(r.first_ms);
        event_id.append_value(&r.event_id);
        seq.append_value(r.seq);
        rule.append_value(&r.rule);
        severity.append_value(&r.severity);
        severity_rank.append_value(r.severity_rank);
        title.append_value(&r.title);
        count.append_value(r.count);
        client.append_option(r.client.as_deref());
        path.append_option(r.path.as_deref());
        technique.append_option(r.technique.as_deref());
        bot_agent.append_option(r.bot_agent.as_deref());
        bot_class.append_option(r.bot_class.as_deref());
        bot_verification.append_option(r.bot_verification.as_deref());
        host.append_option(r.host.as_deref());
        fields.append_option(r.fields.as_deref());
        namespace.append_option(r.namespace.as_deref());
    }

    let schema = Table::Security.schema();
    let columns: Vec<ArrayRef> = vec![
        with_utc(ts, &schema),
        utc_array(ingested),
        utc_array(first),
        std::sync::Arc::new(event_id.finish()),
        std::sync::Arc::new(seq.finish()),
        std::sync::Arc::new(rule.finish()),
        std::sync::Arc::new(severity.finish()),
        std::sync::Arc::new(severity_rank.finish()),
        std::sync::Arc::new(title.finish()),
        std::sync::Arc::new(count.finish()),
        std::sync::Arc::new(client.finish()),
        std::sync::Arc::new(path.finish()),
        std::sync::Arc::new(technique.finish()),
        std::sync::Arc::new(bot_agent.finish()),
        std::sync::Arc::new(bot_class.finish()),
        std::sync::Arc::new(bot_verification.finish()),
        std::sync::Arc::new(host.finish()),
        std::sync::Arc::new(fields.finish()),
        std::sync::Arc::new(namespace.finish()),
    ];
    Ok(RecordBatch::try_new(schema, columns)?)
}

/// A UTC millisecond array, for timestamp columns other than `ts`.
fn utc_array(mut builder: TimestampMillisecondBuilder) -> ArrayRef {
    std::sync::Arc::new(builder.finish().with_timezone("UTC"))
}

fn build_logs_batch(records: &[Record]) -> Result<RecordBatch, WriteError> {
    let n = records.len();
    let mut ts = TimestampMillisecondBuilder::with_capacity(n);
    let mut backend = StringBuilder::new();
    let mut source = StringBuilder::new();
    let mut level = StringBuilder::new();
    let mut message = StringBuilder::new();
    let mut fields = StringBuilder::new();
    let mut host = StringBuilder::new();
    let mut namespace = StringBuilder::new();
    let mut service = StringBuilder::new();
    let mut environment = StringBuilder::new();
    let mut region = StringBuilder::new();
    let mut trace_id = StringBuilder::new();
    let mut span_id = StringBuilder::new();
    let mut request_id = StringBuilder::new();
    let mut level_resolved = BooleanBuilder::with_capacity(n);

    for record in records {
        let Record::Log(r) = record else {
            // The writer buckets by `Record::table()`, so a mismatch here means
            // that mapping and this one disagree — a bug, not bad input.
            unreachable!("metric record in a logs partition");
        };
        ts.append_value(r.ts_millis);
        backend.append_option(r.backend.as_deref());
        source.append_value(&r.source);
        level.append_option(r.level.as_deref());
        message.append_value(&r.message);
        fields.append_option(r.fields.as_deref());
        host.append_option(r.host.as_deref());
        namespace.append_option(r.namespace.as_deref());
        let target = r.target.as_deref();
        service.append_option(target.map(|t| t.service.as_str()));
        environment.append_option(target.map(|t| t.environment.as_str()));
        region.append_option(target.map(|t| t.region.as_str()));
        trace_id.append_option(r.correlation.trace_id.as_deref());
        span_id.append_option(r.correlation.span_id.as_deref());
        request_id.append_option(r.correlation.request_id.as_deref());
        level_resolved.append_value(r.level_resolved);
    }

    let schema = Table::Logs.schema();
    let columns: Vec<ArrayRef> = vec![
        with_utc(ts, &schema),
        std::sync::Arc::new(backend.finish()),
        std::sync::Arc::new(source.finish()),
        std::sync::Arc::new(level.finish()),
        std::sync::Arc::new(message.finish()),
        std::sync::Arc::new(fields.finish()),
        std::sync::Arc::new(host.finish()),
        std::sync::Arc::new(namespace.finish()),
        Arc::new(service.finish()),
        Arc::new(environment.finish()),
        Arc::new(region.finish()),
        Arc::new(trace_id.finish()),
        Arc::new(span_id.finish()),
        Arc::new(request_id.finish()),
        Arc::new(level_resolved.finish()),
    ];
    Ok(RecordBatch::try_new(schema, columns)?)
}

fn build_metrics_batch(records: &[Record]) -> Result<RecordBatch, WriteError> {
    let n = records.len();
    let mut ts = TimestampMillisecondBuilder::with_capacity(n);
    let mut backend = StringBuilder::new();
    let mut cpu = Float64Builder::with_capacity(n);
    let mut memory = UInt64Builder::with_capacity(n);
    let mut in_flight = UInt32Builder::with_capacity(n);
    let mut ready = UInt32Builder::with_capacity(n);
    let mut pending = UInt32Builder::with_capacity(n);
    let mut draining = UInt32Builder::with_capacity(n);
    let mut requests = UInt64Builder::with_capacity(n);
    let mut errors = UInt64Builder::with_capacity(n);
    let mut p50 = Float64Builder::with_capacity(n);
    let mut p90 = Float64Builder::with_capacity(n);
    let mut p99 = Float64Builder::with_capacity(n);
    let mut latency_count = UInt64Builder::with_capacity(n);
    let mut latency_sum = UInt64Builder::with_capacity(n);
    let mut latency_buckets = StringBuilder::new();
    let mut healthy = UInt32Builder::with_capacity(n);
    let mut namespace = StringBuilder::new();

    for record in records {
        let Record::Metric(r) = record else {
            unreachable!("log record in a metrics partition");
        };
        ts.append_value(r.ts_millis);
        backend.append_option(r.backend.as_deref());
        cpu.append_option(r.cpu_percent);
        memory.append_option(r.memory_bytes);
        in_flight.append_option(r.in_flight);
        ready.append_option(r.ready);
        pending.append_option(r.pending);
        draining.append_option(r.draining);
        requests.append_option(r.requests_total);
        errors.append_option(r.errors_total);
        p50.append_option(r.p50_ms);
        p90.append_option(r.p90_ms);
        p99.append_option(r.p99_ms);
        latency_count.append_option(r.latency_count);
        latency_sum.append_option(r.latency_sum);
        latency_buckets.append_option(r.latency_buckets.as_deref());
        healthy.append_option(r.healthy);
        namespace.append_option(r.namespace.as_deref());
    }

    let schema = Table::Metrics.schema();
    let columns: Vec<ArrayRef> = vec![
        with_utc(ts, &schema),
        std::sync::Arc::new(backend.finish()),
        std::sync::Arc::new(cpu.finish()),
        std::sync::Arc::new(memory.finish()),
        std::sync::Arc::new(in_flight.finish()),
        std::sync::Arc::new(ready.finish()),
        std::sync::Arc::new(pending.finish()),
        std::sync::Arc::new(draining.finish()),
        std::sync::Arc::new(requests.finish()),
        std::sync::Arc::new(errors.finish()),
        std::sync::Arc::new(p50.finish()),
        std::sync::Arc::new(p90.finish()),
        std::sync::Arc::new(p99.finish()),
        std::sync::Arc::new(latency_count.finish()),
        std::sync::Arc::new(latency_sum.finish()),
        std::sync::Arc::new(namespace.finish()),
        std::sync::Arc::new(latency_buckets.finish()),
        std::sync::Arc::new(healthy.finish()),
    ];
    Ok(RecordBatch::try_new(schema, columns)?)
}

/// Stamp the timezone from the schema onto the timestamp array.
///
/// The builder produces a naive `Timestamp(Millisecond, None)`; the schema
/// declares `Some("UTC")`, and `RecordBatch::try_new` rejects the mismatch. The
/// underlying values are already UTC millis, so this is a metadata cast only.
fn with_utc(
    mut builder: TimestampMillisecondBuilder,
    schema: &datafusion::arrow::datatypes::Schema,
) -> ArrayRef {
    let array = builder.finish();
    match schema.field_with_name("ts").map(|f| f.data_type().clone()) {
        Ok(DataType::Timestamp(_, Some(tz))) => std::sync::Arc::new(array.with_timezone(tz)),
        _ => std::sync::Arc::new(array),
    }
}

/// List the parquet files in a directory, ignoring in-progress temporaries.
// The filtering here is what keeps a half-written file from reaching a reader,
// so the query layer and the compaction step both go through it.
pub fn parquet_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "parquet"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::schema::{LogRecord, MetricRecord};
    use datafusion::parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;

    const TS: i64 = 1_785_260_096_000; // 2026-07-28T17:34:56Z

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("app-obs-writer-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn log(deployment: &str, ts: i64, message: &str) -> Record {
        Record::Log(LogRecord {
            level_resolved: true,
            target: None,
            correlation: Default::default(),
            ts_millis: ts,
            deployment: deployment.into(),
            backend: Some("sb-abc".into()),
            source: "stdout".into(),
            level: Some("info".into()),
            message: message.into(),
            fields: None,
            host: None,
            namespace: None,
        })
    }

    fn metric(deployment: &str, ts: i64, cpu: Option<f64>) -> Record {
        Record::Metric(MetricRecord {
            ts_millis: ts,
            deployment: deployment.into(),
            backend: Some("sb-abc".into()),
            cpu_percent: cpu,
            memory_bytes: Some(1024),
            ..Default::default()
        })
    }

    /// Read every row back out of a partition directory.
    fn read_rows(dir: &Path) -> usize {
        parquet_files(dir)
            .iter()
            .map(|path| {
                let file = std::fs::File::open(path).unwrap();
                ParquetRecordBatchReaderBuilder::try_new(file)
                    .unwrap()
                    .build()
                    .unwrap()
                    .map(|b| b.unwrap().num_rows())
                    .sum::<usize>()
            })
            .sum()
    }

    #[test]
    fn restart_replays_only_complete_frames_and_reuses_published_files() {
        use std::fs;
        let dir = tmpdir("replay");
        fs::create_dir_all(&dir).unwrap();
        let (sink, mut rx) = crate::ingest::Sink::bounded(8, 8192);
        let open = || Journal::open(Writer::new(&dir, 8, Duration::from_secs(60))
            .with_stats(sink.stats()), 8192, 0, u32::MAX);
        let mut journal = open().unwrap();
        assert!(open().is_err(), "another writer cannot replay an active WAL");
        for row in [log("web", TS, "one"), metric("db", TS, Some(3.5))] {
            assert!(sink.send(row));
            journal.commit(&mut vec![rx.try_recv().unwrap()]).unwrap();
        }
        let wal = fs::read_dir(&dir).unwrap().next().unwrap().unwrap().path();
        let prefix = fs::read(&wal).unwrap();
        assert!(sink.send(log("web", TS - 1, "two")));
        journal.commit(&mut vec![rx.try_recv().unwrap()]).unwrap();
        let mut bytes = fs::read(&wal).unwrap();
        let logs = PartitionKey::new(Table::Logs, "web", TS).unwrap().dir(&dir);
        let metrics = PartitionKey::new(Table::Metrics, "db", TS).unwrap().dir(&dir);
        assert_eq!(read_rows(&logs), 0);
        drop(journal); // no shutdown flush
        // Simulate publishing only the confirmed prefix before a crash.
        fs::write(&wal, prefix).unwrap();
        drop(open().unwrap());
        assert_eq!(read_rows(&logs), 1);
        bytes.extend_from_within(..15); // torn final payload
        fs::write(&wal, &bytes).unwrap();
        drop(open().unwrap());
        assert_eq!(read_rows(&logs), 2);
        assert_eq!(read_rows(&metrics), 1);
        assert!(!wal.exists());
        // Crash after rename but before retiring the WAL.
        fs::write(&wal, &bytes).unwrap();
        drop(open().unwrap());
        assert_eq!(read_rows(&logs), 2);
        assert_eq!(read_rows(&metrics), 1);
        bytes[14] ^= 1;
        fs::write(&wal, &bytes).unwrap();
        assert!(open().is_err());
        assert_eq!(fs::read(&wal).unwrap(), bytes);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn failed_checkpoint_keeps_acknowledged_rows_and_bounds_the_queue() {
        use std::fs;
        let dir = tmpdir("blocked");
        fs::create_dir_all(&dir).unwrap();
        let size = serde_json::to_vec(&log("web", TS, "one")).unwrap().len();
        let (sink, mut rx) = crate::ingest::Sink::bounded(8, size as u32);
        let mut journal = Journal::open(Writer::new(&dir, 8, Duration::from_secs(60))
            .with_stats(sink.stats()), (size + 12) as u64, 0, u32::MAX).unwrap();
        assert!(sink.send(log("web", TS, "one")));
        assert!(!sink.send(log("web", TS, "two")));
        journal.commit(&mut vec![rx.try_recv().unwrap()]).unwrap();
        fs::write(dir.join("logs"), b"not a directory").unwrap();
        for _ in 0..2 {
            assert!(sink.send(log("web", TS, "two")));
            assert!(journal.commit(&mut vec![rx.try_recv().unwrap()]).is_err());
        }
        assert_eq!(sink.durability()["checkpoint_failed"], 1);
        assert_eq!(sink.durability()["wal_failed"], 2);
        assert_eq!(sink.durability()["queue_bytes"], 0);
        fs::remove_file(dir.join("logs")).unwrap();
        journal.flush_expired().unwrap();
        assert_eq!(read_rows(&PartitionKey::new(Table::Logs, "web", TS).unwrap().dir(&dir)), 1);
        assert_eq!(sink.durability()["wal_bytes"], 0);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rows_round_trip_through_parquet() {
        let dir = tmpdir("roundtrip");
        let mut writer = Writer::new(&dir, 2, Duration::from_secs(3600));

        writer.push(log("demo", TS, "first")).unwrap();
        writer.push(log("demo", TS, "second")).unwrap();
        // Two rows hit flush_rows, so the partition is already on disk.

        let partition = PartitionKey::new(Table::Logs, "demo", TS)
            .unwrap()
            .dir(&dir);
        assert_eq!(read_rows(&partition), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn values_survive_the_round_trip() {
        let dir = tmpdir("values");
        let mut writer = Writer::new(&dir, 1, Duration::from_secs(3600));
        writer.push(log("demo", TS, "hello world")).unwrap();

        let partition = PartitionKey::new(Table::Logs, "demo", TS)
            .unwrap()
            .dir(&dir);
        let path = &parquet_files(&partition)[0];
        let file = std::fs::File::open(path).unwrap();
        let batch = ParquetRecordBatchReaderBuilder::try_new(file)
            .unwrap()
            .build()
            .unwrap()
            .next()
            .unwrap()
            .unwrap();

        use datafusion::arrow::array::StringArray;
        let messages = batch
            .column_by_name("message")
            .unwrap()
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert_eq!(messages.value(0), "hello world");

        // A UTC-stamped timestamp column, not a naive one.
        assert_eq!(
            batch.schema().field_with_name("ts").unwrap().data_type(),
            &DataType::Timestamp(
                datafusion::arrow::datatypes::TimeUnit::Millisecond,
                Some("UTC".into())
            ),
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn records_are_split_across_partitions() {
        let dir = tmpdir("split");
        let mut writer = Writer::new(&dir, 1000, Duration::from_secs(3600));

        // Same deployment, one hour apart, plus a second deployment.
        writer.push(log("demo", TS, "a")).unwrap();
        writer.push(log("demo", TS + 3_600_000, "b")).unwrap();
        writer.push(log("other", TS, "c")).unwrap();
        assert_eq!(writer.buffered_rows(), 3);
        writer.flush_all().unwrap();

        for (deployment, ts) in [("demo", TS), ("demo", TS + 3_600_000), ("other", TS)] {
            let partition = PartitionKey::new(Table::Logs, deployment, ts)
                .unwrap()
                .dir(&dir);
            assert_eq!(read_rows(&partition), 1, "{deployment} at {ts}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn metrics_keep_nulls_distinct_from_zero() {
        // "not reported" and "measured as zero" mean different things on a
        // chart, so an absent sample must stay null rather than becoming 0.0.
        let dir = tmpdir("nulls");
        let mut writer = Writer::new(&dir, 1, Duration::from_secs(3600));
        writer.push(metric("demo", TS, None)).unwrap();

        let partition = PartitionKey::new(Table::Metrics, "demo", TS)
            .unwrap()
            .dir(&dir);
        let file = std::fs::File::open(&parquet_files(&partition)[0]).unwrap();
        let batch = ParquetRecordBatchReaderBuilder::try_new(file)
            .unwrap()
            .build()
            .unwrap()
            .next()
            .unwrap()
            .unwrap();

        let cpu = batch.column_by_name("cpu_percent").unwrap();
        assert_eq!(cpu.null_count(), 1, "an unreported CPU sample must be null");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn age_based_flush_only_takes_expired_partitions() {
        let dir = tmpdir("expiry");
        let mut writer = Writer::new(&dir, 1000, Duration::ZERO);
        writer.push(log("demo", TS, "a")).unwrap();
        assert_eq!(writer.flush_expired().unwrap(), 1);
        assert_eq!(writer.buffered_rows(), 0);

        let mut patient = Writer::new(&dir, 1000, Duration::from_secs(3600));
        patient.push(log("demo", TS, "b")).unwrap();
        assert_eq!(patient.flush_expired().unwrap(), 0, "still young");
        assert_eq!(patient.buffered_rows(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bad_deployment_id_is_rejected_before_any_file_is_created() {
        let dir = tmpdir("badid");
        let mut writer = Writer::new(&dir, 1, Duration::from_secs(3600));
        assert!(writer.push(log("../escape", TS, "x")).is_err());
        assert!(
            !dir.join("logs").exists(),
            "a rejected record must not create directories",
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn temporary_files_are_never_listed_as_parquet() {
        // The query layer lists these directories while writes are in flight;
        // a partial file surfacing as readable is an unrecoverable parse error.
        let dir = tmpdir("tmpfiles");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(".x.parquet.tmp"), b"partial").unwrap();
        std::fs::write(dir.join("good.parquet"), b"").unwrap();

        let listed = parquet_files(&dir);
        assert_eq!(listed.len(), 1);
        assert!(listed[0].ends_with("good.parquet"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
