//! The Logs page: what Jiyu's own core and the VPN service's engine say (their LogListener), kept
//! in memory. A file is written only while Write to disk is on: the cores write none (core_json).

use crate::LogRow;
use crate::core::hcore::LogMessage;
use std::collections::VecDeque;
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

/// The cores' log levels (`log-level`), the Level picker's order.
pub const LEVELS: [(&str, &str, &str); 5] =
    [("trace", "Trace", ""), ("debug", "Debug", ""), ("info", "Info", ""), ("warn", "Warning", ""), ("error", "Error", "")];
/// hcore.proto's LogLevel, by number
const NAMES: [&str; 6] = ["TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"];
/// The lines the page keeps; older ones are dropped.
const KEEP: usize = 2000;
/// A file bigger than this when Write to disk starts is moved to jiyu.log.old.
const ROTATE: u64 = 20 << 20;

pub type Shared = Arc<Mutex<Logs>>;

#[derive(Default)]
pub struct Logs {
    // oldest first
    lines: VecDeque<LogRow>,
    file: Option<File>,
    /// lines came or went since the page last showed them
    pub changed: bool,
}

pub fn path() -> PathBuf {
    crate::store::data_dir().join("logs").join("jiyu.log")
}

impl Logs {
    /// A line of source ("core" or "tunnel").
    pub fn push(&mut self, source: &str, m: LogMessage) {
        let stamp = m.time.map(|t| clock(t.seconds)).unwrap_or_default();
        let row = LogRow {
            // the page shows the time only, the file the date too
            time: stamp.get(11..).unwrap_or_default().into(),
            level: NAMES.get(m.level as usize).copied().unwrap_or("INFO").into(),
            source: source.into(),
            message: m.message.trim_end().into(),
        };
        if let Some(f) = &mut self.file {
            let _ = writeln!(f, "{stamp} {}", line(&row));
        }
        if self.lines.len() == KEEP {
            self.lines.pop_front();
        }
        self.lines.push_back(row);
        self.changed = true;
    }

    /// Opens the file, the lines already here written first, or closes it.
    pub fn set_disk(&mut self, on: bool) -> std::io::Result<()> {
        self.file = None;
        if !on {
            return Ok(());
        }
        let path = path();
        std::fs::create_dir_all(path.parent().unwrap())?;
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > ROTATE) {
            std::fs::rename(&path, path.with_extension("log.old"))?;
        }
        // the hosts visited are in it: the user's only
        let mut f = jiyu_net::own_file().create(true).append(true).open(&path)?;
        // the lines already here have their time only
        writeln!(f, "--- Write to disk on: earlier lines of today first ---")?;
        for row in &self.lines {
            writeln!(f, "{} {}", row.time, line(row))?;
        }
        self.file = Some(f);
        Ok(())
    }

    pub fn clear(&mut self) {
        self.lines.clear();
        self.changed = true;
    }

    /// The page's rows, newest first.
    pub fn rows(&self) -> Vec<LogRow> {
        self.lines.iter().rev().cloned().collect()
    }
}

/// Follows one core's log until its stream ends: Jiyu's own core's for as long as it runs, the
/// service's for a connection.
pub async fn follow(stream: Result<tonic::Response<tonic::Streaming<LogMessage>>, tonic::Status>, source: &'static str, logs: Shared) {
    let Ok(res) = stream else { return };
    let mut stream = res.into_inner();
    while let Ok(Some(m)) = stream.message().await {
        logs.lock().unwrap().push(source, m);
    }
}

/// A line of the file without its time.
fn line(row: &LogRow) -> String {
    format!("{:5} {:6} {}", row.level, row.source, row.message)
}

/// Local time, 2026-12-17 14:03:22.
#[cfg(unix)]
fn clock(secs: i64) -> String {
    let t = secs as libc::time_t;
    // SAFETY: localtime_r only writes the tm it is given
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm) };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)
}

#[cfg(windows)]
fn clock(seconds: i64) -> String {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    // tenths of a microsecond since 1601
    let since = (seconds.max(0) as u64 + 11_644_473_600) * 10_000_000;
    let (at, mut utc, mut t) = (FILETIME { dwLowDateTime: since as u32, dwHighDateTime: (since >> 32) as u32 }, SYSTEMTIME::default(), SYSTEMTIME::default());
    // SAFETY: times of ours to read and to write; without a zone, this computer's
    unsafe {
        FileTimeToSystemTime(&at, &mut utc);
        SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut t);
    }
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(level: i32, text: &str) -> LogMessage {
        LogMessage { level, message: text.into(), ..Default::default() }
    }

    #[test]
    fn keeps_the_newest_lines_newest_first() {
        let mut logs = Logs::default();
        for i in 0..KEEP + 5 {
            logs.push("core", msg(2, &format!("line {i}\n")));
        }
        let rows = logs.rows();
        assert_eq!(rows.len(), KEEP);
        assert_eq!(rows[0].message, format!("line {}", KEEP + 4));
        assert_eq!(rows[KEEP - 1].message, "line 5");
        assert_eq!(rows[0].level, "INFO");
        logs.clear();
        assert!(logs.rows().is_empty());
    }

    #[test]
    fn unknown_level_reads_as_info() {
        let mut logs = Logs::default();
        logs.push("tunnel", msg(9, "x"));
        logs.push("tunnel", msg(4, "y"));
        let rows = logs.rows();
        assert_eq!((rows[1].level.as_str(), rows[0].level.as_str()), ("INFO", "ERROR"));
    }
}
