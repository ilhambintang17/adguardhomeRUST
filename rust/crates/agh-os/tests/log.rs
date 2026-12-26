//! When lines of the log reach the output.

#![expect(
    clippy::unwrap_used,
    reason = "the helpers of the test fail it, like the tests themselves"
)]

use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::Duration;

use agh_os::log::{self, Config, Level, Logger, Output, Timestamps};

/// An output that can be slow or stopped.
#[derive(Clone, Default)]
struct Sink(Arc<SinkState>);

#[derive(Default)]
struct SinkState {
    data: Mutex<Vec<u8>>,
    delay: Duration,
    is_stopped: Mutex<bool>,
    started: Condvar,
}

impl Sink {
    fn slow(delay: Duration) -> Self {
        Self(Arc::new(SinkState {
            delay,
            ..SinkState::default()
        }))
    }

    fn set_stopped(&self, is_stopped: bool) {
        *self.0.is_stopped.lock().unwrap() = is_stopped;
        self.0.started.notify_all();
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.data.lock().unwrap().clone()).unwrap()
    }

    fn logger(&self) -> Logger {
        Logger::new(Config {
            level: Level::Info,
            timestamps: Timestamps::None,
            output: Output::Writer(Box::new(self.clone())),
            ..Config::default()
        })
        .unwrap()
    }
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut is_stopped = self.0.is_stopped.lock().unwrap();
        while *is_stopped {
            is_stopped = self.0.started.wait(is_stopped).unwrap();
        }
        drop(is_stopped);

        std::thread::sleep(self.0.delay);
        self.0.data.lock().unwrap().extend_from_slice(buf);

        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn flush_returns_under_steady_logging() {
    let sink = Sink::slow(Duration::from_millis(1));
    let l = sink.logger();
    let stop = Arc::new(AtomicBool::new(false));
    let writer = std::thread::spawn({
        let (l, stop) = (l.clone(), Arc::clone(&stop));

        move || {
            // Long lines, so that a full queue has few of them.
            let text = "x".repeat(4000);
            while !stop.load(Ordering::Relaxed) {
                log::info!(l, &text);
            }
        }
    });
    std::thread::sleep(Duration::from_millis(20));

    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        log::info!(l, "marker");
        l.flush();
        tx.send(()).unwrap();
    });
    let res = rx.recv_timeout(Duration::from_secs(20));
    let has_marker = sink.text().contains("marker");
    stop.store(true, Ordering::Relaxed);
    writer.join().unwrap();

    assert!(res.is_ok(), "flush hangs");
    assert!(has_marker);
}

#[test]
fn errors_are_written_at_once() {
    let sink = Sink::slow(Duration::from_millis(20));
    let l = sink.logger();
    log::info!(l, "before");
    log::error!(l, "failure");

    assert_eq!(sink.text(), "[info] before\n[error] failure\n");
}

#[test]
fn guard_flushes_despite_other_clones() {
    let sink = Sink::slow(Duration::from_millis(100));
    let l = sink.logger();
    // A task that never ends keeps its clone.
    std::mem::forget(l.clone());

    let guard = l.flush_guard();
    log::info!(l, "last words");
    drop(l);
    drop(guard);

    assert_eq!(sink.text(), "[info] last words\n");
}

#[test]
fn panic_flushes() {
    let sink = Sink::slow(Duration::from_millis(100));
    let l = sink.logger();
    let _guard = l.flush_guard();

    let res = std::thread::spawn(move || {
        log::info!(l, "before the panic");
        panic!("expected by the test");
    })
    .join();

    assert!(res.is_err());
    assert_eq!(sink.text(), "[info] before the panic\n");
}

#[test]
fn stopped_output_does_not_stop_the_runtime() {
    const LINES: usize = 3 * log::MAX_QUEUED / 1000;

    let sink = Sink::default();
    sink.set_stopped(true);
    let l = sink.logger();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    rt.spawn({
        let l = l.clone();

        async move {
            let text = "x".repeat(1000);
            for _ in 0..LINES {
                log::info!(l, &text);
            }
            // An error waits only for a short time.
            log::error!(l, "failure");
            tx.send(()).unwrap();
        }
    });
    let res = rx.recv_timeout(Duration::from_secs(20));
    sink.set_stopped(false);
    assert!(res.is_ok(), "the worker is blocked");
    l.flush();

    let text = sink.text();
    let written = text.lines().filter(|s| s.starts_with("[info] x")).count();
    let dropped: usize = text
        .lines()
        .filter_map(|s| s.strip_prefix("[error] log: dropped ")?.split(' ').next())
        .map(|n| n.parse::<usize>().unwrap())
        .sum();
    let errors = text.lines().filter(|s| *s == "[error] failure").count();

    assert!(dropped > 0, "nothing was dropped");
    assert_eq!(written + errors + dropped, LINES + 1);
}

/// Without a runtime there is nothing to protect, so no line is lost.
#[test]
fn threads_wait_for_the_output() {
    const LINES: usize = 3 * log::MAX_QUEUED / 1000;

    let sink = Sink::default();
    sink.set_stopped(true);
    let l = sink.logger();
    let writer = std::thread::spawn(move || {
        let text = "x".repeat(1000);
        for _ in 0..LINES {
            log::info!(l, &text);
        }
    });
    std::thread::sleep(Duration::from_millis(200));
    assert!(!writer.is_finished());

    sink.set_stopped(false);
    writer.join().unwrap();

    assert_eq!(sink.text().lines().count(), LINES);
}
