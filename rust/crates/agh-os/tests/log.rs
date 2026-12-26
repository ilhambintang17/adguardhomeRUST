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

/// More logging tasks than workers, and more than the blocking threads of the
/// runtime, while the output is stopped.
#[test]
fn stopped_output_does_not_stop_the_runtime() {
    const TASKS: usize = 2000;
    const LINES: usize = 5;

    let sink = Sink::default();
    sink.set_stopped(true);
    let l = sink.logger();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_time()
        .build()
        .unwrap();
    let tasks: Vec<_> = (0..TASKS)
        .map(|i| {
            let l = l.clone();
            rt.spawn(async move {
                let text = "x".repeat(1000);
                for _ in 0..LINES {
                    log::info!(l, &text);
                    tokio::task::yield_now().await;
                }
                if i % 100 == 0 {
                    log::error!(l, "failure");
                }
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500));

    let (tx, rx) = mpsc::channel();
    rt.spawn(async move {
        tokio::time::sleep(Duration::from_millis(10)).await;
        tokio::task::spawn_blocking(|| ()).await.unwrap();
        tx.send(()).unwrap();
    });
    let res = rx.recv_timeout(Duration::from_secs(20));
    let blocked = tasks.iter().filter(|t| !t.is_finished()).count();
    sink.set_stopped(false);
    assert!(res.is_ok(), "the runtime is stalled");
    assert!(blocked > 0, "nothing waited for the output");

    rt.block_on(async {
        for task in tasks {
            task.await.unwrap();
        }
    });
    l.flush();
    assert_counts(&sink, TASKS * LINES, TASKS / 100);
}

/// A runtime with one thread has nowhere to move its tasks, so lines wait in the
/// queue.
#[test]
fn stopped_output_on_a_current_thread_runtime() {
    const LINES: usize = 3 * log::MAX_QUEUED / 1000;

    let sink = Sink::default();
    sink.set_stopped(true);
    let l = sink.logger();

    let (tx, rx) = mpsc::channel();
    let thread = std::thread::spawn({
        let l = l.clone();

        move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap();
            rt.block_on(async {
                let text = "x".repeat(1000);
                for _ in 0..LINES {
                    log::info!(l, &text);
                }
                log::error!(l, "failure");
            });
            tx.send(()).unwrap();
        }
    });
    let res = rx.recv_timeout(Duration::from_secs(20));
    sink.set_stopped(false);
    assert!(res.is_ok(), "the runtime is blocked");
    thread.join().unwrap();
    l.flush();
    assert_counts(&sink, LINES, 1);
}

#[test]
fn flush_returns_while_tasks_log() {
    let sink = Sink::slow(Duration::from_millis(1));
    let l = sink.logger();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let (l, stop) = (l.clone(), Arc::clone(&stop));
            rt.spawn(async move {
                let text = "x".repeat(4000);
                while !stop.load(Ordering::Relaxed) {
                    log::info!(l, &text);
                    tokio::task::yield_now().await;
                }
            })
        })
        .collect();
    std::thread::sleep(Duration::from_millis(100));

    let (tx, rx) = mpsc::channel();
    std::thread::spawn({
        let l = l.clone();

        move || {
            log::info!(l, "marker");
            // Flushes like the end of the process does.
            drop(l.flush_guard());
            tx.send(()).unwrap();
        }
    });
    let res = rx.recv_timeout(Duration::from_secs(20));
    let has_marker = sink.text().contains("marker");
    stop.store(true, Ordering::Relaxed);
    rt.block_on(async {
        for task in tasks {
            task.await.unwrap();
        }
    });

    assert!(res.is_ok(), "flush hangs");
    assert!(has_marker);
}

fn assert_counts(sink: &Sink, lines: usize, errors: usize) {
    let text = sink.text();
    let count = |prefix| text.lines().filter(|s| s.starts_with(prefix)).count();
    assert_eq!(count("[info] x"), lines);
    assert_eq!(count("[error] failure"), errors);
    assert_eq!(text.lines().count(), lines + errors, "other lines");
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
