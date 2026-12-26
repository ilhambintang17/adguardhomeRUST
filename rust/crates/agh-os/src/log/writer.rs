//! The queue of lines and the thread that writes them.

use std::io::{self, Write as _};
use std::mem;
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use parking_lot::{Condvar, Mutex, MutexGuard};
use tokio::runtime::{Handle, RuntimeFlavor};

use super::Output;

/// The number of bytes that may wait for the writing thread.  When there are
/// more, logging waits.
pub const MAX_QUEUED: usize = 1024 * 1024;

/// How many threads of runtimes may wait at once.  Each one borrows a thread from
/// the blocking pool of its runtime, which has 512 by default, and a runtime
/// without a free one stops.  This is more than the 300 queries that AdGuard
/// Home handles at once by default.
const MAX_WAITING_IN_RUNTIME: usize = 384;

/// How long a thread of a runtime waits for an urgent message.
const SYNC_WAIT: Duration = Duration::from_millis(100);

/// How long the end of the process waits for the output.
pub(super) const EXIT_WAIT: Duration = Duration::from_secs(5);

/// The largest buffer that is kept after its lines are written.
const MAX_KEPT_BUFFER: usize = 64 * 1024;

/// The name of the writing thread.
pub(super) const THREAD_NAME: &str = "log";

/// Messages, one after the other.
#[derive(Default)]
struct Batch {
    data: Vec<u8>,

    /// The end of each message in `data`.
    ends: Vec<usize>,
}

impl Batch {
    fn messages(&self) -> impl Iterator<Item = &[u8]> {
        let starts = std::iter::once(0).chain(self.ends.iter().copied());

        starts
            .zip(&self.ends)
            .map(|(start, &end)| &self.data[start..end])
    }

    fn push(&mut self, msg: &[u8]) {
        self.data.extend_from_slice(msg);
        self.ends.push(self.data.len());
    }

    fn clear(&mut self) {
        if self.data.capacity() > MAX_KEPT_BUFFER {
            *self = Self::default();
        } else {
            self.data.clear();
            self.ends.clear();
        }
    }
}

#[derive(Default)]
struct State {
    batch: Batch,

    /// How many messages were added to the queue.
    queued: u64,

    /// How many of them were written.
    written: u64,

    /// How many threads of runtimes are waiting.
    waiting_in_runtime: usize,

    /// Whether the output has made an urgent message wait for too long and has
    /// not made progress since.
    is_stalled: bool,

    is_closed: bool,
}

impl State {
    fn is_full(&self) -> bool {
        self.batch.data.len() >= MAX_QUEUED && !self.is_closed
    }
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,

    /// Signals that there are messages or that the queue is closed.
    has_work: Condvar,

    /// Signals that the thread has taken or written messages.
    has_progress: Condvar,
}

impl Shared {
    /// Waits until the first `count` messages are written.  Reports whether that
    /// has happened in time.
    fn wait_written(
        &self,
        state: &mut MutexGuard<'_, State>,
        count: u64,
        deadline: Option<Instant>,
    ) -> bool {
        while state.written < count && !state.is_closed {
            match deadline {
                Some(t) => {
                    if self.has_progress.wait_until(state, t).timed_out() {
                        return state.written >= count;
                    }
                }
                None => self.has_progress.wait(state),
            }
        }

        true
    }
}

/// The queue in front of an output.  Dropping it writes everything out.
pub(super) struct Queue {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Queue {
    pub(super) fn new(output: Output) -> io::Result<Self> {
        let shared = Arc::new(Shared::default());
        let thread = thread::Builder::new().name(THREAD_NAME.to_owned()).spawn({
            let shared = Arc::clone(&shared);

            move || shared.write_all(output)
        })?;

        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    /// Adds a message, after waiting if the queue is full.  No message is
    /// dropped.  An urgent one is also written before this returns, so that it
    /// isn't lost if the process is killed.
    ///
    /// The original blocks only the goroutine that logs.  A worker of a runtime
    /// hands its other tasks to another thread before it waits.  Where that
    /// isn't possible, or too many are waiting already, the message joins the
    /// queue beyond its limit, so that the runtime goes on.
    pub(super) fn push(&self, msg: &[u8], is_urgent: bool) {
        let mut state = self.shared.state.lock();
        if !is_urgent && !state.is_full() {
            self.append(&mut state, msg);

            return;
        }

        let flavor = Handle::try_current().ok().map(|h| h.runtime_flavor());
        match flavor {
            // Outside of a runtime there is nothing to keep running.
            None => self.append_and_wait(&mut state, msg, is_urgent, None),
            Some(RuntimeFlavor::MultiThread)
                if state.waiting_in_runtime < MAX_WAITING_IN_RUNTIME =>
            {
                state.waiting_in_runtime += 1;
                drop(state);

                tokio::task::block_in_place(|| {
                    let mut state = self.shared.state.lock();
                    self.append_and_wait(&mut state, msg, is_urgent, Some(SYNC_WAIT));
                    state.waiting_in_runtime -= 1;
                });
            }
            Some(_) => {
                let is_full = state.is_full();
                self.append(&mut state, msg);
                // Waiting for a moment is fine if the output works.
                if is_urgent && !is_full && flavor == Some(RuntimeFlavor::CurrentThread) {
                    self.wait_urgent(&mut state, Some(SYNC_WAIT));
                }
            }
        }
    }

    fn append(&self, state: &mut State, msg: &[u8]) {
        let was_empty = state.batch.ends.is_empty();
        state.batch.push(msg);
        state.queued += 1;
        if was_empty {
            self.shared.has_work.notify_one();
        }
    }

    fn append_and_wait(
        &self,
        state: &mut MutexGuard<'_, State>,
        msg: &[u8],
        is_urgent: bool,
        limit: Option<Duration>,
    ) {
        while state.is_full() {
            self.shared.has_progress.wait(state);
        }

        self.append(state, msg);
        if is_urgent {
            self.wait_urgent(state, limit);
        }
    }

    /// Waits until the message that was just added is written.  With a limit, it
    /// doesn't try while the output is known to be stuck.
    fn wait_urgent(&self, state: &mut MutexGuard<'_, State>, limit: Option<Duration>) {
        if limit.is_some() && state.is_stalled {
            return;
        }

        let count = state.queued;
        let deadline = limit.map(|d| Instant::now() + d);
        if !self.shared.wait_written(state, count, deadline) {
            state.is_stalled = true;
        }
    }

    /// Waits until the messages that were added before the call are written.
    /// Gives up after `limit`, if there is one.
    pub(super) fn flush(&self, limit: Option<Duration>) {
        let deadline = limit.map(|d| Instant::now() + d);
        let mut state = match deadline {
            // A panic may come from the thread that holds the lock.
            Some(t) => match self.shared.state.try_lock_until(t) {
                Some(state) => state,
                None => return,
            },
            None => self.shared.state.lock(),
        };

        let count = state.queued;
        self.shared.wait_written(&mut state, count, deadline);
    }
}

impl Drop for Queue {
    fn drop(&mut self) {
        self.shared.state.lock().is_closed = true;
        self.shared.has_work.notify_one();
        if let Some(thread) = self.thread.take() {
            // A panic in the thread has already been reported.
            let _ = thread.join();
        }
    }
}

impl Shared {
    /// Writes messages until the queue is closed and empty.
    fn write_all(&self, mut output: Output) {
        // If an output panics, don't let the loggers wait forever.
        let _guard = CloseOnDrop(self);

        let mut batch = Batch::default();
        loop {
            {
                let mut state = self.state.lock();
                while state.batch.ends.is_empty() {
                    if state.is_closed {
                        return;
                    }

                    self.has_work.wait(&mut state);
                }

                mem::swap(&mut state.batch, &mut batch);
            }
            self.has_progress.notify_all();

            output.write(&batch);
            let count = batch.ends.len() as u64;
            batch.clear();

            let mut state = self.state.lock();
            state.written += count;
            state.is_stalled = false;
            drop(state);

            self.has_progress.notify_all();
        }
    }
}

struct CloseOnDrop<'a>(&'a Shared);

impl Drop for CloseOnDrop<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.is_closed = true;
        drop(state);

        self.0.has_progress.notify_all();
    }
}

impl Output {
    /// Writes the messages.  There is no place to report an error to, so a
    /// message that can't be written is lost, like in the original.
    fn write(&mut self, batch: &Batch) {
        match self {
            Self::Stderr => {
                let _ = io::stderr().lock().write_all(&batch.data);
            }
            Self::File(file) => batch.messages().for_each(|msg| {
                let _ = file.write_message(msg);
            }),
            Self::Syslog(syslog) => batch.messages().for_each(|msg| {
                let _ = syslog.write_message(msg);
            }),
            Self::Writer(w) => batch.messages().for_each(|msg| {
                let _ = w.write_all(msg);
            }),
        }
    }
}
