//! The queue of lines and the thread that writes them.

use std::io::{self, Write as _};
use std::mem;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use parking_lot::{Condvar, Mutex};

use super::Output;

/// The number of bytes that may wait for the writing thread.  When there are
/// more, logging blocks.
pub const MAX_QUEUED: usize = 1024 * 1024;

/// The largest buffer that is kept after its lines are written.
const MAX_KEPT_BUFFER: usize = 64 * 1024;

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

    /// Whether the thread is writing messages that it has already taken.
    is_writing: bool,

    is_closed: bool,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,

    /// Signals that there are messages or that the queue is closed.
    has_work: Condvar,

    /// Signals that the thread has taken or written messages.
    has_progress: Condvar,
}

/// The queue in front of an output.  Dropping it writes everything out.
pub(super) struct Queue {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl Queue {
    pub(super) fn new(output: Output) -> io::Result<Self> {
        let shared = Arc::new(Shared::default());
        let thread = thread::Builder::new().name("log".to_owned()).spawn({
            let shared = Arc::clone(&shared);

            move || shared.write_all(output)
        })?;

        Ok(Self {
            shared,
            thread: Some(thread),
        })
    }

    /// Adds a message.  Waits if there are too many of them.
    pub(super) fn push(&self, msg: &[u8]) {
        let mut state = self.shared.state.lock();
        while state.batch.data.len() >= MAX_QUEUED && !state.is_closed {
            self.shared.has_progress.wait(&mut state);
        }

        let was_empty = state.batch.ends.is_empty();
        state.batch.data.extend_from_slice(msg);
        let end = state.batch.data.len();
        state.batch.ends.push(end);
        drop(state);

        if was_empty {
            self.shared.has_work.notify_one();
        }
    }

    /// Waits until all messages are written.
    pub(super) fn flush(&self) {
        let mut state = self.shared.state.lock();
        while !state.is_closed && (state.is_writing || !state.batch.ends.is_empty()) {
            self.shared.has_progress.wait(&mut state);
        }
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
                state.is_writing = true;
            }
            self.has_progress.notify_all();

            output.write(&batch);
            batch.clear();

            self.state.lock().is_writing = false;
            self.has_progress.notify_all();
        }
    }
}

struct CloseOnDrop<'a>(&'a Shared);

impl Drop for CloseOnDrop<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.is_closed = true;
        state.is_writing = false;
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
