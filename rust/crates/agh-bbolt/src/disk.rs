//! The writes and syncs of the file.  Tests record them and make them fail.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;

#[derive(Debug)]
pub(crate) struct Disk {
    pub(crate) file: File,
    #[cfg(test)]
    pub(crate) log: Vec<Op>,
    /// The numbers of the operations in `log` that fail.
    #[cfg(test)]
    pub(crate) fail: Vec<usize>,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    /// The offset of a write.
    Write(u64),
    Sync,
}

impl Disk {
    pub(crate) fn new(file: File) -> Self {
        Self {
            file,
            #[cfg(test)]
            log: Vec::new(),
            #[cfg(test)]
            fail: Vec::new(),
        }
    }

    pub(crate) fn write(&mut self, data: &[u8], offset: u64) -> io::Result<()> {
        #[cfg(test)]
        if self.failing(Op::Write(offset)) {
            // A failed write may have got halfway.
            self.file.write_all_at(&data[..data.len() / 2], offset)?;

            return Err(io::ErrorKind::StorageFull.into());
        }

        self.file.write_all_at(data, offset)
    }

    pub(crate) fn sync(&mut self) -> io::Result<()> {
        #[cfg(test)]
        if self.failing(Op::Sync) {
            return Err(io::Error::other("injected"));
        }

        self.file.sync_data()
    }

    #[cfg(test)]
    fn failing(&mut self, op: Op) -> bool {
        self.log.push(op);

        self.fail.contains(&(self.log.len() - 1))
    }
}
