//! The buffers connections read and write through: a connection's only while there is something in one,
//! then the next connection's on the same thread. A quiet connection holds none, however many are open,
//! and a busy thread goes round in the same few, which stay in the processor's cache.

use std::cell::RefCell;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A buffer's size: the longest VMess chunk fits, its length and tag with it
pub const SIZE: usize = 68 << 10;
/// What a thread keeps for its next connections at most
const KEPT: usize = 8;

thread_local! {
    static FREE: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Bytes read and not taken yet, or on their way out: at start..end of `data`, which is empty while there
/// are none.
#[derive(Default)]
pub struct Buffer {
    data: Vec<u8>,
    start: usize,
    end: usize,
}

impl Buffer {
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }

    /// The bytes in it.
    pub fn bytes(&self) -> &[u8] {
        &self.data[self.start..self.end]
    }

    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.data[self.start..self.end]
    }

    /// Takes `n` bytes off its start: where they were, for `at`, until more is read or put.
    pub fn take(&mut self, n: usize) -> std::ops::Range<usize> {
        assert!(n <= self.len());
        self.start += n;
        self.start - n..self.start
    }

    pub fn at(&self, taken: std::ops::Range<usize>) -> &[u8] {
        &self.data[taken]
    }

    /// Gives the memory back, with what was in it.
    pub fn clear(&mut self) {
        (self.start, self.end) = (0, 0);
        let data = std::mem::take(&mut self.data);
        // one that grew is not the next one's
        if data.len() == SIZE {
            let _ = FREE.try_with(|free| {
                let mut free = free.borrow_mut();
                if free.len() < KEPT {
                    free.push(data);
                }
            });
        }
    }

    /// The memory back, when nothing is in it.
    pub fn rest(&mut self) {
        if self.is_empty() {
            self.clear();
        }
    }

    /// The room after its bytes, which go to its start first.
    fn room(&mut self) -> &mut [u8] {
        if self.data.is_empty() {
            self.data = FREE.try_with(|free| free.borrow_mut().pop()).ok().flatten().unwrap_or_else(|| vec![0; SIZE]);
        }
        if self.start > 0 {
            self.data.copy_within(self.start..self.end, 0);
            (self.start, self.end) = (0, self.end - self.start);
        }
        &mut self.data[self.end..]
    }

    pub fn put(&mut self, bytes: &[u8]) {
        if self.room().len() < bytes.len() {
            self.data.resize(self.end + bytes.len(), 0);
        }
        self.data[self.end..self.end + bytes.len()].copy_from_slice(bytes);
        self.end += bytes.len();
    }

    /// One read of what `from` has, `most` bytes at most; it holds no memory while there is nothing. 0: the
    /// end, or no room.
    pub fn poll_fill<R: AsyncRead + Unpin>(&mut self, from: &mut R, cx: &mut Context<'_>, most: usize) -> Poll<io::Result<usize>> {
        let room = self.room();
        let most = most.min(room.len());
        let mut room = ReadBuf::new(&mut room[..most]);
        let read = Pin::new(from).poll_read(cx, &mut room);
        let n = room.filled().len();
        self.end += n;
        self.rest();
        ready!(read)?;
        Poll::Ready(Ok(n))
    }

    pub async fn fill<R: AsyncRead + Unpin>(&mut self, from: &mut R, most: usize) -> io::Result<usize> {
        std::future::poll_fn(|cx| self.poll_fill(from, cx, most)).await
    }
}

/// The system has back what the allocator holds for nothing, once that is more than `most` bytes: it keeps all that something large
/// or a burst of connections took, for good.
#[cfg_attr(windows, allow(unused_variables))]
pub fn give_back(most: usize) {
    // SAFETY: these only look at the allocator, and give back what is free in it
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        if libc::mallinfo2().fordblks > most {
            libc::malloc_trim(0);
        }
    }
    #[cfg(target_os = "android")]
    unsafe {
        unsafe extern "C" {
            fn mallopt(what: libc::c_int, value: libc::c_int) -> libc::c_int;
        }
        const M_PURGE: libc::c_int = -101;
        let _ = most;
        mallopt(M_PURGE, 0);
    }
}

/// For a process that rests most of its time, as the app's window does: what a test or a list took goes back to the system as it is
/// freed. The allocator else keeps a heap for each thread, and after the first large buffer the next ones in them. Before its threads.
pub fn rests() {
    // SAFETY: these set numbers of the allocator's
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::mallopt(libc::M_ARENA_MAX, 1);
        libc::mallopt(libc::M_MMAP_THRESHOLD, 128 << 10);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 512 << 10);
    }
}

/// Writes what is in `out`, all of it.
pub fn drain<S: AsyncWrite + Unpin>(io: &mut S, out: &mut Buffer, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    while !out.is_empty() {
        let n = ready!(Pin::new(&mut *io).poll_write(cx, out.bytes()))?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        out.take(n);
    }
    out.rest();
    Poll::Ready(Ok(()))
}

impl Drop for Buffer {
    fn drop(&mut self) {
        self.clear();
    }
}

// what is in it is the user's
impl std::fmt::Debug for Buffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Buffer({})", self.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn held_only_while_there_is_something() {
        let (mut near, mut far) = tokio::io::duplex(1 << 20);
        let mut b = Buffer::default();
        assert!(tokio::time::timeout(std::time::Duration::from_millis(1), b.fill(&mut near, SIZE)).await.is_err());
        assert!(b.data.is_empty(), "nothing to read: no memory");
        far.write_all(b"hello world").await.unwrap();
        assert_eq!((b.fill(&mut near, 5).await.unwrap(), b.bytes()), (5, &b"hello"[..]));
        let taken = b.take(4);
        assert_eq!((b.at(taken), b.bytes()), (&b"hell"[..], &b"o"[..]));
        b.fill(&mut near, SIZE).await.unwrap();
        assert_eq!(b.bytes(), b"o world");
        b.put(&[7; SIZE]);
        assert_eq!((b.len(), b.bytes()[6], b.bytes()[7]), (SIZE + 7, b'd', 7), "more than fits grows it");
        b.clear();
        let memory = |b: &Buffer| b.data.as_ptr();
        b.put(b"x");
        let first = memory(&b);
        b.take(1);
        b.rest();
        let mut other = Buffer::default();
        other.put(b"y");
        assert_eq!((memory(&other), b.data.len()), (first, 0), "the next one's");
    }
}
