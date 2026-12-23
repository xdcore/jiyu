//! Jiyu: a socket's buffer whose memory may be there only while something is in it.

use core::ops::{Deref, DerefMut};
use managed::ManagedSlice;

use crate::storage::RingBuffer;

/// Who has the memory: `lend` gives a block of this many bytes, `back` takes it again.
#[derive(Debug, Clone, Copy)]
pub struct Memory<'a> {
    pub lend: fn(usize) -> &'a mut [u8],
    pub back: fn(&'a mut [u8]),
}

/// A ring of bytes, on storage of its own or on lent memory.
#[derive(Debug)]
pub struct SocketBuffer<'a> {
    ring: RingBuffer<'a, u8>,
    lent: Option<(usize, Memory<'a>)>,
}

impl<'a> SocketBuffer<'a> {
    pub fn new<S: Into<ManagedSlice<'a, u8>>>(storage: S) -> Self {
        SocketBuffer { ring: RingBuffer::new(storage), lent: None }
    }

    /// Of `capacity` bytes, which `memory` has while there is nothing in it.
    pub fn lent(capacity: usize, memory: Memory<'a>) -> Self {
        SocketBuffer { ring: RingBuffer::new(&mut [][..]), lent: Some((capacity, memory)) }
    }

    /// Its memory, before something is written.
    fn need(&mut self) {
        if let Some((capacity, memory)) = self.lent
            && self.ring.capacity() == 0
        {
            self.ring = RingBuffer::new((memory.lend)(capacity));
        }
    }

    /// Gives the memory back; nothing may be in it.
    pub(super) fn rest(&mut self) {
        debug_assert!(self.ring.is_empty());
        self.ring.clear();
        if let Some((_, memory)) = self.lent
            && self.ring.capacity() != 0
            && let ManagedSlice::Borrowed(block) =
                core::mem::replace(&mut self.ring, RingBuffer::new(&mut [][..])).into_storage()
        {
            (memory.back)(block)
        }
    }

    pub fn clear(&mut self) {
        self.ring.clear();
        self.rest();
    }

    pub fn capacity(&self) -> usize {
        self.lent.map_or(self.ring.capacity(), |(capacity, _)| capacity)
    }

    pub fn window(&self) -> usize {
        self.capacity() - self.ring.len()
    }

    pub fn is_full(&self) -> bool {
        self.window() == 0
    }

    pub fn enqueue_many_with<'b, R, F>(&'b mut self, f: F) -> (usize, R)
    where
        F: FnOnce(&'b mut [u8]) -> (usize, R),
    {
        self.need();
        self.ring.enqueue_many_with(f)
    }

    #[must_use]
    pub fn enqueue_slice(&mut self, data: &[u8]) -> usize {
        self.need();
        self.ring.enqueue_slice(data)
    }

    #[must_use]
    pub fn write_unallocated(&mut self, offset: usize, data: &[u8]) -> usize {
        self.need();
        self.ring.write_unallocated(offset, data)
    }
}

impl Drop for SocketBuffer<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

impl<'a> Deref for SocketBuffer<'a> {
    type Target = RingBuffer<'a, u8>;
    fn deref(&self) -> &Self::Target {
        &self.ring
    }
}
impl DerefMut for SocketBuffer<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.ring
    }
}

impl<'a> From<ManagedSlice<'a, u8>> for SocketBuffer<'a> {
    fn from(storage: ManagedSlice<'a, u8>) -> Self {
        SocketBuffer::new(storage)
    }
}
