//! BLAKE3's key derivation, all that VLESS's encryption uses of it: 32 bytes, of a whole input at once.

const IV: [u32; 8] = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
const PERMUTATION: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];
const CHUNK: usize = 1024;

const CHUNK_START: u32 = 1;
const CHUNK_END: u32 = 2;
const PARENT: u32 = 4;
const ROOT: u32 = 8;
const DERIVE_KEY_CONTEXT: u32 = 32;
const DERIVE_KEY_MATERIAL: u32 = 64;

/// blake3::derive_key
pub fn derive_key(context: &[u8], material: &[u8]) -> [u8; 32] {
    let key = hash(&IV, DERIVE_KEY_CONTEXT, context);
    bytes(hash(&key, DERIVE_KEY_MATERIAL, material))
}

/// BLAKE3's plain hash.
pub fn digest(input: &[u8]) -> [u8; 32] {
    bytes(hash(&IV, 0, input))
}

fn bytes(words: [u32; 8]) -> [u8; 32] {
    let mut out = [0; 32];
    for (to, word) in out.chunks_exact_mut(4).zip(words) {
        to.copy_from_slice(&word.to_le_bytes());
    }
    out
}

fn hash(key: &[u32; 8], flags: u32, input: &[u8]) -> [u32; 8] {
    subtree(key, flags, input, 0, ROOT)
}

/// The chaining value of `input`, whose first chunk is the `at`th; `root`: ROOT for the whole.
fn subtree(key: &[u32; 8], flags: u32, input: &[u8], at: u64, root: u32) -> [u32; 8] {
    if input.len() > CHUNK {
        // the left side: the most chunks, a power of two of them, that leave the right something
        let left = CHUNK << ((input.len() - 1) / CHUNK).ilog2();
        let (a, b) = input.split_at(left);
        let mut block = [0; 16];
        block[..8].copy_from_slice(&subtree(key, flags, a, at, 0));
        block[8..].copy_from_slice(&subtree(key, flags, b, at + (left / CHUNK) as u64, 0));
        return compress(key, block, 0, 64, flags | PARENT | root);
    }
    let mut value = *key;
    let blocks = input.len().div_ceil(64).max(1);
    for i in 0..blocks {
        let part = &input[i * 64..input.len().min(i * 64 + 64)];
        let mut block = [0; 16];
        for (word, from) in block.iter_mut().zip(part.chunks(4)) {
            let mut le = [0; 4];
            le[..from.len()].copy_from_slice(from);
            *word = u32::from_le_bytes(le);
        }
        let start = if i == 0 { CHUNK_START } else { 0 };
        let end = if i + 1 == blocks { CHUNK_END | root } else { 0 };
        value = compress(&value, block, at, part.len() as u32, flags | start | end);
    }
    value
}

fn compress(value: &[u32; 8], mut m: [u32; 16], at: u64, length: u32, flags: u32) -> [u32; 8] {
    let mut v = [0; 16];
    v[..8].copy_from_slice(value);
    v[8..12].copy_from_slice(&IV[..4]);
    v[12..].copy_from_slice(&[at as u32, (at >> 32) as u32, length, flags]);
    for round in 0..7 {
        for (i, [a, b, c, d]) in [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15], [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]].into_iter().enumerate() {
            for (word, [x, y]) in [(m[2 * i], [16, 12]), (m[2 * i + 1], [8, 7])] {
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(word);
                v[d] = (v[d] ^ v[a]).rotate_right(x);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(y);
            }
        }
        if round < 6 {
            m = PERMUTATION.map(|i| m[i]);
        }
    }
    std::array::from_fn(|i| v[i] ^ v[i + 8])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BLAKE3's own test vectors (test_vectors.json): their first 32 bytes, for inputs of 0, 1, 2 ... 250, 0 ...
    #[test]
    fn the_official_vectors() {
        let hex = |b: [u8; 32]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        for (length, plain, derived) in include_str!("blake3_vectors.txt").lines().map(|l| {
            let mut l = l.split(' ');
            (l.next().unwrap().parse::<usize>().unwrap(), l.next().unwrap(), l.next().unwrap())
        }) {
            let input: Vec<u8> = (0..length).map(|i| (i % 251) as u8).collect();
            assert_eq!(hex(digest(&input)), plain, "{length}");
            assert_eq!(hex(derive_key(b"BLAKE3 2019-12-27 16:29:52 test vectors context", &input)), derived, "{length}");
        }
    }
}
