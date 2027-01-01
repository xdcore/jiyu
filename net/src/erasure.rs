//! Reed-Solomon, the receiving half, as klauspost/reedsolomon makes it (bytes of GF(2^8), a Vandermonde matrix whose top is
//! made the identity): of `data` + `parity` shards any `data` bring back the rest.

/// a * b, modulo x^8 + x^4 + x^3 + x^2 + 1.
fn times(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0;
    while b > 0 {
        out ^= if b & 1 == 1 { a } else { 0 };
        a = a << 1 ^ if a >> 7 == 1 { 0x1d } else { 0 };
        b >>= 1;
    }
    out
}

fn inverse(a: u8) -> u8 {
    (1..=255).find(|b| times(a, *b) == 1).expect("not zero")
}

type Matrix = Vec<Vec<u8>>;

fn product(a: &Matrix, b: &Matrix) -> Matrix {
    a.iter().map(|row| (0..b[0].len()).map(|c| row.iter().zip(b).fold(0, |sum, (x, line)| sum ^ times(*x, line[c]))).collect()).collect()
}

/// The inverse of a square one; None: it has none.
fn inverted(mut m: Matrix) -> Option<Matrix> {
    let n = m.len();
    m.iter_mut().enumerate().for_each(|(i, row)| row.extend((0..n).map(|c| u8::from(c == i))));
    for i in 0..n {
        let pivot = (i..n).find(|r| m[*r][i] != 0)?;
        m.swap(i, pivot);
        let scale = inverse(m[i][i]);
        m[i].iter_mut().for_each(|v| *v = times(*v, scale));
        let line = m[i].clone();
        for (_, row) in m.iter_mut().enumerate().filter(|(r, _)| *r != i) {
            let by = row[i];
            row.iter_mut().zip(&line).for_each(|(v, l)| *v ^= times(*l, by));
        }
    }
    Some(m.into_iter().map(|mut row| row.split_off(n)).collect())
}

/// The data shards, in order, out of those that came of `data` + the parity ones, all of one length; None: too few.
pub(crate) fn restored(data: usize, shards: &[Option<Vec<u8>>]) -> Option<Vec<Vec<u8>>> {
    let power = |r: usize, c: usize| (0..c).fold(1, |p, _| times(p, r as u8));
    let row = |r: usize| (0..data).map(|c| power(r, c)).collect::<Vec<u8>>();
    let top = inverted((0..data).map(row).collect())?;
    let there: Vec<(usize, &Vec<u8>)> = shards.iter().enumerate().filter_map(|(i, s)| Some((i, s.as_ref()?))).take(data).collect();
    if there.len() < data {
        return None;
    }
    let sent = product(&there.iter().map(|(i, _)| row(*i)).collect(), &top);
    Some(product(&inverted(sent)?, &there.into_iter().map(|(_, s)| s.clone()).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shards that CottenDNS's own encoder made of three units (its internal/fec): any three of the seven are enough.
    #[test]
    fn as_klausposts() {
        let hex = |t: &str| (0..t.len() / 2).map(|i| u8::from_str_radix(&t[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<u8>>();
        let all = ["0006fffe006f6e6500000000000000", "000dffff00746865207365636f6e64", "000600000033726400000000000000", "000d000100287464207365636f6e64",
            "005ec7c8006216631dbf0f3f5f5707", "0055c7c9007910633dcc6a5c303963", "005e3836003e0a621dbf0f3f5f5707"].map(hex);
        for lost in 0u32..128 {
            let came: Vec<_> = all.iter().enumerate().map(|(i, s)| (lost >> i & 1 == 0).then(|| s.clone())).collect();
            let whole = restored(3, &came);
            assert_eq!(whole.as_deref(), (lost.count_ones() <= 4).then_some(&all[..3]), "{lost:07b}");
        }
    }
}
