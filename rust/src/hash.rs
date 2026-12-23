use std::cell::Cell;

thread_local! {
    pub static CALLS: Cell<u64> = const { Cell::new(0) };
    #[cfg(test)]
    pub(crate) static PERMUTATIONS: Cell<u64> = const { Cell::new(0) };
}

// Generate round constants and the rho/pi lane cycle at compile time.
const fn tables() -> ([u64; 24], [(usize, u32); 24]) {
    let (mut rc, mut rho, mut r, mut x, mut y) = ([0; 24], [(0, 0); 24], 1u8, 1, 0);
    let mut t = 0;
    while t < 24 {
        let mut j = 0;
        while j < 7 {
            r = (r << 1) ^ ((r >> 7) * 113);
            if r & 2 != 0 {
                rc[t] ^= 1u64 << ((1 << j) - 1);
            }
            j += 1;
        }
        (x, y) = (y, (2 * x + 3 * y) % 5);
        rho[t] = (x + 5 * y, ((t + 1) * (t + 2) / 2 % 64) as u32);
        t += 1;
    }
    (rc, rho)
}

fn permutation(s: &mut [u64; 25]) {
    #[cfg(test)]
    PERMUTATIONS.with(|n| n.set(n.get() + 1));
    const TABLES: ([u64; 24], [(usize, u32); 24]) = tables();
    for rc in TABLES.0 {
        let c: [u64; 5] =
            std::array::from_fn(|i| s[i] ^ s[i + 5] ^ s[i + 10] ^ s[i + 15] ^ s[i + 20]);
        for i in 0..5 {
            let d = c[(i + 4) % 5] ^ c[(i + 1) % 5].rotate_left(1);
            for j in 0..5 {
                s[5 * j + i] ^= d;
            }
        }
        let mut lane = s[1];
        for (to, r) in TABLES.1 {
            lane = std::mem::replace(&mut s[to], lane.rotate_left(r));
        }
        for row in s.chunks_exact_mut(5) {
            let a: [u64; 5] = row[..].try_into().unwrap();
            for i in 0..5 {
                row[i] = a[i] ^ (!a[(i + 1) % 5] & a[(i + 2) % 5]);
            }
        }
        s[0] ^= rc;
    }
}

fn sponge(data: &[u8], suffix: u8, out: &mut [u8]) {
    let mut s = [0; 25];
    let mut blocks = data.chunks_exact(136);
    let tail = blocks.remainder();
    let mut pad = [0; 136];
    pad[..tail.len()].copy_from_slice(tail);
    pad[tail.len()] = suffix;
    pad[135] |= 128;
    for block in blocks.by_ref().chain([pad.as_slice()]) {
        for (a, b) in s.iter_mut().zip(block.chunks_exact(8)) {
            *a ^= u64::from_le_bytes(b.try_into().unwrap());
        }
        permutation(&mut s);
    }
    for (i, chunk) in out.chunks_mut(136).enumerate() {
        if i > 0 {
            permutation(&mut s);
        }
        for (a, b) in s.iter().zip(chunk.chunks_mut(8)) {
            b.copy_from_slice(&a.to_le_bytes()[..b.len()]);
        }
    }
}

/// Count calls at the Keccak-256 boundary, independent of the number of rate blocks.
pub fn hash(data: &[u8]) -> [u8; 32] {
    CALLS.with(|n| n.set(n.get() + 1));
    let mut out = [0; 32];
    sponge(data, 1, &mut out);
    out
}

pub fn shake(data: &[u8], n: usize) -> Vec<u8> {
    let mut out = vec![0; n];
    sponge(data, 31, &mut out);
    out
}
