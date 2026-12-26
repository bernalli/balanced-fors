//! leanSPHINCS with optional single-writer occupancy tracking.
pub mod hash;
use hash::{hash, shake};
pub type Node = [u8; 20];
pub type Message = [u8; 40];
pub const SIG: usize = 6772;
const FRAME: &[u8] = b"\x00\x12leanSPHINCS:160-v1";
const HEIGHTS: [usize; 3] = [5, 5, 20];
type Levels = Vec<Vec<Node>>;
fn node(b: &[u8]) -> Node {
    b[..20].try_into().unwrap()
}
#[derive(Clone, Copy)]
struct Address {
    layer: usize,
    tree: usize,
    leaf: usize,
}

impl Address {
    fn at(i: usize, layer: usize) -> Self {
        let e = i >> (layer * 5);
        Self {
            layer,
            tree: e >> HEIGHTS[layer],
            leaf: e % (1 << HEIGHTS[layer]),
        }
    }
    // ADRSc encodes the layer and type in one byte each. All integers are big-endian.
    fn adrs(self, t: u8, a: usize, b: usize) -> [u8; 22] {
        let mut out = [0; 22];
        out[0] = self.layer as u8;
        out[1..9].copy_from_slice(&(self.tree as u64).to_be_bytes());
        out[9] = t;
        for (w, x) in out[10..].chunks_mut(4).zip([self.leaf, a, b]) {
            w.copy_from_slice(&(x as u32).to_be_bytes());
        }
        out
    }
    fn tree_node(self, p: &Node, z: usize, i: usize, x: &[u8]) -> Node {
        th(p, Self { leaf: 0, ..self }.adrs(2, z, i), x)
    }
    fn fors(self, p: &Node, c: usize, z: usize, i: usize, x: &[u8]) -> Node {
        th(p, self.adrs(3, z, (c << (10 - z)) + i), x)
    }
    fn chain(self, p: &Node, i: usize, mut x: Node, range: std::ops::Range<usize>) -> Node {
        for j in range {
            x = th(p, self.adrs(0, i, j), &x);
        }
        x
    }
    fn digits(self, p: &Node, m: &Node, c: &[u8]) -> [usize; 40] {
        let h = th(p, self.adrs(7, 0, 0), &[m.as_slice(), c].concat());
        std::array::from_fn(|i| ((h[i / 2] >> (4 - 4 * (i % 2))) & 15) as usize)
    }
}

fn th(p: &Node, a: [u8; 22], x: &[u8]) -> Node {
    if x.len() > 40 {
        return node(&hash(&[p.as_slice(), &a, x].concat()));
    }
    let mut buf = [0; 82];
    buf[..20].copy_from_slice(p);
    buf[20..42].copy_from_slice(&a);
    buf[42..42 + x.len()].copy_from_slice(x);
    node(&hash(&buf[..42 + x.len()]))
}

fn secrets(p: &Node, s: &[u8; 32], a: [u8; 22], n: usize) -> Vec<Node> {
    shake(&[p.as_slice(), &a, s].concat(), 20 * n)
        .chunks_exact(20)
        .map(node)
        .collect()
}

fn merkle(leaves: Vec<Node>, f: impl Fn(usize, usize, &[u8]) -> Node) -> Levels {
    let mut levels = vec![leaves];
    while levels.last().unwrap().len() > 1 {
        let next = levels
            .last()
            .unwrap()
            .chunks_exact(2)
            .enumerate()
            .map(|(i, pair)| f(levels.len(), i, pair.as_flattened()))
            .collect();
        levels.push(next);
    }
    levels
}

fn path(levels: &Levels, i: usize, sig: &mut Vec<u8>) -> Node {
    for (z, l) in levels[..levels.len() - 1].iter().enumerate() {
        sig.extend(l[(i >> z) ^ 1]);
    }
    levels.last().unwrap()[0]
}

fn climb(mut x: Node, i: usize, path: &[u8], f: impl Fn(usize, usize, &[u8]) -> Node) -> Node {
    for (z, s) in path.chunks_exact(20).enumerate() {
        let pair = if (i >> z) & 1 == 0 {
            [x, node(s)]
        } else {
            [node(s), x]
        };
        x = f(z + 1, i >> (z + 1), pair.as_flattened());
    }
    x
}

fn wots_tree(p: &Node, s: &[u8; 32], a: Address, h: usize) -> Levels {
    let leaves = (0..1 << h)
        .map(|leaf| {
            let b = Address { leaf, ..a };
            let mut ends = secrets(p, s, b.adrs(5, 0, 0), 40);
            for (i, x) in ends.iter_mut().enumerate() {
                *x = b.chain(p, i, *x, 0..15);
            }
            th(p, b.adrs(1, 0, 0), ends.as_flattened())
        })
        .collect();
    merkle(leaves, |z, i, x| a.tree_node(p, z, i, x))
}

pub struct Key {
    seed: [u8; 32],
    pub p: Node,
    pub root: Node,
    prf: [u8; 32],
    pub b: usize,
    kept: Levels,
    surrogates: Vec<Node>,
}

pub fn keygen(seed: [u8; 32], b: usize) -> Key {
    assert!(matches!(b, 10 | 20));
    let o = shake(
        &[
            b"leanSPHINCS".as_slice(),
            &[0; 8],
            &[b as u8],
            &Address::at(0, 0).adrs(9, 0, 0),
            &seed,
        ]
        .concat(),
        52,
    );
    let (p, prf) = (node(&o), o[20..].try_into().unwrap());
    let a = Address::at(0, 2);
    let kept = wots_tree(&p, &seed, a, b);
    let surrogates = secrets(&p, &seed, a.adrs(8, 0, 0), 20 - b);
    let mut root = kept[b][0];
    for (i, x) in surrogates.iter().enumerate() {
        root = a.tree_node(&p, b + i + 1, 0, [root, *x].as_flattened());
    }
    Key {
        seed,
        p,
        prf,
        root,
        b,
        kept,
        surrogates,
    }
}

pub fn digest(r: &Node, p: &Node, root: &Node, m: &Message) -> (usize, [usize; 17]) {
    let mut buf = [0; 120];
    buf[..20].copy_from_slice(r);
    buf[20..40].copy_from_slice(p);
    buf[40..60].copy_from_slice(root);
    buf[60..80].copy_from_slice(FRAME);
    buf[80..].copy_from_slice(m);
    let d = hash(&buf);
    // The FORS field occupies 22 bytes. The next fields hold 25 tree bits and 5 leaf bits.
    let index = ((u32::from_be_bytes(d[22..26].try_into().unwrap()) as usize & 0x1ffffff) << 5)
        | (d[26] & 31) as usize;
    (
        index,
        std::array::from_fn(|i| {
            let j = i * 10 / 8;
            (u16::from_be_bytes([d[j], d[j + 1]]) as usize >> (6 - i * 10 % 8)) & 1023
        }),
    )
}

pub struct Selection {
    pub r: Node,
    pub index: usize,
    pub attempts: u64,
    indices: [usize; 17],
}

impl Key {
    pub fn pk(&self) -> Vec<u8> {
        [self.p, self.root].concat()
    }
    /// Lightweight key material (real P, prf, and deterministic root) for benchmarking
    /// `randomizer()` grinding on AUTOMATED (`b=20`, 128 MiB bitmap) without paying the
    /// one-time 2^20 WOTS+C keygen cost.
    pub fn for_grinding_bench(seed: [u8; 32], b: usize) -> Self {
        assert!(matches!(b, 10 | 20));
        let o = shake(
            &[
                b"leanSPHINCS".as_slice(),
                &[0; 8],
                &[b as u8],
                &Address::at(0, 0).adrs(9, 0, 0),
                &seed,
            ]
            .concat(),
            52,
        );
        let p = node(&o);
        let prf: [u8; 32] = o[20..].try_into().unwrap();
        let root = node(&hash(&[p.as_slice(), &prf].concat()));
        Key {
            seed,
            p,
            prf,
            root,
            b,
            kept: Vec::new(),
            surrogates: Vec::new(),
        }
    }
    pub fn select(&self, m: &Message, accept: impl Fn(usize) -> bool) -> Option<Selection> {
        let mut r = node(&hash(&[self.prf.as_slice(), &self.p, FRAME, m].concat()));
        for attempts in 1..=1u64 << 32 {
            let (index, indices) = digest(&r, &self.p, &self.root, m);
            if index < 1 << (self.b + 10) && accept(index) {
                return Some(Selection {
                    r,
                    index,
                    attempts,
                    indices,
                });
            }
            // Advance modulo 2^160, including carry through the high bytes.
            for byte in r.iter_mut().rev() {
                *byte = byte.wrapping_add(1);
                if *byte != 0 {
                    break;
                }
            }
        }
        None
    }
    /// Per-attempt PRF randomizer derivation: `R_i = Keccak256(prf || P || FRAME || m || be32(i))[:20]`.
    pub fn select_balanced(
        &self,
        m: &Message,
        accept: impl Fn(usize) -> bool,
    ) -> Option<Selection> {
        let mut buf = [0u8; 116];
        buf[..32].copy_from_slice(&self.prf);
        buf[32..52].copy_from_slice(&self.p);
        buf[52..72].copy_from_slice(FRAME);
        buf[72..112].copy_from_slice(m);
        for i in 0..=u32::MAX {
            buf[112..].copy_from_slice(&i.to_be_bytes());
            let r = node(&hash(&buf));
            let (index, indices) = digest(&r, &self.p, &self.root, m);
            if index < 1 << (self.b + 10) && accept(index) {
                return Some(Selection {
                    r,
                    index,
                    attempts: u64::from(i) + 1,
                    indices,
                });
            }
        }
        None
    }
    pub fn sign(&self, m: &Message) -> Option<Vec<u8>> {
        self.build(&self.select(m, |_| true)?)
    }
    fn build(&self, q: &Selection) -> Option<Vec<u8>> {
        let p = &self.p;
        let a = Address::at(q.index, 0);
        let mut sig = q.r.to_vec();
        let mut roots = Vec::new();
        for (c, i) in q.indices.into_iter().enumerate() {
            let sk = secrets(p, &self.seed, a.adrs(6, 0, c << 10), 1024);
            sig.extend(sk[i]);
            let f = |z, j, x: &[u8]| a.fors(p, c, z, j, x);
            let levels = merkle(sk.iter().enumerate().map(|(j, x)| f(0, j, x)).collect(), f);
            roots.extend(path(&levels, i, &mut sig));
        }
        let mut value = th(p, a.adrs(4, 0, 0), &roots);
        for layer in 0..3 {
            let a = Address::at(q.index, layer);
            let (counter, digits) = (0..=u32::MAX).find_map(|c| {
                let d = a.digits(p, &value, &c.to_be_bytes());
                (d.iter().sum::<usize>() == 375).then_some((c, d))
            })?;
            sig.extend(counter.to_be_bytes());
            for (i, x) in secrets(p, &self.seed, a.adrs(5, 0, 0), 40)
                .into_iter()
                .enumerate()
            {
                sig.extend(a.chain(p, i, x, 0..digits[i]));
            }
            if layer < 2 {
                value = path(&wots_tree(p, &self.seed, a, 5), a.leaf, &mut sig);
            } else {
                path(&self.kept, a.leaf, &mut sig);
                sig.extend_from_slice(self.surrogates.as_flattened());
            }
        }
        Some(sig)
    }
}

pub fn verify(pk: &[u8], m: &Message, sig: &[u8]) -> bool {
    if pk.len() != 40 || sig.len() != SIG {
        return false;
    }
    let p = &node(pk);
    let root = node(&pk[20..]);
    let (index, indices) = digest(&node(sig), p, &root, m);
    let a = Address::at(index, 0);
    let mut roots = Vec::new();
    let mut at = 20;
    for (c, i) in indices.into_iter().enumerate() {
        let f = |z, j, x: &[u8]| a.fors(p, c, z, j, x);
        roots.extend(climb(
            f(0, i, &sig[at..at + 20]),
            i,
            &sig[at + 20..at + 220],
            f,
        ));
        at += 220;
    }
    let mut value = th(p, a.adrs(4, 0, 0), &roots);
    for (layer, h) in HEIGHTS.into_iter().enumerate() {
        let a = Address::at(index, layer);
        let d = a.digits(p, &value, &sig[at..at + 4]);
        at += 4;
        if d.iter().sum::<usize>() != 375 {
            return false;
        }
        let mut ends = Vec::new();
        for (i, start) in d.into_iter().enumerate() {
            ends.extend(a.chain(p, i, node(&sig[at..]), start..15));
            at += 20;
        }
        value = climb(
            th(p, a.adrs(1, 0, 0), &ends),
            a.leaf,
            &sig[at..at + 20 * h],
            |z, i, x| a.tree_node(p, z, i, x),
        );
        at += 20 * h;
    }
    value == root
}

pub struct OccupancyBitmap {
    data: Vec<u8>,
    slots: usize,
    bits: usize,
    used: usize,
}

impl OccupancyBitmap {
    pub fn new(slots: usize, bits: usize) -> Self {
        assert!(matches!(bits, 1 | 2) && slots > 0);
        Self {
            data: vec![0; (slots * bits).div_ceil(8)],
            slots,
            bits,
            used: 0,
        }
    }
    pub fn byte_size(&self) -> usize {
        self.data.len()
    }
    pub fn used_slots(&self) -> usize {
        self.used
    }
    pub fn get(&self, i: usize) -> u8 {
        assert!(i < self.slots);
        let bit = i * self.bits;
        (self.data[bit / 8] >> (bit % 8)) & ((1 << self.bits) - 1)
    }
    pub fn increment(&mut self, i: usize) {
        let old = self.get(i);
        assert!(old < (1 << self.bits) - 1);
        self.used += usize::from(old == 0);
        let bit = i * self.bits;
        self.data[bit / 8] += 1 << (bit % 8);
    }
    /// Replace the bitmap with a deterministic prefix for benchmark setup.
    pub fn prefill(&mut self, percent: usize) {
        assert!(percent <= 100 && self.bits == 1);
        self.used = self.slots * percent / 100;
        self.data.fill(0);
        self.data[..self.used / 8].fill(255);
        if self.used % 8 != 0 {
            self.data[self.used / 8] = (1 << (self.used % 8)) - 1;
        }
    }
}

pub struct BalancedForsSigner<'a> {
    key: &'a Key,
    pub bitmap: OccupancyBitmap,
    start: usize,
    cap: u8,
    pub max_fill_ratio: f64,
    cache: std::collections::VecDeque<(Message, usize, Vec<u8>)>,
}
impl<'a> BalancedForsSigner<'a> {
    pub fn new(key: &'a Key, cap: u8, r: usize, id: usize) -> Self {
        let max_replicas = 1usize << (key.b - 4);
        assert!(matches!(cap, 1 | 2) && r.is_power_of_two() && r <= max_replicas && id < r);
        let size = (1usize << (key.b + 10)) / r;
        Self {
            key,
            bitmap: OccupancyBitmap::new(size, cap as usize),
            start: id * size,
            cap,
            max_fill_ratio: 0.9,
            cache: Default::default(),
        }
    }
    /// Reserve a slot via `select_balanced()` and increment the occupancy bitmap without rebuilding
    /// FORS/WOTS+C trees. Used to isolate pure randomizer grinding latency and Keccak-256 counts.
    pub fn allocate_slot_only(&mut self, m: &Message) -> Option<(Node, usize, u64)> {
        let size = self.bitmap.slots;
        let limit = (self.max_fill_ratio * size as f64).floor() as usize;
        if self.bitmap.used >= limit {
            return None;
        }
        let q = self.key.select_balanced(m, |i| {
            (self.start..self.start + size).contains(&i)
                && self.bitmap.get(i - self.start) < self.cap
        })?;
        self.bitmap.increment(q.index - self.start);
        Some((q.r, q.index, q.attempts))
    }
    /// Return signature, global index, and attempts (zero on an LRU hit).
    pub fn sign(&mut self, m: &Message) -> Option<(Vec<u8>, usize, u64)> {
        if let Some(i) = self.cache.iter().position(|x| &x.0 == m) {
            let entry = self.cache.remove(i).unwrap();
            let hit = (entry.2.clone(), entry.1, 0);
            self.cache.push_front(entry);
            return Some(hit);
        }
        let size = self.bitmap.slots;
        let limit = (self.max_fill_ratio * size as f64).floor() as usize;
        if self.bitmap.used >= limit {
            return None;
        }
        let q = self.key.select_balanced(m, |i| {
            (self.start..self.start + size).contains(&i)
                && self.bitmap.get(i - self.start) < self.cap
        })?;
        let sig = self.key.build(&q)?;
        if !verify(&self.key.pk(), m, &sig) {
            return None;
        }
        self.bitmap.increment(q.index - self.start);
        if self.cache.len() == 4096 {
            self.cache.pop_back();
        }
        self.cache.push_front((*m, q.index, sig.clone()));
        Some((sig, q.index, q.attempts))
    }
}

#[cfg(test)]
mod tests;
