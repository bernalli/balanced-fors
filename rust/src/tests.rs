use super::*;

#[test]
fn sponge_known_answers() {
    assert_eq!(
        hash(b""),
        [
            0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7,
            0x03, 0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04,
            0x5d, 0x85, 0xa4, 0x70
        ]
    );
    assert_eq!(shake(b"", 4), [0x46, 0xb9, 0xdd, 0x2b]);
}

#[test]
fn bitmap_sizes_and_edges() {
    for (slots, bits, bytes) in [
        (1 << 20, 1, 128 << 10),
        (1 << 30, 1, 128 << 20),
        (1 << 30, 2, 256 << 20),
    ] {
        let mut map = OccupancyBitmap::new(slots, bits);
        assert_eq!(map.data.len(), bytes);
        for i in [0, 3, 4, 7, 8, slots - 1] {
            for j in 1..=bits {
                map.increment(i);
                assert_eq!(map.get(i), j as u8);
            }
        }
        assert_eq!(map.used, 6);
        assert_eq!(map.get(slots - 2), 0);
    }
}

#[test]
fn exact_prefill() {
    let mut map = OccupancyBitmap::new(1024, 1);
    for percent in [0, 50, 80, 90, 95, 100, 0] {
        map.prefill(percent);
        assert_eq!(map.used, 1024 * percent / 100);
        assert_eq!(
            map.data
                .iter()
                .map(|x| x.count_ones() as usize)
                .sum::<usize>(),
            map.used
        );
    }
}

#[test]
fn reference_signature_and_mutations() {
    let key = keygen([0; 32], 10);
    let mut m = [0; 40];
    let mut sig = key.sign(&m).unwrap();
    let mut pk = key.pk();
    assert_eq!(sig.len(), SIG);
    assert!(verify(&pk, &m, &sig));
    assert!(!verify(&pk, &m, &sig[1..]));
    pk[0] ^= 1;
    assert!(!verify(&pk, &m, &sig));
    pk[0] ^= 1;
    m[2] ^= 1;
    assert!(!verify(&pk, &m, &sig));
    m[2] ^= 1;
    for i in [0, 20, 3760, 3764, SIG - 1] {
        sig[i] ^= 1;
        assert!(!verify(&pk, &m, &sig));
        sig[i] ^= 1;
    }
}

#[test]
fn cache_precedes_rotation() {
    let key = keygen([0; 32], 10);
    let mut signer = BalancedForsSigner::new(&key, 1, 1, 0);
    signer.max_fill_ratio = 1.0 / (1 << 20) as f64;
    let (sig, index, tries) = signer.sign(&[0; 40]).unwrap();
    assert_eq!((index, tries), (236261, 477));
    assert!(verify(&key.pk(), &[0; 40], &sig));
    assert_ne!(sig, key.sign(&[0; 40]).unwrap());
    assert_eq!(signer.sign(&[0; 40]), Some((sig, index, 0)));
    assert!(signer.sign(&[1; 40]).is_none());
    assert_eq!(signer.bitmap.used, 1);
}

#[test]
fn shard_rejects_full_local_slot() {
    let key = keygen([0; 32], 10);
    let m = [0; 40];
    // Replica 3 has a nonzero start, so this checks the global-to-local subtraction.
    for id in [0, 3] {
        let mut signer = BalancedForsSigner::new(&key, 2, 4, id);
        let range = signer.start..signer.start + (1 << 18);
        assert_eq!(signer.start, id << 18);
        let first = key.select_balanced(&m, |i| range.contains(&i)).unwrap();
        signer.bitmap.increment(first.index - signer.start);
        signer.bitmap.increment(first.index - signer.start);
        let (sig, next, attempts) = signer.sign(&m).unwrap();
        assert_ne!(next, first.index);
        assert!(range.contains(&next));
        assert!(attempts > first.attempts);
        assert_eq!(signer.bitmap.get(first.index - signer.start), 2);
        assert_eq!(signer.bitmap.get(next - signer.start), 1);
        assert_eq!(signer.bitmap.used_slots(), 2);
        assert!(verify(&key.pk(), &m, &sig));
    }
}

#[test]
fn select_balanced_uses_116_byte_per_attempt_prf() {
    let key = Key::for_grinding_bench([0; 32], 20);
    let m = [7u8; 40];
    let q0 = key.select_balanced(&m, |_| true).unwrap();
    assert_eq!(q0.attempts, 1);
    let mut expected_buf = [0u8; 116];
    expected_buf[..32].copy_from_slice(&key.prf);
    expected_buf[32..52].copy_from_slice(&key.p);
    expected_buf[52..72].copy_from_slice(FRAME);
    expected_buf[72..112].copy_from_slice(&m);
    expected_buf[112..].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(q0.r, node(&hash(&expected_buf)));

    let q1 = key.select_balanced(&m, |idx| idx != q0.index).unwrap();
    assert_eq!(q1.attempts, 2);
    expected_buf[112..].copy_from_slice(&1u32.to_be_bytes());
    assert_eq!(q1.r, node(&hash(&expected_buf)));
    assert_ne!(q0.r, key.select(&m, |_| true).unwrap().r);
}

#[test]
fn rotation_limit_matches_floor() {
    let key = Key::for_grinding_bench([0; 32], 10);
    let mut signer = BalancedForsSigner::new(&key, 1, 1, 0);
    signer.bitmap.used = 943_718;
    assert!(signer.allocate_slot_only(&[0; 40]).is_none());
}

#[test]
#[should_panic]
fn rejects_excessive_shard_count() {
    let key = Key::for_grinding_bench([0; 32], 10);
    let _ = BalancedForsSigner::new(&key, 1, 128, 0);
}

#[test]
fn occupied_slots_preserve_verifier_permutations() {
    use std::{
        io::Write,
        path::Path,
        process::{Command, Stdio},
    };

    fn check(pk: &[u8], message: &Message, signature: &[u8]) {
        assert_eq!(signature.len(), 6_772);
        hash::PERMUTATIONS.set(0);
        assert!(verify(pk, message, signature));
        assert_eq!(hash::PERMUTATIONS.get(), 920);
    }

    let key = keygen([0; 32], 10);
    let pk = key.pk();
    let mut message = [0; 40];
    message[..8].copy_from_slice(b"BALFORS1");
    let vanilla = key.sign(&message).unwrap();
    check(&pk, &message, &vanilla);

    // Enumerate the first five distinct active candidates in per-attempt PRF order.
    let mut occupied = Vec::new();
    let candidates: Vec<_> = (0..=4)
        .map(|_| {
            let candidate = key
                .select_balanced(&message, |index| !occupied.contains(&index))
                .unwrap();
            occupied.push(candidate.index);
            candidate
        })
        .collect();
    assert_ne!(&vanilla[..20], &candidates[0].r);
    let mut signatures = vanilla;
    for (skips, expected) in candidates.iter().enumerate().skip(1) {
        let mut signer = BalancedForsSigner::new(&key, 1, 1, 0);
        for &index in &occupied[..skips] {
            signer.bitmap.increment(index);
        }
        let (signature, index, attempts) = signer.sign(&message).unwrap();
        assert_eq!(index, expected.index);
        assert_eq!(attempts, expected.attempts);
        assert!(attempts > candidates[skips - 1].attempts);
        assert_eq!(&signature[..20], &expected.r);
        check(&pk, &message, &signature);
        signatures.extend(signature);
    }

    // Pass the exact bytes from Rust directly to the pinned upstream verifier.
    let python_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../python");
    let mut upstream = Command::new("python3")
        .current_dir(python_dir)
        .args([
            "-BE",
            "-c",
            r#"
import sys
import upstream_leansphincs as upstream

def count_permutation(state):
    global permutations
    permutations += 1
    return keccak_f(state)

keccak_f = upstream.keccak_f
upstream.keccak_f = count_permutation
data = sys.stdin.buffer.read()
pk, message, signatures = data[:40], data[40:80], data[80:]
assert len(signatures) == 5 * upstream.SIG
for offset in range(0, len(signatures), upstream.SIG):
    permutations = 0
    assert upstream.verify(pk, message, signatures[offset:offset + upstream.SIG]), offset
    assert permutations == 920, (offset, permutations)
"#,
        ])
        .stdin(Stdio::piped())
        .spawn()
        .expect("run the pinned upstream verifier with python3");
    let mut stdin = upstream.stdin.take().unwrap();
    stdin
        .write_all(&[pk.as_slice(), &message, &signatures].concat())
        .unwrap();
    drop(stdin);
    assert!(upstream.wait().unwrap().success());
}
