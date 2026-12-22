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
    assert_eq!((index, tries), (39840, 587));
    assert_eq!(sig, key.sign(&[0; 40]).unwrap());
    assert_eq!(signer.sign(&[0; 40]), Some((sig, index, 0)));
    assert!(signer.sign(&[1; 40]).is_none());
    assert_eq!(signer.bitmap.used, 1);
}

#[test]
fn shard_rejects_full_local_slot() {
    let key = keygen([0; 32], 10);
    let m = [0; 40];
    let mut signer = BalancedForsSigner::new(&key, 2, 4, 0);
    let index = key.select(&m, |_| true).unwrap().index;
    signer.bitmap.increment(index);
    signer.bitmap.increment(index);
    let (sig, next, _) = signer.sign(&m).unwrap();
    assert_ne!(next, index);
    assert!(next < 1 << 18);
    assert!(verify(&key.pk(), &m, &sig));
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
