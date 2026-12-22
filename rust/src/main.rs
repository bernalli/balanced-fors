use balanced_fors::{
    hash::{hash, CALLS},
    *,
};
use std::time::Instant;
fn message(i: usize) -> Message {
    let mut m = [0; 40];
    m[32..].copy_from_slice(&(i as u64).to_be_bytes());
    m
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn export(path: String) {
    let k = keygen([0; 32], 10);
    let mut rows = vec![];
    for r in [1, 4] {
        for id in 0..r {
            let mut signer = BalancedForsSigner::new(&k, 1, r, id);
            for _ in 0..if r == 1 { 2 } else { 1 } {
                let m = message(rows.len());
                let (sig, index, attempts) = signer.sign(&m).unwrap();
                assert!(verify(&k.pk(), &m, &sig));
                if r == 1 {
                    assert_eq!(k.sign(&m).unwrap(), sig);
                }
                rows.push(format!(
                    r#"{{"pk":"{}","m":"{}","sig":"{}","index":{index},"num_replicas":{r},"replica_id":{id},"grinding_attempts":{attempts}}}"#,
                    hex(&k.pk()), hex(&m), hex(&sig)
                ));
            }
        }
    }
    std::fs::write(path, format!("[\n{}\n]\n", rows.join(",\n"))).unwrap();
}

// Sample uniformly inside the active range. This measures placements only.
fn histogram() {
    println!(
        "| placement | max | 0 | 1 | 2 | 3 | 4 | 5 | 6+ |\n|---|---|---|---|---|---|---|---|---|"
    );
    for (label, n) in [("vanilla", 130687), ("tracked", 943718)] {
        let mut bitmap = OccupancyBitmap::new(1 << 20, 1);
        let mut counts = vec![0usize; 1 << 20];
        let mut stream = 0u64;
        for _ in 0..n {
            loop {
                let d = hash(&stream.to_be_bytes());
                stream += 1;
                let i = u32::from_be_bytes(d[..4].try_into().unwrap()) as usize % counts.len();
                if label == "tracked" {
                    if bitmap.get(i) > 0 {
                        continue;
                    }
                    bitmap.increment(i);
                }
                counts[i] += 1;
                break;
            }
        }
        let mut bins = [0; 7];
        for &x in &counts {
            bins[x.min(6)] += 1;
        }
        println!(
            "| {label} | {} | {} |",
            counts.iter().max().unwrap(),
            bins.map(|x| x.to_string()).join(" | ")
        );
    }
}

fn bench() {
    let start = Instant::now();
    let standard = keygen([0; 32], 10);
    let gen = start.elapsed().as_micros();
    let mut signer = BalancedForsSigner::new(&standard, 1, 1, 0);
    let t = Instant::now();
    signer.sign(&message(0)).unwrap();
    println!(
        "| STANDARD | us |\n|---|---|\n| keygen | {gen} |\n| sign | {} |\n",
        t.elapsed().as_micros()
    );
    histogram();
    for k in [standard, Key::for_grinding_bench([0; 32], 20)] {
        println!("\n| b | R | fill | us/sig (randomizer) | Keccak-256/sig (randomizer) |\n|---|---|---|---|---|");
        for r in [1, 16] {
            for fill in [0, 50, 80, 90, 95] {
                let mut replicas: Vec<_> = (0..r)
                    .map(|id| {
                        let mut s = BalancedForsSigner::new(&k, 1, r, id);
                        s.max_fill_ratio = 1.0;
                        s.bitmap.prefill(fill);
                        s
                    })
                    .collect();
                // Keep prefill outside the timer. Measure pure randomizer grinding overhead.
                CALLS.with(|c| c.set(0));
                let start = Instant::now();
                for i in 0..1000 {
                    replicas[i % r].allocate_slot_only(&message(i)).unwrap();
                }
                println!(
                    "| {} | {r} | {fill}% | {:.3} | {:.3} |",
                    k.b,
                    start.elapsed().as_secs_f64() * 1000.,
                    CALLS.with(|c| c.get()) as f64 / 1000.
                );
            }
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("--export-vectors") => export(args.next().unwrap()),
        Some("--bench") => bench(),
        _ => panic!("expected --export-vectors PATH or --bench"),
    }
}
