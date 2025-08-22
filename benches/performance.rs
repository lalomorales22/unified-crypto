//! Performance benchmarks for UnifiedCrypto

use criterion::{black_box, criterion_group, criterion_main, Criterion, Throughput};
use unified_crypto::{SecurityLevel, UnifiedCrypto};

fn benchmark_encryption(c: &mut Criterion) {
    let crypto = UnifiedCrypto::new();
    
    let mut group = c.benchmark_group("encryption");
    
    // Benchmark different data sizes
    for size in [64, 256, 1024, 4096, 16384] {
        let data = vec![0u8; size];
        
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(format!("encrypt_{}b", size), |b| {
            b.iter(|| {
                crypto
                    .transform(black_box(&data))
                    .encrypt()
                    .unwrap()
            });
        });
    }
    
    group.finish();
}

fn benchmark_hashing(c: &mut Criterion) {
    let crypto = UnifiedCrypto::new();
    
    let mut group = c.benchmark_group("hashing");
    
    for size in [64, 256, 1024, 4096] {
        let data = vec![0u8; size];
        
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function(format!("hash_{}b", size), |b| {
            b.iter(|| {
                crypto
                    .transform(black_box(&data))
                    .one_way()
                    .unwrap()
            });
        });
    }
    
    group.finish();
}

fn benchmark_context_inference(c: &mut Criterion) {
    let crypto = UnifiedCrypto::new();
    
    let mut group = c.benchmark_group("context_inference");
    
    // JSON data
    let json_data = br#"{"name": "Alice", "age": 30, "data": "test"}"#;
    group.bench_function("infer_json", |b| {
        b.iter(|| {
            crypto.transform(black_box(json_data)).protect().unwrap()
        });
    });
    
    // Binary data
    let binary_data = vec![0xFF; 256];
    group.bench_function("infer_binary", |b| {
        b.iter(|| {
            crypto.transform(black_box(&binary_data)).protect().unwrap()
        });
    });
    
    // Plain text
    let text_data = b"This is plain text that needs protection";
    group.bench_function("infer_text", |b| {
        b.iter(|| {
            crypto.transform(black_box(text_data)).protect().unwrap()
        });
    });
    
    group.finish();
}

fn benchmark_key_operations(c: &mut Criterion) {
    let crypto = UnifiedCrypto::new();
    
    let mut group = c.benchmark_group("key_operations");
    
    // Key generation
    group.bench_function("generate_keypair", |b| {
        b.iter(|| {
            crypto.generate_keypair().unwrap()
        });
    });
    
    // Key derivation
    let master = b"master-key-material-for-derivation";
    group.bench_function("derive_keys", |b| {
        b.iter(|| {
            crypto
                .transform(black_box(master))
                .derive_session()
                .unwrap()
        });
    });
    
    group.finish();
}

fn benchmark_security_levels(c: &mut Criterion) {
    let mut group = c.benchmark_group("security_levels");
    
    let data = vec![0u8; 1024];
    
    for level in [SecurityLevel::Low, SecurityLevel::Medium, SecurityLevel::High] {
        let crypto = UnifiedCrypto::with_security(level);
        
        group.bench_function(format!("{:?}_encrypt", level), |b| {
            b.iter(|| {
                crypto
                    .transform(black_box(&data))
                    .encrypt()
                    .unwrap()
            });
        });
    }
    
    group.finish();
}

fn benchmark_signatures(c: &mut Criterion) {
    let crypto = UnifiedCrypto::new();
    let (public_key, secret_key) = crypto.generate_keypair().unwrap();
    
    let mut group = c.benchmark_group("signatures");
    
    let message = b"Message to sign for benchmarking";
    
    // Signing
    group.bench_function("sign", |b| {
        b.iter(|| {
            crypto
                .transform(black_box(message))
                .prove_authorship(&secret_key)
                .unwrap()
        });
    });
    
    // Verification
    let signature = crypto
        .transform(message)
        .prove_authorship(&secret_key)
        .unwrap();
    
    group.bench_function("verify", |b| {
        b.iter(|| {
            crypto
                .transform(black_box(message))
                .verify_authorship(&signature, &public_key)
                .unwrap()
        });
    });
    
    group.finish();
}

fn benchmark_random_generation(c: &mut Criterion) {
    let crypto = UnifiedCrypto::new();
    
    let mut group = c.benchmark_group("random");
    
    for size in [16, 32, 64, 256] {
        group.bench_function(format!("random_{}b", size), |b| {
            b.iter(|| {
                crypto.random_bytes(size).unwrap()
            });
        });
    }
    
    group.finish();
}

criterion_group!(
    benches,
    benchmark_encryption,
    benchmark_hashing,
    benchmark_context_inference,
    benchmark_key_operations,
    benchmark_security_levels,
    benchmark_signatures,
    benchmark_random_generation
);

criterion_main!(benches);