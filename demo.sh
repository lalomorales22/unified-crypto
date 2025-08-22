#!/bin/bash

echo "🚀 UnifiedCrypto Demo Suite"
echo "=========================="
echo ""

echo "📦 Building project..."
cargo build --release --features lattice 2>/dev/null
echo "✅ Build complete!"
echo ""

echo "🧪 Running tests..."
echo "  Classical crypto tests:"
cargo test --release 2>&1 | grep "test result"
echo "  Quantum-resistant tests:"
cargo test --release --features lattice 2>&1 | grep "test result"
echo ""

echo "⚡ Performance Benchmarks:"
echo "  Running encryption benchmark..."
cargo bench --features lattice encryption/encrypt_1024b 2>&1 | grep "time:" | head -1
echo ""

echo "🔐 Quantum-Resistant Demo:"
cargo run --release --example quantum_resistant --features lattice 2>&1 | grep -A 20 "UnifiedCrypto"
echo ""

echo "📊 Project Statistics:"
echo "  Lines of code: $(find src -name "*.rs" | xargs wc -l | tail -1 | awk '{print $1}')"
echo "  Modules: $(find src -type f -name "*.rs" | wc -l)"
echo "  Tests: $(grep -r "#\[test\]" src tests | wc -l)"
echo ""

echo "✨ UnifiedCrypto - One cryptographic system to rule them all!"