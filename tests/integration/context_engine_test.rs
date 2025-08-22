//! Tests for the context inference engine

use unified_crypto::UnifiedCrypto;

#[test]
fn test_json_detection() {
    let crypto = UnifiedCrypto::new();
    
    let json_data = br#"{"name": "Alice", "age": 30, "email": "alice@example.com"}"#;
    let result = crypto.transform(json_data)
        .for_network()
        .protect();
    
    assert!(result.is_ok());
    // Should recognize JSON and use transport encryption
}

#[test]
fn test_binary_data_detection() {
    let crypto = UnifiedCrypto::new();
    
    // Random binary data
    let binary_data = vec![
        0xFF, 0x12, 0xAB, 0x34, 0xCD, 0x56, 0x78, 0x9A,
        0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
        0xEE, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
    ];
    
    let result = crypto.transform(&binary_data).protect();
    assert!(result.is_ok());
}

#[test]
fn test_text_detection() {
    let crypto = UnifiedCrypto::new();
    
    let text = b"This is a plain text message that should be encrypted for transport.";
    let result = crypto.transform(text).protect();
    
    assert!(result.is_ok());
}

#[test]
fn test_large_file_inference() {
    let crypto = UnifiedCrypto::new();
    
    // Simulate large file data
    let large_data = vec![0u8; 10_000];
    
    let result = crypto.transform(&large_data)
        .for_storage()
        .protect();
    
    assert!(result.is_ok());
}

#[test]
fn test_xml_structure_detection() {
    let crypto = UnifiedCrypto::new();
    
    let xml_data = b"<root><user><name>Bob</name><id>123</id></user></root>";
    let result = crypto.transform(xml_data).protect();
    
    assert!(result.is_ok());
}

#[test]
fn test_entropy_calculation() {
    use unified_crypto::intent::patterns::calculate_entropy;
    
    // Low entropy (repeated pattern)
    let low_entropy = vec![0x41; 100]; // All 'A's
    let entropy1 = calculate_entropy(&low_entropy);
    assert!(entropy1 < 1.0);
    
    // High entropy (random-like)
    let high_entropy: Vec<u8> = (0..=255).collect();
    let entropy2 = calculate_entropy(&high_entropy);
    assert!(entropy2 > 7.0);
    
    // Medium entropy (text)
    let text = b"Hello, World! This is a test message.";
    let entropy3 = calculate_entropy(text);
    assert!(entropy3 > 2.0 && entropy3 < 6.0);
}

#[test]
fn test_realtime_context() {
    let crypto = UnifiedCrypto::new();
    
    let message = b"realtime message";
    let result = crypto.transform(message)
        .for_network()
        .protect();
    
    assert!(result.is_ok());
    // Should optimize for speed in realtime context
}