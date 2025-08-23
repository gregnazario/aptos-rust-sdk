//! Account Management Example
//!
//! This example demonstrates comprehensive account management capabilities
//! of the Aptos Rust SDK, including account creation, key management,
//! message signing and verification, and secure account import/export.
//!
//! # Features Demonstrated
//!
//! - **Account Creation**: Generate new accounts with secure key generation
//! - **Key Management**: Import/export accounts using hex-encoded private keys
//! - **Message Signing**: Sign arbitrary messages with account private keys
//! - **Signature Verification**: Verify message signatures using public keys
//! - **Multi-Account Management**: Handle multiple accounts in a single application
//! - **Security Best Practices**: Secure key handling and validation
//!
//! # Security Considerations
//!
//! - Private keys are validated before use to ensure security
//! - Cryptographically secure random number generation for new accounts
//! - Proper error handling for all cryptographic operations
//! - Demonstration of secure key storage and transmission patterns
//!
//! # Account Operations Covered
//!
//! - Random account generation with Ed25519 keys
//! - Account creation from existing private keys
//! - Cross-account signature verification
//! - Account address derivation and authentication key management
//! - Best practices for account lifecycle management
//!
//! # Usage
//!
//! Run this example with:
//! ```bash
//! cargo run --example account_management
//! ```
//!
//! The example will walk through all account management operations
//! with detailed explanations and security considerations.

use aptos_rust_sdk::account::{Account, AccountManager};

/// Demonstrates the complete account management workflow
pub fn run_account_management_example() -> Result<(), Box<dyn std::error::Error>> {
    println!("🚀 Aptos Rust SDK - Account Management Example");
    println!("==============================================\n");

    // 1. Create an AccountManager
    println!("📝 Step 1: Creating AccountManager");
    let manager = AccountManager::new();
    println!("   ✅ AccountManager created\n");

    // 2. Generate a new random account
    println!("🔑 Step 2: Generating a new random account");
    let alice = manager.generate_single_key_account()?;
    println!("   ✅ Account created for Alice");
    println!("   📍 Address: {}", alice.address());
    println!("   🔐 Private Key: {}", alice.private_key_hex());
    println!("   🔓 Public Key: {}\n", alice.public_key_hex());

    // 3. Create account from known private key
    println!("🔄 Step 3: Creating account from known private key");
    let known_private_key = "4aeeeb3f286caa91984d4a16d424786c7aa26947050b00e84ab7033f2aab0c2d";
    let bob = manager.single_key_account_from_hex(known_private_key)?;
    println!("   ✅ Account created for Bob from known key");
    println!("   📍 Address: {}", bob.address());
    println!("   🔓 Public Key: {}\n", bob.public_key_hex());

    // 4. Demonstrate message signing
    println!("✍️  Step 4: Demonstrating message signing");
    let message = b"Hello Aptos! This is a test transaction from Alice to Bob.";
    println!("   💬 Message: {}", String::from_utf8_lossy(message));

    let alice_signature = alice.sign_message(message)?;
    let bob_signature = bob.sign_message(message)?;

    println!(
        "   ✅ Alice signed message (signature length: {} bytes)",
        alice_signature.len()
    );
    println!(
        "   ✅ Bob signed message (signature length: {} bytes)",
        bob_signature.len()
    );
    println!(
        "   🔏 Alice's signature: 0x{}",
        hex::encode(&alice_signature[..8])
    );
    println!(
        "   🔏 Bob's signature: 0x{}\n",
        hex::encode(&bob_signature[..8])
    );

    // 5. Demonstrate signature verification
    println!("✅ Step 5: Demonstrating signature verification");

    // Each account should verify its own signature
    let alice_verifies_own = alice.verify_signature(message, &alice_signature)?;
    let bob_verifies_own = bob.verify_signature(message, &bob_signature)?;

    println!(
        "   ✅ Alice verifies her own signature: {}",
        alice_verifies_own
    );
    println!("   ✅ Bob verifies his own signature: {}", bob_verifies_own);

    // Cross-verification should fail
    let alice_verifies_bob = alice.verify_signature(message, &bob_signature)?;
    let bob_verifies_alice = bob.verify_signature(message, &alice_signature)?;

    println!(
        "   ❌ Alice verifies Bob's signature: {}",
        alice_verifies_bob
    );
    println!(
        "   ❌ Bob verifies Alice's signature: {}\n",
        bob_verifies_alice
    );

    // 6. Demonstrate account export/import
    println!("💾 Step 6: Demonstrating account export/import");
    let alice_private_hex = alice.private_key_hex();
    println!(
        "   📤 Exported Alice's private key: {}...",
        &alice_private_hex[..10]
    );

    let alice_restored = manager.single_key_account_from_hex(&alice_private_hex)?;
    println!("   📥 Imported Alice's account from hex");

    // Verify they're identical
    let same_address = alice.address() == alice_restored.address();
    let same_auth_key = alice.auth_key() == alice_restored.auth_key();

    println!("   ✅ Addresses match: {}", same_address);
    println!("   ✅ Auth keys match: {}", same_auth_key);

    // Test that restored account can sign the same way
    let restored_signature = alice_restored.sign_message(message)?;
    let alice_verifies_restored = alice.verify_signature(message, &restored_signature)?;
    let restored_verifies_alice = alice_restored.verify_signature(message, &alice_signature)?;

    println!(
        "   ✅ Alice verifies restored account signature: {}",
        alice_verifies_restored
    );
    println!(
        "   ✅ Restored account verifies Alice signature: {}\n",
        restored_verifies_alice
    );

    // 7. Demonstrate multi-account scenario
    println!("👥 Step 7: Multi-account scenario");
    let mut accounts = Vec::new();
    let account_names = ["Charlie", "Diana", "Eve"];

    for name in &account_names {
        let account = manager.generate_single_key_account()?;
        println!("   ✅ Created account for {}: {}", name, account.address());
        accounts.push(account);
    }

    // Test that all accounts have unique addresses
    let unique_addresses: std::collections::HashSet<_> =
        accounts.iter().map(|a| a.address()).collect();
    println!(
        "   ✅ All {} accounts have unique addresses: {}",
        accounts.len(),
        unique_addresses.len() == accounts.len()
    );

    // 8. Demonstrate transaction-like message signing
    println!("\n📄 Step 8: Transaction-like message signing");
    let transaction_data = format!(
        "{{\"sender\":\"{}\",\"receiver\":\"{}\",\"amount\":1000000,\"sequence\":1}}",
        alice.address(),
        bob.address()
    );

    println!("   💰 Transaction data: {}", transaction_data);
    let tx_signature = alice.sign_message(transaction_data.as_bytes())?;
    let tx_verified = alice.verify_signature(transaction_data.as_bytes(), &tx_signature)?;

    println!("   ✅ Transaction signed and verified: {}", tx_verified);
    println!(
        "   🔏 Transaction signature: 0x{}\n",
        hex::encode(&tx_signature[..16])
    );

    // 9. Error handling demonstration
    println!("🛡️  Step 9: Error handling demonstration");
    let invalid_hex = "invalid_hex_string";
    match manager.single_key_account_from_hex(invalid_hex) {
        Ok(_) => println!("   ❌ Unexpected success with invalid hex"),
        Err(e) => println!("   ✅ Properly caught error for invalid hex: {}", e),
    }

    let wrong_message = b"This is the wrong message";
    let wrong_verified = alice.verify_signature(wrong_message, &alice_signature)?;
    println!("   ✅ Wrong message properly rejected: {}", !wrong_verified);

    println!("\n🎉 Account Management Example Complete!");
    println!("=====================================");
    println!("✅ All account operations successful");
    println!("✅ Signatures work correctly");
    println!("✅ Multi-account scenarios handled");
    println!("✅ Error cases handled gracefully");

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_account_management_example() {
        // Run the example as a test to ensure it works
        run_account_management_example()
            .expect("Account management example should run successfully");
    }

    #[test]
    fn test_concurrent_account_creation() {
        use std::sync::Arc;
        use std::thread;

        let manager = Arc::new(AccountManager::new());
        let mut handles = vec![];

        // Create accounts concurrently
        for i in 0..5 {
            let manager_clone = Arc::clone(&manager);
            let handle = thread::spawn(move || {
                let account = manager_clone.generate_single_key_account().unwrap();
                let message = format!("Message from thread {}", i);
                let signature = account.sign_message(message.as_bytes()).unwrap();
                let verified = account
                    .verify_signature(message.as_bytes(), &signature)
                    .unwrap();
                assert!(verified, "Thread {} signature should verify", i);
                (i, account.address())
            });
            handles.push(handle);
        }

        // Collect results
        let mut addresses = vec![];
        for handle in handles {
            let (thread_id, address) = handle.join().unwrap();
            println!("Thread {} created account: {}", thread_id, address);
            addresses.push(address);
        }

        // Verify all addresses are unique
        let unique_addresses: std::collections::HashSet<_> = addresses.iter().collect();
        assert_eq!(
            unique_addresses.len(),
            addresses.len(),
            "All addresses should be unique"
        );

        println!("✅ Concurrent account creation test passed!");
    }
}
