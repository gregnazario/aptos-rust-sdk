//! Integration tests demonstrating the account management functionality

#[cfg(test)]
mod tests {
    use super::super::{Account, AccountManager};
    use hex;

    #[test]
    fn test_complete_account_workflow() {
        // Create an account manager
        let manager = AccountManager::new();

        // Generate a new account
        let account = manager.generate_single_key_account().unwrap();

        // Verify we can get account properties
        let address = account.address();
        let auth_key = account.auth_key();

        assert_eq!(auth_key.account_address(), address);

        // Test message signing and verification
        let message = b"Hello, Aptos blockchain!";
        let signature = account.sign_message(message).unwrap();

        // Verify the signature
        let is_valid = account.verify_signature(message, &signature).unwrap();
        assert!(is_valid, "Signature should be valid");

        // Verify signature fails with wrong message
        let wrong_message = b"Wrong message";
        let is_valid_wrong = account.verify_signature(wrong_message, &signature).unwrap();
        assert!(
            !is_valid_wrong,
            "Signature should be invalid for wrong message"
        );

        println!("✅ Account workflow test passed!");
        println!("   Address: {}", address);
        println!("   Auth Key: {:?}", auth_key);
        println!("   Message signed and verified successfully");
    }

    #[test]
    fn test_account_creation_from_known_private_key() {
        let manager = AccountManager::new();

        // Use the same test private key from existing examples
        let test_private_key_hex =
            "4aeeeb3f286caa91984d4a16d424786c7aa26947050b00e84ab7033f2aab0c2d";

        // Create account from hex
        let account = manager
            .single_key_account_from_hex(test_private_key_hex)
            .unwrap();

        // The address should be deterministic
        let address_str = account.address().to_string();

        // Test that we get the same account when recreating from the same key
        let account2 = manager
            .single_key_account_from_hex(test_private_key_hex)
            .unwrap();
        assert_eq!(
            account.address(),
            account2.address(),
            "Addresses should be identical"
        );
        assert_eq!(
            account.auth_key(),
            account2.auth_key(),
            "Auth keys should be identical"
        );

        // Test cross-account signature verification
        let message = b"Cross account test";
        let signature = account.sign_message(message).unwrap();
        let is_valid = account2.verify_signature(message, &signature).unwrap();
        assert!(is_valid, "Same account should verify its own signature");

        println!("✅ Deterministic account creation test passed!");
        println!("   Address: {}", address_str);
        println!("   Both accounts have identical properties");
    }

    #[test]
    fn test_multiple_accounts_interaction() {
        let manager = AccountManager::new();

        // Create multiple accounts
        let account1 = manager.generate_single_key_account().unwrap();
        let account2 = manager.generate_single_key_account().unwrap();
        let account3 = manager.generate_single_key_account().unwrap();

        // Verify they have different addresses
        assert_ne!(account1.address(), account2.address());
        assert_ne!(account2.address(), account3.address());
        assert_ne!(account1.address(), account3.address());

        // Test that each account can only verify its own signatures
        let message = b"Multi-account test message";

        let sig1 = account1.sign_message(message).unwrap();
        let sig2 = account2.sign_message(message).unwrap();
        let sig3 = account3.sign_message(message).unwrap();

        // Each account should verify its own signature
        assert!(account1.verify_signature(message, &sig1).unwrap());
        assert!(account2.verify_signature(message, &sig2).unwrap());
        assert!(account3.verify_signature(message, &sig3).unwrap());

        // But not signatures from other accounts
        assert!(!account1.verify_signature(message, &sig2).unwrap());
        assert!(!account1.verify_signature(message, &sig3).unwrap());
        assert!(!account2.verify_signature(message, &sig1).unwrap());
        assert!(!account2.verify_signature(message, &sig3).unwrap());
        assert!(!account3.verify_signature(message, &sig1).unwrap());
        assert!(!account3.verify_signature(message, &sig2).unwrap());

        println!("✅ Multiple accounts interaction test passed!");
        println!("   Account 1: {}", account1.address());
        println!("   Account 2: {}", account2.address());
        println!("   Account 3: {}", account3.address());
        println!("   All accounts have unique addresses and isolated signatures");
    }

    #[test]
    fn test_hex_export_import_roundtrip() {
        let manager = AccountManager::new();

        // Generate an account
        let original_account = manager.generate_single_key_account().unwrap();

        // Export private key as hex
        let private_key_hex = original_account.private_key_hex();
        let public_key_hex = original_account.public_key_hex();

        // Verify hex format
        assert!(private_key_hex.starts_with("0x"));
        assert!(public_key_hex.starts_with("0x"));
        assert_eq!(private_key_hex.len(), 66); // 0x + 64 hex characters
        assert_eq!(public_key_hex.len(), 66); // 0x + 64 hex characters

        // Import the account back from hex
        let imported_account = manager
            .single_key_account_from_hex(&private_key_hex)
            .unwrap();

        // Verify they're identical
        assert_eq!(original_account.address(), imported_account.address());
        assert_eq!(original_account.auth_key(), imported_account.auth_key());
        assert_eq!(
            original_account.public_key_hex(),
            imported_account.public_key_hex()
        );
        assert_eq!(
            original_account.private_key_hex(),
            imported_account.private_key_hex()
        );

        // Test that signatures work the same
        let message = b"Roundtrip test";
        let orig_sig = original_account.sign_message(message).unwrap();
        let import_sig = imported_account.sign_message(message).unwrap();

        // Both should verify with both accounts
        assert!(original_account
            .verify_signature(message, &orig_sig)
            .unwrap());
        assert!(original_account
            .verify_signature(message, &import_sig)
            .unwrap());
        assert!(imported_account
            .verify_signature(message, &orig_sig)
            .unwrap());
        assert!(imported_account
            .verify_signature(message, &import_sig)
            .unwrap());

        println!("✅ Hex export/import roundtrip test passed!");
        println!("   Private key hex: {}", private_key_hex);
        println!("   Public key hex: {}", public_key_hex);
        println!("   Original and imported accounts are identical");
    }

    #[test]
    fn test_account_with_different_message_types() {
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();

        // Test with different types of messages
        let test_cases = vec![
            ("Empty message", Vec::<u8>::new()),
            ("Short message", b"Hi".to_vec()),
            ("Long message", "Lorem ipsum dolor sit amet, consectetur adipiscing elit. Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat.".as_bytes().to_vec()),
            ("Binary data", vec![0u8, 1, 2, 3, 255, 254, 128, 127]),
            ("UTF-8 message", "Hello 世界! 🚀".as_bytes().to_vec()),
            ("JSON-like", br#"{"type":"transaction","sender":"0x123"}"#.to_vec()),
        ];

        let num_test_cases = test_cases.len();
        for (description, message) in test_cases {
            let signature = account.sign_message(&message).unwrap();
            let is_valid = account.verify_signature(&message, &signature).unwrap();
            assert!(is_valid, "Failed to verify signature for: {}", description);

            // Test with modified message
            if !message.is_empty() {
                let mut modified_message = message.clone();
                modified_message[0] = modified_message[0].wrapping_add(1);
                let is_valid_modified = account
                    .verify_signature(&modified_message, &signature)
                    .unwrap();
                assert!(
                    !is_valid_modified,
                    "Should not verify modified message for: {}",
                    description
                );
            }
        }

        println!("✅ Different message types test passed!");
        println!(
            "   Successfully signed and verified {} different message types",
            num_test_cases
        );
    }

    #[test]
    fn test_account_manager_error_handling() {
        let manager = AccountManager::new();

        // Test invalid hex strings
        let too_long_hex = format!("0x{}", "a".repeat(65));
        let invalid_hex_cases = vec![
            "invalid_hex",
            "0x",          // too short
            "0xgg",        // invalid characters
            "0x123",       // odd length
            &too_long_hex, // too long
        ];

        for invalid_hex in invalid_hex_cases {
            let result = manager.single_key_account_from_hex(invalid_hex);
            assert!(
                result.is_err(),
                "Should fail for invalid hex: {}",
                invalid_hex
            );
        }

        // Test that valid hex works
        let valid_hex = "0x4aeeeb3f286caa91984d4a16d424786c7aa26947050b00e84ab7033f2aab0c2d";
        let result = manager.single_key_account_from_hex(valid_hex);
        assert!(result.is_ok(), "Should succeed for valid hex");

        println!("✅ Error handling test passed!");
        println!("   Invalid hex strings properly rejected");
        println!("   Valid hex string properly accepted");
    }

    #[test]
    fn test_signature_verification_edge_cases() {
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();

        let message = b"Test message";
        let signature = account.sign_message(message).unwrap();

        // Test invalid signature formats
        let invalid_signatures = vec![
            Vec::new(),      // empty
            vec![0u8],       // too short
            vec![0u8; 63],   // one byte short
            vec![0u8; 65],   // one byte too long
            vec![255u8; 64], // wrong format but correct length
        ];

        for invalid_sig in invalid_signatures {
            let result = account.verify_signature(message, &invalid_sig);
            // Should either return false or error, but not panic
            match result {
                Ok(false) => (), // Expected
                Err(_) => (),    // Also expected for malformed signatures
                Ok(true) => panic!("Should not verify invalid signature"),
            }
        }

        // Test that the original signature still works
        assert!(account.verify_signature(message, &signature).unwrap());

        println!("✅ Signature verification edge cases test passed!");
        println!("   Invalid signature formats handled gracefully");
        println!("   Valid signature still verifies correctly");
    }

    #[test]
    fn test_account_properties_consistency() {
        let manager = AccountManager::new();

        // Generate multiple accounts and verify consistency
        for i in 0..10 {
            let account = manager.generate_single_key_account().unwrap();

            // Verify address is derived from auth key
            assert_eq!(account.address(), account.auth_key().account_address());

            // Verify hex exports are valid
            let private_hex = account.private_key_hex();
            let public_hex = account.public_key_hex();

            assert!(private_hex.starts_with("0x"));
            assert!(public_hex.starts_with("0x"));
            assert_eq!(private_hex.len(), 66);
            assert_eq!(public_hex.len(), 66);

            // Verify we can decode the hex
            let private_bytes = hex::decode(private_hex.trim_start_matches("0x")).unwrap();
            let public_bytes = hex::decode(public_hex.trim_start_matches("0x")).unwrap();

            assert_eq!(private_bytes.len(), 32);
            assert_eq!(public_bytes.len(), 32);

            // Verify the account can sign and verify
            let test_message = format!("Test message {}", i).into_bytes();
            let signature = account.sign_message(&test_message).unwrap();
            assert!(account.verify_signature(&test_message, &signature).unwrap());

            if i % 2 == 0 {
                println!("   Account {}: {} ✓", i, account.address());
            }
        }

        println!("✅ Account properties consistency test passed!");
        println!("   All 10 generated accounts have consistent properties");
    }
}
