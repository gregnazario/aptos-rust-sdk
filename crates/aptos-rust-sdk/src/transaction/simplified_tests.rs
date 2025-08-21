//! Simplified comprehensive tests for transaction builder
//! 
//! This module focuses on testing functionality without accessing private fields

#[cfg(test)]
mod tests {
    use super::super::{TransactionBuilder, FluentTransactionBuilder, IntoTransactionArgument};
    use crate::account::{Account, AccountManager};
    use aptos_rust_sdk_types::api_types::{
        address::AccountAddress,
        chain_id::ChainId,
        transaction::GenerateSigningMessage,
    };

    /// Test helper to create test accounts
    fn create_test_accounts() -> (impl Account, impl Account, impl Account) {
        let manager = AccountManager::new();
        let account1 = manager.generate_single_key_account().unwrap();
        let account2 = manager.generate_single_key_account().unwrap();
        let account3 = manager.generate_single_key_account().unwrap();
        (account1, account2, account3)
    }

    #[test]
    fn test_transaction_builder_defaults_functionality() {
        // Test that defaults work by building transactions successfully
        let builder = TransactionBuilder::with_defaults(ChainId::Testnet);
        let (account, recipient, _) = create_test_accounts();
        
        let tx = builder
            .sender(account.address())
            .transfer(recipient.address(), 1000)
            .unwrap()
            .build()
            .unwrap();
        
        // Verify the transaction is signable and valid
        let signing_msg = tx.generate_signing_message().unwrap();
        assert!(!signing_msg.is_empty());
        
        let signature = account.sign_message(&signing_msg).unwrap();
        assert!(account.verify_signature(&signing_msg, &signature).unwrap());
    }

    #[test]
    fn test_all_chain_ids_work() {
        let chain_ids = vec![
            ChainId::Mainnet,
            ChainId::Testnet,
            ChainId::Testing,
        ];
        
        for chain_id in chain_ids {
            let builder = TransactionBuilder::with_defaults(chain_id);
            let (account, recipient, _) = create_test_accounts();
            
            let result = builder
                .sender(account.address())
                .transfer(recipient.address(), 1000)
                .unwrap()
                .build();
            
            assert!(result.is_ok(), "Failed to build transaction for chain_id: {:?}", chain_id);
            
            let tx = result.unwrap();
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = account.sign_message(&signing_msg).unwrap();
            assert!(account.verify_signature(&signing_msg, &signature).unwrap());
        }
    }

    #[test]
    fn test_various_sequence_numbers() {
        let (account, recipient, _) = create_test_accounts();
        
        // Test various sequence numbers
        let sequence_numbers = vec![0, 1, 1000, u64::MAX - 1, u64::MAX];
        
        for seq in sequence_numbers {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .sequence_number(seq)
                .transfer(recipient.address(), 1000)
                .unwrap()
                .build()
                .unwrap();
            
            // Verify transaction is valid
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = account.sign_message(&signing_msg).unwrap();
            assert!(account.verify_signature(&signing_msg, &signature).unwrap());
        }
    }

    #[test]
    fn test_various_gas_configurations() {
        let (account, recipient, _) = create_test_accounts();
        
        let gas_configs = vec![
            (1, 1),                    // Minimum
            (100_000, 100),           // Standard
            (1_000_000, 10_000),      // High
            (u64::MAX, u64::MAX),     // Maximum
        ];
        
        for (gas_amount, gas_price) in gas_configs {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .max_gas_amount(gas_amount)
                .gas_unit_price(gas_price)
                .transfer(recipient.address(), 1000)
                .unwrap()
                .build()
                .unwrap();
            
            // Verify transaction is signable
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = account.sign_message(&signing_msg).unwrap();
            assert!(account.verify_signature(&signing_msg, &signature).unwrap());
        }
    }

    #[test]
    fn test_transfer_amount_boundaries() {
        let (account, recipient, _) = create_test_accounts();
        
        let amounts = vec![1, 1000, 1_000_000, u64::MAX];
        
        for amount in amounts {
            let result = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .transfer(recipient.address(), amount);
            
            assert!(result.is_ok(), "Failed to create transfer for amount: {}", amount);
            
            let tx = result.unwrap().build().unwrap();
            let signing_msg = tx.generate_signing_message().unwrap();
            assert!(!signing_msg.is_empty());
        }
    }

    #[test]
    fn test_multiple_recipients_pattern() {
        let (sender, recipient1, recipient2) = create_test_accounts();
        let recipient3 = AccountManager::new().generate_single_key_account().unwrap();
        
        let recipients = vec![
            (recipient1.address(), 1_000_000u64),
            (recipient2.address(), 2_000_000u64),
            (recipient3.address(), 3_000_000u64),
        ];
        
        let mut transactions = Vec::new();
        for (i, (recipient_addr, amount)) in recipients.iter().enumerate() {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .transfer(*recipient_addr, *amount)
                .unwrap()
                .build()
                .unwrap();
            
            // Verify can be signed
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = sender.sign_message(&signing_msg).unwrap();
            assert!(sender.verify_signature(&signing_msg, &signature).unwrap());
            
            transactions.push(tx);
        }
        
        assert_eq!(transactions.len(), 3);
    }

    #[test]
    fn test_argument_type_conversion_comprehensive() {
        // Test all supported argument types
        let test_cases = vec![
            ("u8", 255u8.into_transaction_argument().unwrap()),
            ("u16", 65535u16.into_transaction_argument().unwrap()),
            ("u32", u32::MAX.into_transaction_argument().unwrap()),
            ("u64", u64::MAX.into_transaction_argument().unwrap()),
            ("u128", u128::MAX.into_transaction_argument().unwrap()),
            ("bool_true", true.into_transaction_argument().unwrap()),
            ("bool_false", false.into_transaction_argument().unwrap()),
            ("string", "hello world".into_transaction_argument().unwrap()),
            ("empty_string", "".into_transaction_argument().unwrap()),
            ("account_address", AccountAddress::ZERO.into_transaction_argument().unwrap()),
            ("byte_vector", vec![1u8, 2, 3, 4, 5].into_transaction_argument().unwrap()),
            ("empty_vector", Vec::<u8>::new().into_transaction_argument().unwrap()),
        ];
        
        for (name, arg_bytes) in test_cases {
            println!("Testing argument type: {}", name);
            assert!(!arg_bytes.is_empty() || name.contains("empty"));
        }
    }

    #[test]
    fn test_entry_function_module_validation() {
        let (account, _recipient, _) = create_test_accounts();
        
        // Test that valid modules work
        let valid_result = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(account.address())
            .entry_function("0x1::aptos_account", "transfer", vec![], vec![1000u64]);
        assert!(valid_result.is_ok(), "Valid module should work");
        
        // Test that invalid modules fail
        let invalid_result = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(account.address())
            .entry_function("invalid_format", "test", vec![], vec![42u64]);
        assert!(invalid_result.is_err(), "Invalid module should fail");
    }

    #[test]
    fn test_transaction_consistency() {
        let (account, recipient, _) = create_test_accounts();
        
        // Create identical transactions
        let tx1 = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(account.address())
            .sequence_number(42)
            .transfer(recipient.address(), 1_000_000)
            .unwrap()
            .build()
            .unwrap();
        
        let tx2 = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(account.address())
            .sequence_number(42)
            .transfer(recipient.address(), 1_000_000)
            .unwrap()
            .build()
            .unwrap();
        
        // Verify transactions are identical
        let serialized1 = tx1.to_vec();
        let serialized2 = tx2.to_vec();
        assert_eq!(serialized1, serialized2);
        
        // Verify signing messages are identical
        let msg1 = tx1.generate_signing_message().unwrap();
        let msg2 = tx2.generate_signing_message().unwrap();
        assert_eq!(msg1, msg2);
    }

    #[test]
    fn test_builder_method_chaining() {
        let (account, recipient, _) = create_test_accounts();
        
        // Test different method orders produce same result
        let tx1 = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(1)
            .max_gas_amount(100_000)
            .gas_unit_price(100)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(9999999999)
            .transfer(recipient.address(), 1000)
            .unwrap()
            .build()
            .unwrap();
        
        let tx2 = TransactionBuilder::new()
            .chain_id(ChainId::Testnet)
            .gas_unit_price(100)
            .expiration_timestamp_secs(9999999999)
            .max_gas_amount(100_000)
            .sequence_number(1)
            .sender(account.address())
            .transfer(recipient.address(), 1000)
            .unwrap()
            .build()
            .unwrap();
        
        // Both should result in equivalent transactions
        let msg1 = tx1.generate_signing_message().unwrap();
        let msg2 = tx2.generate_signing_message().unwrap();
        assert_eq!(msg1, msg2);
    }

    #[test]
    fn test_builder_error_conditions() {
        let (account, _recipient, _) = create_test_accounts();
        
        // Test missing sender
        let result = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sequence_number(0)
            .build();
        assert!(result.is_err());
        
        // Test missing sequence number
        let result = TransactionBuilder::new()
            .sender(account.address())
            .max_gas_amount(100_000)
            .gas_unit_price(100)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(9999999999)
            .build();
        assert!(result.is_err());
        
        // Test invalid module address format
        let result = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(account.address())
            .entry_function("invalid_format", "test", vec![], vec![42u64]);
        assert!(result.is_err());
    }

    #[test]
    fn test_large_batch_creation() {
        let batch_size = 1000;
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        
        let mut transactions = Vec::with_capacity(batch_size);
        
        for i in 0..batch_size {
            let recipient = manager.generate_single_key_account().unwrap();
            
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .transfer(recipient.address(), 1_000_000 + (i as u64))
                .unwrap()
                .build()
                .unwrap();
            
            transactions.push(tx);
        }
        
        assert_eq!(transactions.len(), batch_size);
        
        // Verify sample of transactions
        for i in (0..batch_size).step_by(100) {
            let tx = &transactions[i];
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = sender.sign_message(&signing_msg).unwrap();
            assert!(sender.verify_signature(&signing_msg, &signature).unwrap());
        }
    }

    #[test]
    fn test_signature_determinism() {
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        let recipient = AccountManager::new().generate_single_key_account().unwrap();
        
        // Create identical transaction
        let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(account.address())
            .sequence_number(42)
            .transfer(recipient.address(), 1000000)
            .unwrap()
            .build()
            .unwrap();
        
        let signing_msg = tx.generate_signing_message().unwrap();
        
        // Sign the same message multiple times
        let sig1 = account.sign_message(&signing_msg).unwrap();
        let sig2 = account.sign_message(&signing_msg).unwrap();
        let sig3 = account.sign_message(&signing_msg).unwrap();
        
        // For deterministic signature schemes, signatures should be identical
        assert_eq!(sig1, sig2);
        assert_eq!(sig2, sig3);
        
        // All signatures should be valid
        assert!(account.verify_signature(&signing_msg, &sig1).unwrap());
        assert!(account.verify_signature(&signing_msg, &sig2).unwrap());
        assert!(account.verify_signature(&signing_msg, &sig3).unwrap());
    }

    #[test]
    fn test_transaction_size_bounds() {
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        let recipient = manager.generate_single_key_account().unwrap();
        
        let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(account.address())
            .transfer(recipient.address(), 1_000_000)
            .unwrap()
            .build()
            .unwrap();
        
        let serialized = tx.to_vec();
        let size = serialized.len();
        
        // Basic size bounds
        assert!(size > 0, "Transaction should not be empty");
        assert!(size < 10_000, "Transaction size should be reasonable");
        assert!(size > 50, "Transaction should have minimum content");
        
        println!("Transaction size: {} bytes", size);
    }

    #[test]
    fn test_timestamp_boundaries() {
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        let recipient = manager.generate_single_key_account().unwrap();
        
        let boundary_timestamps = vec![
            1,               // Minimum valid timestamp
            1_600_000_000,   // Around 2020
            2_000_000_000,   // Around 2033
            u64::MAX - 1,    // Near maximum
            u64::MAX,        // Maximum value
        ];
        
        for (i, timestamp) in boundary_timestamps.iter().enumerate() {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .sequence_number(i as u64)
                .expiration_timestamp_secs(*timestamp)
                .transfer(recipient.address(), 1000000)
                .unwrap()
                .build()
                .unwrap();
            
            // Verify transaction is signable
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = account.sign_message(&signing_msg).unwrap();
            assert!(account.verify_signature(&signing_msg, &signature).unwrap());
        }
    }

    #[test]
    fn test_address_format_preservation() {
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        
        let test_addresses = vec![
            AccountAddress::ZERO,
            AccountAddress::ONE,
            AccountAddress::TWO,
            AccountAddress::THREE,
            AccountAddress::FOUR,
        ];
        
        for (i, addr) in test_addresses.iter().enumerate() {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .transfer(*addr, 1000000)
                .unwrap()
                .build()
                .unwrap();
            
            // Verify transaction is valid and signable
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = sender.sign_message(&signing_msg).unwrap();
            assert!(sender.verify_signature(&signing_msg, &signature).unwrap());
            
            // Verify address format
            let addr_hex = addr.to_string();
            assert!(addr_hex.starts_with("0x"));
        }
    }
}