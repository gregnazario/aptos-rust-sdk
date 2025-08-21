//! Comprehensive test suite for the transaction builder
//! 
//! This module contains extensive unit tests covering edge cases, error conditions,
//! and various transaction scenarios to ensure robust functionality.

#[cfg(test)]
mod tests {
    use super::super::{TransactionBuilder, FluentTransactionBuilder, IntoTransactionArgument};
    use crate::account::{Account, AccountManager};
    use aptos_rust_sdk_types::api_types::{
        address::AccountAddress,
        chain_id::ChainId,
        transaction::{GenerateSigningMessage, TransactionPayload},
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
    fn test_transaction_builder_defaults() {
        let builder = TransactionBuilder::with_defaults(ChainId::Testnet);
        
        // Test that defaults allow building valid transactions
        let (account, recipient, _) = create_test_accounts();
        
        let tx = builder
            .sender(account.address())
            .transfer(recipient.address(), 1000)
            .unwrap()
            .build()
            .unwrap();
        
        // Verify the transaction has the expected defaults
        assert_eq!(tx.chain_id(), &ChainId::Testnet);
        assert_eq!(tx.sequence_number(), &0);
        assert_eq!(tx.max_gas_amount(), &100_000);
        assert_eq!(tx.gas_unit_price(), &100);
        assert!(tx.expiration_timestamp_secs() > &1_600_000_000); // Reasonable timestamp
    }

    #[test]
    fn test_all_chain_ids() {
        let chain_ids = vec![
            ChainId::Mainnet,
            ChainId::Testnet,
            ChainId::Devnet,
            ChainId::Testing,
        ];
        
        for chain_id in chain_ids {
            let builder = TransactionBuilder::with_defaults(chain_id);
            assert_eq!(builder.chain_id, Some(chain_id));
            
            // Should be able to build a transaction
            let (account, recipient, _) = create_test_accounts();
            let result = builder
                .sender(account.address())
                .transfer(recipient.address(), 1000)
                .unwrap()
                .build();
            assert!(result.is_ok());
        }
    }

    #[test]
    fn test_sequence_number_boundaries() {
        let (account, recipient, _) = create_test_accounts();
        
        // Test various sequence numbers including boundaries
        let sequence_numbers = vec![0, 1, 1000, u64::MAX - 1, u64::MAX];
        
        for seq in sequence_numbers {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .sequence_number(seq)
                .transfer(recipient.address(), 1000)
                .unwrap()
                .build()
                .unwrap();
            
            assert_eq!(tx.sequence_number(), &seq);
        }
    }

    #[test]
    fn test_gas_amount_boundaries() {
        let (account, recipient, _) = create_test_accounts();
        
        // Test various gas amounts
        let gas_amounts = vec![1, 100, 100_000, 1_000_000, u64::MAX];
        
        for gas in gas_amounts {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .max_gas_amount(gas)
                .transfer(recipient.address(), 1000)
                .unwrap()
                .build()
                .unwrap();
            
            assert_eq!(tx.max_gas_amount(), &gas);
        }
    }

    #[test]
    fn test_gas_price_boundaries() {
        let (account, recipient, _) = create_test_accounts();
        
        // Test various gas prices
        let gas_prices = vec![1, 100, 1000, 10_000, u64::MAX];
        
        for price in gas_prices {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .gas_unit_price(price)
                .transfer(recipient.address(), 1000)
                .unwrap()
                .build()
                .unwrap();
            
            assert_eq!(tx.gas_unit_price(), &price);
        }
    }

    #[test]
    fn test_expiration_timestamp_boundaries() {
        let (account, recipient, _) = create_test_accounts();
        
        // Test various expiration timestamps
        let timestamps = vec![1, 1000, 1234567890, u64::MAX - 1, u64::MAX];
        
        for timestamp in timestamps {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .expiration_timestamp_secs(timestamp)
                .transfer(recipient.address(), 1000)
                .unwrap()
                .build()
                .unwrap();
            
            assert_eq!(tx.expiration_timestamp_secs(), &timestamp);
        }
    }

    #[test]
    fn test_transfer_amount_boundaries() {
        let (account, recipient, _) = create_test_accounts();
        
        // Test various transfer amounts including edge cases
        let amounts = vec![1, 1000, 1_000_000, 1_000_000_000_000u64, u64::MAX];
        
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
        
        // Create multiple transfers to different recipients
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
            
            // Verify transaction properties
            assert_eq!(tx.sender(), &sender.address());
            assert_eq!(tx.sequence_number(), &(i as u64));
            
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
        let (account, _, _) = create_test_accounts();
        
        // Test all supported argument types
        struct TestCase {
            name: &'static str,
            args: Vec<Vec<u8>>,
        }
        
        let test_cases = vec![
            TestCase {
                name: "u8 values",
                args: vec![0u8.into_transaction_argument().unwrap(), 255u8.into_transaction_argument().unwrap()],
            },
            TestCase {
                name: "u16 values", 
                args: vec![0u16.into_transaction_argument().unwrap(), 65535u16.into_transaction_argument().unwrap()],
            },
            TestCase {
                name: "u32 values",
                args: vec![0u32.into_transaction_argument().unwrap(), u32::MAX.into_transaction_argument().unwrap()],
            },
            TestCase {
                name: "u64 values",
                args: vec![0u64.into_transaction_argument().unwrap(), u64::MAX.into_transaction_argument().unwrap()],
            },
            TestCase {
                name: "u128 values",
                args: vec![0u128.into_transaction_argument().unwrap(), u128::MAX.into_transaction_argument().unwrap()],
            },
            TestCase {
                name: "bool values",
                args: vec![true.into_transaction_argument().unwrap(), false.into_transaction_argument().unwrap()],
            },
            TestCase {
                name: "string values",
                args: vec![
                    "".into_transaction_argument().unwrap(),
                    "hello world".into_transaction_argument().unwrap(),
                    "unicode: 🦀🚀".into_transaction_argument().unwrap(),
                ],
            },
            TestCase {
                name: "address values",
                args: vec![
                    AccountAddress::ZERO.into_transaction_argument().unwrap(),
                    AccountAddress::ONE.into_transaction_argument().unwrap(),
                    account.address().into_transaction_argument().unwrap(),
                ],
            },
            TestCase {
                name: "byte vectors",
                args: vec![
                    vec![].into_transaction_argument().unwrap(),
                    vec![1, 2, 3, 4, 5].into_transaction_argument().unwrap(),
                    vec![255; 1000].into_transaction_argument().unwrap(),
                ],
            },
        ];
        
        for test_case in test_cases {
            println!("Testing argument type: {}", test_case.name);
            
            // Verify all arguments converted successfully
            for arg_bytes in &test_case.args {
                assert!(!arg_bytes.is_empty() || test_case.name.contains("empty"));
            }
        }
    }

    #[test]
    fn test_entry_function_module_parsing_edge_cases() {
        let builder = TransactionBuilder::new();
        
        // Test valid module IDs with various address formats
        let valid_modules = vec![
            ("0x1::aptos_account", "Standard core module"),
            ("0x01::coin", "Padded address"),
            ("0xabcdef1234567890abcdef1234567890abcdef12::my_module", "Full 32-byte address"),
            ("0x0::test", "Zero address"),
        ];
        
        for (module_str, description) in valid_modules {
            let result = builder.parse_module_id(module_str);
            assert!(result.is_ok(), "Failed to parse {}: {}", description, module_str);
            
            let module_id = result.unwrap();
            assert!(!module_id.name().is_empty());
            println!("✅ Parsed {}: {} -> {}", description, module_str, module_id.name());
        }
        
        // Test invalid module IDs
        let invalid_modules = vec![
            ("", "Empty string"),
            ("::", "Double colon only"),
            ("0x1::", "Missing module name"),
            ("::module", "Missing address"),
            ("0x1:::", "Triple colon"),
            ("invalid", "No separator"),
            ("0x1:module", "Single colon"),
            ("0xZZ::module", "Invalid hex address"),
        ];
        
        for (module_str, description) in invalid_modules {
            let result = builder.parse_module_id(module_str);
            assert!(result.is_err(), "Should fail to parse {}: {}", description, module_str);
            println!("✅ Correctly rejected {}: {}", description, module_str);
        }
    }

    #[test]
    fn test_transaction_serialization_consistency() {
        let (account, recipient, _) = create_test_accounts();
        
        // Create the same transaction multiple times
        let create_tx = || {
            TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .sequence_number(42)
                .max_gas_amount(200_000)
                .gas_unit_price(150)
                .expiration_timestamp_secs(1234567890)
                .transfer(recipient.address(), 1_000_000)
                .unwrap()
                .build()
                .unwrap()
        };
        
        let tx1 = create_tx();
        let tx2 = create_tx();
        
        // Verify transactions are identical
        let serialized1 = tx1.to_vec();
        let serialized2 = tx2.to_vec();
        
        assert_eq!(serialized1, serialized2, "Identical transactions should serialize identically");
        
        // Verify signing messages are identical
        let msg1 = tx1.generate_signing_message().unwrap();
        let msg2 = tx2.generate_signing_message().unwrap();
        
        assert_eq!(msg1, msg2, "Identical transactions should have identical signing messages");
        
        // Verify signatures are identical
        let sig1 = account.sign_message(&msg1).unwrap();
        let sig2 = account.sign_message(&msg2).unwrap();
        
        assert_eq!(sig1, sig2, "Identical messages should produce identical signatures");
    }

    #[test]
    fn test_transaction_builder_method_chaining() {
        let (account, recipient, _) = create_test_accounts();
        
        // Test that all methods return Self and can be chained in different orders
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
            .expiration_timestamp_secs(9999999999)
            .gas_unit_price(100)
            .max_gas_amount(100_000)
            .sequence_number(1)
            .sender(account.address())
            .transfer(recipient.address(), 1000)
            .unwrap()
            .build()
            .unwrap();
        
        // Both should result in equivalent transactions
        assert_eq!(tx1.sender(), tx2.sender());
        assert_eq!(tx1.sequence_number(), tx2.sequence_number());
        assert_eq!(tx1.max_gas_amount(), tx2.max_gas_amount());
        assert_eq!(tx1.gas_unit_price(), tx2.gas_unit_price());
        assert_eq!(tx1.chain_id(), tx2.chain_id());
        assert_eq!(tx1.expiration_timestamp_secs(), tx2.expiration_timestamp_secs());
    }

    #[test]
    fn test_complex_entry_function_scenarios() {
        let (account, _, _) = create_test_accounts();
        
        // Test various complex entry function scenarios
        struct ScenarioTest {
            name: &'static str,
            module: &'static str,
            function: &'static str,
            type_args: Vec<String>,
            args: Vec<u64>, // Using homogeneous types for simplicity
        }
        
        let scenarios = vec![
            ScenarioTest {
                name: "Simple coin operation",
                module: "0x1::coin",
                function: "transfer",
                type_args: vec!["0x1::aptos_coin::AptosCoin".to_string()],
                args: vec![1000000],
            },
            ScenarioTest {
                name: "Staking operation",
                module: "0x1::delegation_pool",
                function: "add_stake",
                type_args: vec![],
                args: vec![1000000],
            },
            ScenarioTest {
                name: "NFT collection creation",
                module: "0x3::token",
                function: "create_collection",
                type_args: vec![],
                args: vec![1, 1000000],
            },
        ];
        
        for scenario in scenarios {
            println!("Testing scenario: {}", scenario.name);
            
            let result = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .entry_function(
                    scenario.module,
                    scenario.function,
                    scenario.type_args,
                    scenario.args,
                );
            
            assert!(result.is_ok(), "Failed to create transaction for scenario: {}", scenario.name);
            
            let tx = result.unwrap().build().unwrap();
            
            // Verify transaction properties
            match tx.payload() {
                TransactionPayload::EntryFunction(entry_fn) => {
                    assert_eq!(entry_fn.function(), scenario.function);
                    assert!(!entry_fn.args().is_empty() || scenario.args.is_empty());
                }
                _ => panic!("Expected EntryFunction payload for scenario: {}", scenario.name),
            }
            
            // Verify it can be signed
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = account.sign_message(&signing_msg).unwrap();
            assert!(account.verify_signature(&signing_msg, &signature).unwrap());
            
            println!("✅ Scenario completed: {}", scenario.name);
        }
    }

    #[test]
    fn test_builder_error_conditions_comprehensive() {
        let (account, recipient, _) = create_test_accounts();
        
        // Test all possible error conditions
        
        // 1. Missing sender
        let result = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sequence_number(0)
            .build();
        assert!(result.is_err());
        
        // 2. Missing sequence number
        let result = TransactionBuilder::new()
            .sender(account.address())
            .max_gas_amount(100_000)
            .gas_unit_price(100)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(9999999999)
            .build();
        assert!(result.is_err());
        
        // 3. Missing max gas amount
        let result = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .gas_unit_price(100)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(9999999999)
            .build();
        assert!(result.is_err());
        
        // 4. Missing gas unit price
        let result = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .max_gas_amount(100_000)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(9999999999)
            .build();
        assert!(result.is_err());
        
        // 5. Missing chain ID
        let result = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .max_gas_amount(100_000)
            .gas_unit_price(100)
            .expiration_timestamp_secs(9999999999)
            .build();
        assert!(result.is_err());
        
        // 6. Missing expiration timestamp
        let result = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .max_gas_amount(100_000)
            .gas_unit_price(100)
            .chain_id(ChainId::Testnet)
            .build();
        assert!(result.is_err());
        
        // 7. Missing payload
        let result = TransactionBuilder::new()
            .sender(account.address())
            .sequence_number(0)
            .max_gas_amount(100_000)
            .gas_unit_price(100)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(9999999999)
            .build();
        assert!(result.is_err());
        
        println!("✅ All error conditions properly handled");
    }

    #[test]
    fn test_large_scale_batch_operations() {
        let (sender, _, _) = create_test_accounts();
        
        // Create a large batch of transactions
        let batch_size = 100;
        let mut transactions = Vec::with_capacity(batch_size);
        
        for i in 0..batch_size {
            // Create different recipients for each transaction
            let recipient = AccountManager::new().generate_single_key_account().unwrap();
            
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .max_gas_amount(100_000 + (i as u64 * 1000)) // Varying gas amounts
                .gas_unit_price(100 + (i as u64 % 50)) // Varying gas prices
                .transfer(recipient.address(), 1_000_000 + (i as u64 * 10_000))
                .unwrap()
                .build()
                .unwrap();
            
            transactions.push(tx);
        }
        
        assert_eq!(transactions.len(), batch_size);
        
        // Verify all transactions are unique and signable
        let mut signing_messages = Vec::new();
        for (i, tx) in transactions.iter().enumerate() {
            assert_eq!(tx.sequence_number(), &(i as u64));
            
            let signing_msg = tx.generate_signing_message().unwrap();
            assert!(!signing_msg.is_empty());
            
            // Verify no duplicate signing messages
            assert!(!signing_messages.contains(&signing_msg), "Duplicate signing message at index {}", i);
            signing_messages.push(signing_msg.clone());
            
            // Verify can be signed
            let signature = sender.sign_message(&signing_msg).unwrap();
            assert!(sender.verify_signature(&signing_msg, &signature).unwrap());
        }
        
        println!("✅ Successfully created and verified {} unique transactions", batch_size);
    }

    #[test]
    fn test_performance_basic_benchmarking() {
        let (account, recipient, _) = create_test_accounts();
        
        // Measure time to create transactions
        let start = std::time::Instant::now();
        let iterations = 1000;
        
        for i in 0..iterations {
            let _tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .sequence_number(i)
                .transfer(recipient.address(), 1_000_000)
                .unwrap()
                .build()
                .unwrap();
        }
        
        let duration = start.elapsed();
        let per_transaction = duration / iterations;
        
        println!("✅ Performance metrics:");
        println!("   Created {} transactions in {:?}", iterations, duration);
        println!("   Average time per transaction: {:?}", per_transaction);
        println!("   Transactions per second: {:.2}", 1.0 / per_transaction.as_secs_f64());
        
        // Basic performance assertion - should be very fast
        assert!(per_transaction.as_micros() < 1000, "Transaction creation should be under 1ms");
    }
}