//! Property-based tests for transaction builder
//! 
//! These tests use randomized inputs to verify that the transaction builder
//! maintains invariants across a wide range of input values.

#[cfg(test)]
mod tests {
    use super::super::{TransactionBuilder, FluentTransactionBuilder, IntoTransactionArgument};
    use crate::account::{Account, AccountManager};
    use aptos_rust_sdk_types::api_types::{
        address::AccountAddress,
        chain_id::ChainId,
        transaction::GenerateSigningMessage,
    };
    use std::collections::HashSet;

    /// Generate a random AccountAddress for testing
    fn random_address() -> AccountAddress {
        let manager = AccountManager::new();
        manager.generate_single_key_account().unwrap().address()
    }

    /// Generate random test data
    struct RandomTestData {
        pub addresses: Vec<AccountAddress>,
        pub amounts: Vec<u64>,
        pub gas_amounts: Vec<u64>,
        pub gas_prices: Vec<u64>,
        pub sequence_numbers: Vec<u64>,
        pub timestamps: Vec<u64>,
    }

    impl RandomTestData {
        fn generate(count: usize) -> Self {
            use rand::Rng;
            let mut rng = rand::thread_rng();
            
            let addresses: Vec<_> = (0..count).map(|_| random_address()).collect();
            let amounts: Vec<_> = (0..count).map(|_| rng.gen_range(1..1_000_000_000_000u64)).collect();
            let gas_amounts: Vec<_> = (0..count).map(|_| rng.gen_range(1000..1_000_000u64)).collect();
            let gas_prices: Vec<_> = (0..count).map(|_| rng.gen_range(1..10_000u64)).collect();
            let sequence_numbers: Vec<_> = (0..count).map(|_| rng.gen_range(0..1_000_000u64)).collect();
            let timestamps: Vec<_> = (0..count).map(|_| rng.gen_range(1_600_000_000..2_000_000_000u64)).collect();
            
            Self {
                addresses,
                amounts,
                gas_amounts,
                gas_prices,
                sequence_numbers,
                timestamps,
            }
        }
    }

    #[test]
    fn property_test_transaction_consistency() {
        // Property: Two identical transaction builders should produce identical transactions
        let data = RandomTestData::generate(100);
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        
        for i in 0..data.addresses.len() {
            let sender = account.address();
            let recipient = data.addresses[i];
            let amount = data.amounts[i];
            let gas_amount = data.gas_amounts[i];
            let gas_price = data.gas_prices[i];
            let seq_num = data.sequence_numbers[i];
            let timestamp = data.timestamps[i];
            
            // Create two identical transactions
            let tx1 = TransactionBuilder::new()
                .sender(sender)
                .sequence_number(seq_num)
                .max_gas_amount(gas_amount)
                .gas_unit_price(gas_price)
                .chain_id(ChainId::Testnet)
                .expiration_timestamp_secs(timestamp)
                .transfer(recipient, amount)
                .unwrap()
                .build()
                .unwrap();
            
            let tx2 = TransactionBuilder::new()
                .sender(sender)
                .sequence_number(seq_num)
                .max_gas_amount(gas_amount)
                .gas_unit_price(gas_price)
                .chain_id(ChainId::Testnet)
                .expiration_timestamp_secs(timestamp)
                .transfer(recipient, amount)
                .unwrap()
                .build()
                .unwrap();
            
            // Property: Identical inputs produce identical outputs
            assert_eq!(tx1.to_vec(), tx2.to_vec(), "Identical transactions should serialize identically");
            
            let msg1 = tx1.generate_signing_message().unwrap();
            let msg2 = tx2.generate_signing_message().unwrap();
            assert_eq!(msg1, msg2, "Identical transactions should have identical signing messages");
        }
        
        println!("✅ Verified consistency property across {} random transactions", data.addresses.len());
    }

    #[test]
    fn property_test_signing_message_uniqueness() {
        // Property: Different transactions should produce different signing messages
        let data = RandomTestData::generate(50);
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        
        let mut signing_messages = HashSet::new();
        let mut transactions_created = 0;
        
        for i in 0..data.addresses.len() {
            let tx = TransactionBuilder::new()
                .sender(account.address())
                .sequence_number(data.sequence_numbers[i])
                .max_gas_amount(data.gas_amounts[i])
                .gas_unit_price(data.gas_prices[i])
                .chain_id(ChainId::Testnet)
                .expiration_timestamp_secs(data.timestamps[i])
                .transfer(data.addresses[i], data.amounts[i])
                .unwrap()
                .build()
                .unwrap();
            
            let signing_msg = tx.generate_signing_message().unwrap();
            
            // Property: Each unique transaction should have a unique signing message
            assert!(
                signing_messages.insert(signing_msg.clone()),
                "Duplicate signing message found at transaction {}", i
            );
            
            transactions_created += 1;
        }
        
        println!("✅ Verified uniqueness property: {} unique signing messages for {} transactions", 
                signing_messages.len(), transactions_created);
    }

    #[test] 
    fn property_test_argument_conversion_roundtrip() {
        // Property: All supported types should convert to arguments and remain valid
        use rand::Rng;
        let mut rng = rand::thread_rng();
        
        let test_iterations = 100;
        
        for i in 0..test_iterations {
            // Test u64 values
            let u64_val: u64 = rng.gen();
            let u64_bytes = u64_val.into_transaction_argument().unwrap();
            assert!(!u64_bytes.is_empty());
            
            // Verify roundtrip
            let deserialized: u64 = aptos_bcs::from_bytes(&u64_bytes).unwrap();
            assert_eq!(u64_val, deserialized, "u64 roundtrip failed at iteration {}", i);
            
            // Test bool values
            let bool_val: bool = rng.gen();
            let bool_bytes = bool_val.into_transaction_argument().unwrap();
            assert!(!bool_bytes.is_empty());
            
            // Verify roundtrip
            let deserialized: bool = aptos_bcs::from_bytes(&bool_bytes).unwrap();
            assert_eq!(bool_val, deserialized, "bool roundtrip failed at iteration {}", i);
            
            // Test AccountAddress
            let addr = random_address();
            let addr_bytes = addr.into_transaction_argument().unwrap();
            assert_eq!(addr_bytes.len(), 32); // AccountAddress should be 32 bytes when serialized
            
            // Test string values
            let string_val = format!("test_string_{}", i);
            let string_bytes = string_val.clone().into_transaction_argument().unwrap();
            assert!(!string_bytes.is_empty());
        }
        
        println!("✅ Verified argument conversion roundtrip property across {} iterations", test_iterations);
    }

    #[test]
    fn property_test_gas_fee_calculation() {
        // Property: Max fee should always equal gas_amount * gas_price
        let data = RandomTestData::generate(100);
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        
        for i in 0..data.addresses.len() {
            let gas_amount = data.gas_amounts[i];
            let gas_price = data.gas_prices[i];
            let expected_max_fee = gas_amount.saturating_mul(gas_price);
            
            let tx = TransactionBuilder::new()
                .sender(account.address())
                .sequence_number(i as u64)
                .max_gas_amount(gas_amount)
                .gas_unit_price(gas_price)
                .chain_id(ChainId::Testnet)
                .expiration_timestamp_secs(data.timestamps[i])
                .transfer(data.addresses[i], 1000)
                .unwrap()
                .build()
                .unwrap();
            
            // Property: Gas settings should be preserved exactly
            assert_eq!(tx.max_gas_amount(), &gas_amount);
            assert_eq!(tx.gas_unit_price(), &gas_price);
            
            // Property: Max fee calculation should be deterministic
            let calculated_max_fee = tx.max_gas_amount() * tx.gas_unit_price();
            assert_eq!(calculated_max_fee, expected_max_fee);
        }
        
        println!("✅ Verified gas fee calculation property across {} random gas configurations", data.addresses.len());
    }

    #[test]
    fn property_test_builder_method_order_independence() {
        // Property: Builder methods can be called in any order and produce the same result
        let data = RandomTestData::generate(20);
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        
        for i in 0..data.addresses.len() {
            let sender = account.address();
            let recipient = data.addresses[i];
            let amount = data.amounts[i];
            let gas_amount = data.gas_amounts[i];
            let gas_price = data.gas_prices[i];
            let seq_num = data.sequence_numbers[i];
            let timestamp = data.timestamps[i];
            
            // Create transaction with methods in different orders
            let tx1 = TransactionBuilder::new()
                .sender(sender)
                .sequence_number(seq_num)
                .max_gas_amount(gas_amount)
                .gas_unit_price(gas_price)
                .chain_id(ChainId::Testnet)
                .expiration_timestamp_secs(timestamp)
                .transfer(recipient, amount)
                .unwrap()
                .build()
                .unwrap();
            
            let tx2 = TransactionBuilder::new()
                .chain_id(ChainId::Testnet)
                .gas_unit_price(gas_price)
                .expiration_timestamp_secs(timestamp)
                .max_gas_amount(gas_amount)
                .sequence_number(seq_num)
                .sender(sender)
                .transfer(recipient, amount)
                .unwrap()
                .build()
                .unwrap();
            
            let tx3 = TransactionBuilder::new()
                .expiration_timestamp_secs(timestamp)
                .transfer(recipient, amount)
                .unwrap()
                .chain_id(ChainId::Testnet)
                .sender(sender)
                .gas_unit_price(gas_price)
                .max_gas_amount(gas_amount)
                .sequence_number(seq_num)
                .build()
                .unwrap();
            
            // Property: Different method orders should produce identical transactions
            assert_eq!(tx1.to_vec(), tx2.to_vec(), "Method order 1 vs 2 failed at iteration {}", i);
            assert_eq!(tx2.to_vec(), tx3.to_vec(), "Method order 2 vs 3 failed at iteration {}", i);
            assert_eq!(tx1.to_vec(), tx3.to_vec(), "Method order 1 vs 3 failed at iteration {}", i);
        }
        
        println!("✅ Verified method order independence property across {} random configurations", data.addresses.len());
    }

    #[test]
    fn property_test_signature_determinism() {
        // Property: Same message signed with same account should always produce same signature
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        let recipient = random_address();
        
        let test_iterations = 50;
        
        for i in 0..test_iterations {
            // Create identical transaction
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .sequence_number(i)
                .transfer(recipient, 1000000)
                .unwrap()
                .build()
                .unwrap();
            
            let signing_msg = tx.generate_signing_message().unwrap();
            
            // Sign the same message multiple times
            let sig1 = account.sign_message(&signing_msg).unwrap();
            let sig2 = account.sign_message(&signing_msg).unwrap();
            let sig3 = account.sign_message(&signing_msg).unwrap();
            
            // Property: Same message should produce same signature (for deterministic signature schemes)
            assert_eq!(sig1, sig2, "Signature determinism failed at iteration {}", i);
            assert_eq!(sig2, sig3, "Signature determinism failed at iteration {}", i);
            
            // Property: All signatures should be valid
            assert!(account.verify_signature(&signing_msg, &sig1).unwrap());
            assert!(account.verify_signature(&signing_msg, &sig2).unwrap());
            assert!(account.verify_signature(&signing_msg, &sig3).unwrap());
        }
        
        println!("✅ Verified signature determinism property across {} iterations", test_iterations);
    }

    #[test]
    fn property_test_transaction_size_bounds() {
        // Property: Transaction size should be within reasonable bounds
        let data = RandomTestData::generate(100);
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        
        let mut min_size = usize::MAX;
        let mut max_size = 0usize;
        let mut total_size = 0usize;
        
        for i in 0..data.addresses.len() {
            let tx = TransactionBuilder::new()
                .sender(account.address())
                .sequence_number(data.sequence_numbers[i])
                .max_gas_amount(data.gas_amounts[i])
                .gas_unit_price(data.gas_prices[i])
                .chain_id(ChainId::Testnet)
                .expiration_timestamp_secs(data.timestamps[i])
                .transfer(data.addresses[i], data.amounts[i])
                .unwrap()
                .build()
                .unwrap();
            
            let serialized = tx.to_vec();
            let size = serialized.len();
            
            // Property: Transaction should not be empty
            assert!(size > 0, "Transaction should not serialize to empty bytes");
            
            // Property: Transaction should be under reasonable maximum size (e.g., 10KB for simple transfers)
            assert!(size < 10_000, "Transaction size {} exceeds reasonable maximum at iteration {}", size, i);
            
            // Property: Transaction should be over reasonable minimum size
            assert!(size > 50, "Transaction size {} below reasonable minimum at iteration {}", size, i);
            
            min_size = min_size.min(size);
            max_size = max_size.max(size);
            total_size += size;
        }
        
        let avg_size = total_size / data.addresses.len();
        
        println!("✅ Verified transaction size bounds property:");
        println!("   Min size: {} bytes", min_size);
        println!("   Max size: {} bytes", max_size);
        println!("   Avg size: {} bytes", avg_size);
        println!("   Total transactions: {}", data.addresses.len());
    }

    #[test]
    fn property_test_timestamp_boundaries() {
        // Property: Transactions should handle timestamp boundaries correctly
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        let recipient = random_address();
        
        let boundary_timestamps = vec![
            1, // Minimum valid timestamp
            1_600_000_000, // Around 2020
            2_000_000_000, // Around 2033
            u64::MAX - 1, // Near maximum
            u64::MAX, // Maximum value
        ];
        
        for (i, timestamp) in boundary_timestamps.iter().enumerate() {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(account.address())
                .sequence_number(i as u64)
                .expiration_timestamp_secs(*timestamp)
                .transfer(recipient, 1000000)
                .unwrap()
                .build()
                .unwrap();
            
            // Property: Timestamp should be preserved exactly
            assert_eq!(tx.expiration_timestamp_secs(), timestamp);
            
            // Property: Transaction should be signable regardless of timestamp
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = account.sign_message(&signing_msg).unwrap();
            assert!(account.verify_signature(&signing_msg, &signature).unwrap());
        }
        
        println!("✅ Verified timestamp boundary property for {} boundary values", boundary_timestamps.len());
    }

    #[test]
    fn property_test_address_format_preservation() {
        // Property: Address formats should be preserved exactly in transactions
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        
        // Test various address formats
        let test_addresses = vec![
            AccountAddress::ZERO,
            AccountAddress::ONE,
            AccountAddress::TWO,
            AccountAddress::THREE,
            AccountAddress::FOUR,
        ];
        
        // Add some random addresses
        for _ in 0..10 {
            test_addresses.push(random_address());
        }
        
        for (i, addr) in test_addresses.iter().enumerate() {
            let tx = TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender.address())
                .sequence_number(i as u64)
                .transfer(*addr, 1000000)
                .unwrap()
                .build()
                .unwrap();
            
            // Property: Sender address should be preserved exactly
            assert_eq!(tx.sender(), &sender.address());
            
            // Property: Transaction should be valid and signable
            let signing_msg = tx.generate_signing_message().unwrap();
            let signature = sender.sign_message(&signing_msg).unwrap();
            assert!(sender.verify_signature(&signing_msg, &signature).unwrap());
            
            // Property: Address should maintain its hex representation
            let addr_hex = addr.to_string();
            assert!(addr_hex.starts_with("0x"), "Address should start with 0x: {}", addr_hex);
        }
        
        println!("✅ Verified address format preservation property for {} addresses", test_addresses.len());
    }
}