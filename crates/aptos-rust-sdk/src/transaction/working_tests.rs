//! Working tests for the transaction builder focusing on functionality that compiles

#[cfg(test)]
mod tests {
    use super::super::{TransactionBuilder, FluentTransactionBuilder};
    use crate::account::{Account, AccountManager};
    use aptos_rust_sdk_types::api_types::{
        address::AccountAddress,
        chain_id::ChainId,
        transaction::GenerateSigningMessage,
    };
    use std::str::FromStr;

    #[test]
    fn test_transaction_building_and_signing() {
        // Create accounts for testing
        let manager = AccountManager::new();
        let sender_account = manager.generate_single_key_account().unwrap();
        let recipient_account = manager.generate_single_key_account().unwrap();
        
        // Build a transaction using the fluent API
        let transaction = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(sender_account.address())
            .sequence_number(5)
            .transfer(recipient_account.address(), 1000000)
            .unwrap()
            .build()
            .unwrap();
        
        // Test that we can generate signing message
        let signing_message = transaction.generate_signing_message().unwrap();
        assert!(!signing_message.is_empty());
        assert!(signing_message.len() > 32); // Should include hash prefix
        
        // Test that we can actually sign it with the sender account
        let signature = sender_account.sign_message(&signing_message).unwrap();
        assert!(!signature.is_empty());
        assert_eq!(signature.len(), 64); // Ed25519 signature length
        
        // Verify signature
        let is_valid = sender_account.verify_signature(&signing_message, &signature).unwrap();
        assert!(is_valid);
        
        // Test serialization
        let serialized = transaction.to_vec();
        assert!(!serialized.is_empty());
        
        println!("✅ Complete transaction workflow test passed!");
        println!("   Transaction built, signed, and verified successfully");
        println!("   Signing message length: {} bytes", signing_message.len());
        println!("   Signature length: {} bytes", signature.len());
    }
    
    #[test]
    fn test_builder_fluent_api() {
        let sender = AccountAddress::from_str("0x123").unwrap();
        let recipient = AccountAddress::from_str("0x456").unwrap();
        
        // Test that all fluent API methods can be chained
        let transaction = TransactionBuilder::new()
            .sender(sender)
            .sequence_number(42)
            .max_gas_amount(500_000)
            .gas_unit_price(300)
            .chain_id(ChainId::Mainnet)
            .expiration_timestamp_secs(2000000000)
            .transfer(recipient, 2000000)
            .unwrap()
            .build()
            .unwrap();
        
        // Verify it's a valid transaction
        let signing_msg = transaction.generate_signing_message().unwrap();
        assert!(!signing_msg.is_empty());
        
        println!("✅ Fluent API chaining test passed!");
        println!("   All builder methods properly chainable");
        println!("   Final transaction is signable");
    }
    
    #[test]
    fn test_single_type_entry_functions() {
        let sender = AccountAddress::ZERO;
        
        // Test entry function with single argument type (addresses)
        let transaction = TransactionBuilder::new()
            .sender(sender)
            .sequence_number(0)
            .max_gas_amount(200_000)
            .gas_unit_price(150)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(1234567890)
            .entry_function(
                "0x1::test_module",
                "single_address_function",
                vec![],
                vec![AccountAddress::ONE], // Single type - should work
            )
            .unwrap()
            .build()
            .unwrap();
        
        let signing_message = transaction.generate_signing_message().unwrap();
        assert!(!signing_message.is_empty());
        
        // Test entry function with single argument type (u64s)
        let transaction2 = TransactionBuilder::new()
            .sender(sender)
            .sequence_number(1)
            .max_gas_amount(200_000)
            .gas_unit_price(150)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(1234567890)
            .entry_function(
                "0x1::test_module",
                "single_u64_function",
                vec![],
                vec![500000u64], // Single type - should work
            )
            .unwrap()
            .build()
            .unwrap();
        
        let signing_message2 = transaction2.generate_signing_message().unwrap();
        assert!(!signing_message2.is_empty());
        
        println!("✅ Single-type entry function test passed!");
        println!("   Address and u64 argument functions both work");
    }
    
    #[test]
    fn test_error_conditions() {
        // Test missing required fields
        let result = TransactionBuilder::new().build();
        assert!(result.is_err());
        println!("✅ Missing fields properly detected");
        
        // Test invalid module address format
        let result = TransactionBuilder::new()
            .sender(AccountAddress::ZERO)
            .sequence_number(0)
            .max_gas_amount(100_000)
            .gas_unit_price(100)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(9999999999)
            .entry_function(
                "invalid_module_format",
                "test",
                vec![],
                vec![42u64],
            );
        assert!(result.is_err());
        println!("✅ Invalid module format properly rejected");
        
        // Test script function (should fail as not implemented)
        let result = TransactionBuilder::new()
            .script(vec![1, 2, 3], vec![], vec![42u64]);
        assert!(result.is_err());
        println!("✅ Unimplemented script properly blocked");
        
        println!("✅ Error handling test passed!");
    }
    
    #[test]
    fn test_with_defaults() {
        let sender = AccountAddress::from_str("0xabcdef").unwrap();
        let recipient = AccountAddress::from_str("0x123456").unwrap();
        
        // Test that with_defaults sets sensible values
        let transaction = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(sender)
            .sequence_number(10) // Override default
            .transfer(recipient, 999)
            .unwrap()
            .build()
            .unwrap();
        
        // Should be a valid, signable transaction
        let signing_message = transaction.generate_signing_message().unwrap();
        assert!(!signing_message.is_empty());
        
        println!("✅ with_defaults() convenience test passed!");
        println!("   Creates valid transaction with sensible defaults");
    }
    
    #[test]
    fn test_multiple_transfers() {
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        let recipient1 = manager.generate_single_key_account().unwrap();
        let recipient2 = manager.generate_single_key_account().unwrap();
        
        // Test multiple transfer transactions
        let tx1 = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(sender.address())
            .sequence_number(0)
            .transfer(recipient1.address(), 1_000_000) 
            .unwrap()
            .build()
            .unwrap();
        
        let tx2 = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(sender.address())
            .sequence_number(1)
            .transfer(recipient2.address(), 2_000_000) 
            .unwrap()
            .build()
            .unwrap();
        
        // Both should be signable
        let msg1 = tx1.generate_signing_message().unwrap();
        let msg2 = tx2.generate_signing_message().unwrap();
        
        assert!(!msg1.is_empty());
        assert!(!msg2.is_empty());
        assert_ne!(msg1, msg2); // Should be different messages
        
        // Test that we can sign both with the same account
        let sig1 = sender.sign_message(&msg1).unwrap();
        let sig2 = sender.sign_message(&msg2).unwrap();
        
        assert!(sender.verify_signature(&msg1, &sig1).unwrap());
        assert!(sender.verify_signature(&msg2, &sig2).unwrap());
        
        println!("✅ Multiple transfers test passed!");
        println!("   Can create and sign multiple different transactions");
    }
}