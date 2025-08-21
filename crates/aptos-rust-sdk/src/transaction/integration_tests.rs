//! Integration tests for the transaction builder

#[cfg(test)]
mod tests {
    use super::super::{TransactionBuilder, FluentTransactionBuilder};
    use crate::account::{Account, AccountManager};
    use aptos_rust_sdk_types::api_types::{
        address::AccountAddress,
        chain_id::ChainId,
        transaction::{GenerateSigningMessage, TransactionPayload},
    };
    use std::str::FromStr;

    #[test]
    fn test_complete_transaction_building_workflow() {
        // Create account for testing
        let manager = AccountManager::new();
        let account = manager.generate_single_key_account().unwrap();
        let recipient = AccountManager::new().generate_single_key_account().unwrap();
        
        // Build a transaction using the fluent API
        let transaction = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(account.address())
            .sequence_number(5)
            .transfer(recipient.address(), 1000000)
            .unwrap()
            .build()
            .unwrap();
        
        // Verify we can generate signing message (main indicator of success)
        let signing_message = transaction.generate_signing_message().unwrap();
        assert!(!signing_message.is_empty());
        
        // Verify we can serialize the transaction
        let serialized = transaction.to_vec();
        assert!(!serialized.is_empty());
        
        println!("✅ Complete transaction workflow test passed!");
        println!("   Transaction built and signable");
        println!("   Signing message length: {}", signing_message.len());
    }
    
    #[test]
    fn test_custom_entry_function() {
        let sender = AccountAddress::ZERO;
        
        let transaction = TransactionBuilder::new()
            .sender(sender)
            .sequence_number(0)
            .max_gas_amount(200_000)
            .gas_unit_price(150)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(1234567890)
            .entry_function(
                "0x1::coin",
                "mint",
                vec![], // type arguments
                vec![sender, 500000u64],
            )
            .unwrap()
            .build()
            .unwrap();
            
        // Verify the payload is an entry function
        match transaction.payload() {
            TransactionPayload::EntryFunction(entry_fn) => {
                assert_eq!(entry_fn.module().name(), "coin");
                assert_eq!(entry_fn.function(), "mint");
                assert_eq!(entry_fn.ty_args().len(), 0);
                assert_eq!(entry_fn.args().len(), 2);
            }
            _ => panic!("Expected EntryFunction payload"),
        }
        
        println!("✅ Custom entry function test passed!");
        println!("   Module: 0x1::coin");
        println!("   Function: mint");
    }
    
    #[test]
    fn test_argument_conversion_types() {
        let sender = AccountAddress::ONE;
        
        // Test different argument types
        let u8_val = 255u8;
        let u64_val = 123456789u64;
        let bool_val = true;
        let address_val = AccountAddress::ZERO;
        let string_val = "hello world";
        let bytes_val = vec![1, 2, 3, 4, 5];
        
        let transaction = TransactionBuilder::new()
            .sender(sender)
            .sequence_number(1)
            .max_gas_amount(300_000)
            .gas_unit_price(200)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(9999999999)
            .entry_function(
                "0x1::test_module",
                "test_function",
                vec![],
                vec![u8_val, u64_val, bool_val, address_val, string_val, bytes_val],
            )
            .unwrap()
            .build()
            .unwrap();
            
        // Verify the transaction was built successfully
        assert_eq!(transaction.sender(), &sender);
        
        // Verify payload
        match transaction.payload() {
            TransactionPayload::EntryFunction(entry_fn) => {
                assert_eq!(entry_fn.args().len(), 6);
                // Each argument should be converted to bytes
                for arg in entry_fn.args() {
                    assert!(!arg.is_empty());
                }
            }
            _ => panic!("Expected EntryFunction payload"),
        }
        
        println!("✅ Argument conversion types test passed!");
        println!("   Tested: u8, u64, bool, AccountAddress, str, Vec<u8>");
    }
    
    #[test]
    fn test_builder_error_handling() {
        let sender = AccountAddress::TWO;
        
        // Test missing required fields
        let result = TransactionBuilder::new()
            .sender(sender)
            // Missing sequence_number, max_gas_amount, etc.
            .build();
        assert!(result.is_err());
        
        // Test invalid module address
        let result = TransactionBuilder::new()
            .sender(sender)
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
        
        // Test script function (should fail as not implemented)
        let result = TransactionBuilder::new()
            .sender(sender)
            .sequence_number(0)
            .max_gas_amount(100_000)
            .gas_unit_price(100)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(9999999999)
            .script(vec![1, 2, 3], vec![], vec![42u64]);
        assert!(result.is_err());
        
        println!("✅ Error handling test passed!");
        println!("   Missing fields properly detected");
        println!("   Invalid formats properly rejected");
        println!("   Unimplemented features properly blocked");
    }
    
    #[test]
    fn test_fluent_api_chaining() {
        let sender = AccountAddress::THREE;
        let recipient = AccountAddress::FOUR;
        
        // Test that fluent API methods return Self and can be chained
        let builder = TransactionBuilder::new()
            .sender(sender)
            .sequence_number(42)
            .max_gas_amount(500_000)
            .gas_unit_price(300)
            .chain_id(ChainId::Mainnet)
            .expiration_timestamp_secs(2000000000);
            
        // Should be able to continue chaining
        let transaction = builder
            .transfer(recipient, 2000000)
            .unwrap()
            .build()
            .unwrap();
            
        // Verify all fields were set correctly
        assert_eq!(transaction.sender(), &sender);
        assert_eq!(transaction.sequence_number(), &42);
        assert_eq!(transaction.max_gas_amount(), &500_000);
        assert_eq!(transaction.gas_unit_price(), &300);
        assert_eq!(transaction.chain_id(), &ChainId::Mainnet);
        assert_eq!(transaction.expiration_timestamp_secs(), &2000000000);
        
        println!("✅ Fluent API chaining test passed!");
        println!("   All builder methods properly chainable");
    }
    
    #[test]
    fn test_with_defaults_convenience() {
        let sender = AccountAddress::from_str("0xabcdef").unwrap();
        
        let builder = TransactionBuilder::with_defaults(ChainId::Testnet);
        
        // Should have sensible defaults set
        assert_eq!(builder.sequence_number, Some(0));
        assert_eq!(builder.max_gas_amount, Some(100_000));
        assert_eq!(builder.gas_unit_price, Some(100));
        assert_eq!(builder.chain_id, Some(ChainId::Testnet));
        assert!(builder.expiration_timestamp_secs.is_some());
        
        // Should be able to override defaults
        let transaction = builder
            .sender(sender)
            .sequence_number(10) // Override default
            .transfer(AccountAddress::ZERO, 999)
            .unwrap()
            .build()
            .unwrap();
            
        assert_eq!(transaction.sequence_number(), &10);
        assert_eq!(transaction.chain_id(), &ChainId::Testnet);
        
        println!("✅ Defaults convenience test passed!");
        println!("   Defaults properly set and overrideable");
    }
    
    #[test]
    fn test_module_id_parsing() {
        let builder = TransactionBuilder::new();
        
        // Test valid module IDs
        let valid_modules = vec![
            "0x1::aptos_account",
            "0xabcdef1234567890::my_module", 
            "0x0::test",
        ];
        
        for module_str in valid_modules {
            let result = builder.parse_module_id(module_str);
            assert!(result.is_ok(), "Failed to parse: {}", module_str);
        }
        
        // Test invalid module IDs
        let invalid_modules = vec![
            "invalid",
            "0x1::", 
            "::module",
            "0x1:::",
            "module_only",
        ];
        
        for module_str in invalid_modules {
            let result = builder.parse_module_id(module_str);
            assert!(result.is_err(), "Should fail to parse: {}", module_str);
        }
        
        println!("✅ Module ID parsing test passed!");
        println!("   Valid formats properly parsed");
        println!("   Invalid formats properly rejected");
    }
    
    #[test]
    fn test_real_world_transaction_patterns() {
        let manager = AccountManager::new();
        let sender = manager.generate_single_key_account().unwrap();
        let recipient = manager.generate_single_key_account().unwrap();
        
        // Pattern 1: Simple transfer
        let transfer_tx = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(sender.address())
            .sequence_number(0)
            .transfer(recipient.address(), 1_000_000) // 1 APT
            .unwrap()
            .build()
            .unwrap();
            
        // Pattern 2: Custom entry function call (e.g., NFT mint)
        let nft_mint_tx = TransactionBuilder::with_defaults(ChainId::Testnet)
            .sender(sender.address())
            .sequence_number(1)
            .entry_function(
                "0x3::token",
                "create_token_data_entry",
                vec![],
                vec![
                    "My Collection".to_string(),
                    "My Token #1".to_string(),
                    "A unique digital asset".to_string(),
                    1u64, // maximum supply
                    "https://example.com/metadata.json".to_string(),
                ],
            )
            .unwrap()
            .build()
            .unwrap();
            
        // Pattern 3: DeFi operation (e.g., swap)
        let swap_tx = TransactionBuilder::new()
            .sender(sender.address())
            .sequence_number(2)
            .max_gas_amount(200_000)
            .gas_unit_price(100)
            .chain_id(ChainId::Testnet)
            .expiration_timestamp_secs(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() + 3600
            )
            .entry_function(
                "0x1::aptos_coin",
                "mint",
                vec![],
                vec![sender.address(), 5_000_000u64],
            )
            .unwrap()
            .build()
            .unwrap();
            
        // All transactions should be signable
        assert!(transfer_tx.generate_signing_message().is_ok());
        assert!(nft_mint_tx.generate_signing_message().is_ok());
        assert!(swap_tx.generate_signing_message().is_ok());
        
        println!("✅ Real-world transaction patterns test passed!");
        println!("   Transfer: {} -> {}", sender.address(), recipient.address());
        println!("   NFT mint: My Token #1");
        println!("   Mint: 5 APT");
    }
}