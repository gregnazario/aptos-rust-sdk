//! Multi-Account Transaction Example
//! 
//! This example demonstrates how to create and manage transactions involving multiple
//! accounts, including multi-party transactions, account-to-account transfers, and
//! complex transaction coordination.

use aptos_rust_sdk::{
    account::{AccountManager, Account, AccountResult},
    transaction::{
        TransactionBuilder, TransactionResult, TransactionError,
        TransactionValidator, WithTransactionContext,
    },
    validation::{AddressValidator, TransactionValidator as TxValidator},
    error_recovery::{TransactionRecovery, RetryConfig, ErrorRecovery},
};
use aptos_rust_sdk_types::{
    api_types::{
        address::AccountAddress,
        chain_id::ChainId,
        transaction::{RawTransaction, TransactionPayload},
    },
};
use anyhow::Result;
use std::collections::HashMap;

#[tokio::main]
async fn main() -> Result<()> {
    println!("🚀 Multi-Account Transaction Example");
    println!("===================================\n");

    // Initialize account manager
    let account_manager = AccountManager::new();
    
    // Example 1: Create multiple accounts for testing
    let accounts = example_create_test_accounts(&account_manager).await?;
    
    // Example 2: Simple account-to-account transfer
    example_simple_transfer(&accounts).await?;
    
    // Example 3: Multi-party transaction coordination
    example_multi_party_transaction(&accounts).await?;
    
    // Example 4: Transaction validation across multiple accounts
    example_transaction_validation(&accounts).await?;
    
    // Example 5: Error handling in multi-account scenarios
    example_multi_account_error_handling(&accounts).await?;
    
    // Example 6: Complex transaction workflows
    example_complex_transaction_workflows(&accounts).await?;

    println!("\n✅ All multi-account transaction examples completed successfully!");
    Ok(())
}

/// Create test accounts for examples
async fn example_create_test_accounts(manager: &AccountManager) -> AccountResult<Vec<Box<dyn Account>>> {
    println!("👥 Creating test accounts");
    println!("------------------------");
    
    let mut accounts: Vec<Box<dyn Account>> = Vec::new();
    let account_names = vec!["Alice", "Bob", "Charlie", "Diana", "Eve"];
    
    for (i, name) in account_names.iter().enumerate() {
        let account = manager.generate_single_key_account()?;
        let address = account.address();
        
        println!("   {}: {}", name, hex::encode(address.to_vec()));
        accounts.push(Box::new(account));
    }
    
    println!("   ✅ Created {} test accounts\n", accounts.len());
    Ok(accounts)
}

/// Example 1: Simple account-to-account transfer
async fn example_simple_transfer(accounts: &[Box<dyn Account>]) -> TransactionResult<()> {
    println!("💸 Example 1: Simple account-to-account transfer");
    println!("-----------------------------------------------");
    
    if accounts.len() < 2 {
        println!("   ⚠️ Need at least 2 accounts for transfer example");
        return Ok(());
    }
    
    let sender = &accounts[0];
    let receiver = &accounts[1];
    
    let sender_addr = sender.address();
    let receiver_addr = receiver.address();
    
    println!("   Sender: {}", hex::encode(sender_addr.to_vec()));
    println!("   Receiver: {}", hex::encode(receiver_addr.to_vec()));
    
    // Build transfer transaction
    let transfer_amount = 1000000u64; // 0.001 APT (assuming 8 decimals)
    
    let mut builder = TransactionBuilder::new();
    let raw_transaction = builder
        .sender(sender_addr)
        .sequence_number(0)
        .max_gas_amount(2000)
        .gas_unit_price(100)
        .expiration_timestamp_secs(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() + 300
        )
        .chain_id(ChainId::Testnet)
        .entry_function(
            "0x1",
            "aptos_account",
            "transfer",
            vec![], // No type arguments
            vec![
                receiver_addr.to_vec(),
                transfer_amount.to_le_bytes().to_vec(),
            ]
        )
        .build()
        .with_operation("build_transfer_transaction")?;
    
    println!("   ✅ Built transfer transaction");
    println!("      Amount: {} microAPT", transfer_amount);
    println!("      Gas limit: {}", 2000);
    println!("      Gas price: {} microAPT", 100);
    
    // Sign transaction
    let signing_message = raw_transaction.signing_message();
    let signature = sender.sign_message(&signing_message)
        .map_err(|e| TransactionError::Processing { 
            message: format!("Failed to sign transaction: {}", e) 
        })?;
    
    println!("   ✅ Transaction signed by sender");
    println!("      Signature length: {} bytes", signature.len());
    
    // Verify signature
    let is_valid = sender.verify_signature(&signing_message, &signature)
        .map_err(|e| TransactionError::Processing { 
            message: format!("Failed to verify signature: {}", e) 
        })?;
    
    if is_valid {
        println!("   ✅ Signature verification successful");
    } else {
        println!("   ❌ Signature verification failed");
        return Err(TransactionError::Processing {
            message: "Invalid signature".to_string()
        });
    }
    
    println!();
    Ok(())
}

/// Example 2: Multi-party transaction coordination
async fn example_multi_party_transaction(accounts: &[Box<dyn Account>]) -> TransactionResult<()> {
    println!("🤝 Example 2: Multi-party transaction coordination");
    println!("------------------------------------------------");
    
    if accounts.len() < 3 {
        println!("   ⚠️ Need at least 3 accounts for multi-party example");
        return Ok(());
    }
    
    // Scenario: Alice wants to pay Bob and Charlie simultaneously
    let alice = &accounts[0];
    let bob = &accounts[1];
    let charlie = &accounts[2];
    
    println!("   Alice: {}", hex::encode(alice.address().to_vec()));
    println!("   Bob: {}", hex::encode(bob.address().to_vec()));
    println!("   Charlie: {}", hex::encode(charlie.address().to_vec()));
    
    // Create multiple transfer transactions
    let transfers = vec![
        (bob.address(), 500000u64),   // 0.0005 APT to Bob
        (charlie.address(), 750000u64), // 0.00075 APT to Charlie
    ];
    
    let mut raw_transactions = Vec::new();
    
    for (i, (recipient, amount)) in transfers.iter().enumerate() {
        let mut builder = TransactionBuilder::new();
        let raw_tx = builder
            .sender(alice.address())
            .sequence_number(i as u64) // Sequential sequence numbers
            .max_gas_amount(2000)
            .gas_unit_price(100)
            .expiration_timestamp_secs(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() + 300
            )
            .chain_id(ChainId::Testnet)
            .entry_function(
                "0x1",
                "aptos_account",
                "transfer",
                vec![],
                vec![
                    recipient.to_vec(),
                    amount.to_le_bytes().to_vec(),
                ]
            )
            .build()
            .with_operation(&format!("build_multi_transfer_{}", i))?;
        
        raw_transactions.push(raw_tx);
        println!("   ✅ Built transfer {} -> {} microAPT", 
                hex::encode(recipient.to_vec())[..8], amount);
    }
    
    // Sign all transactions
    let mut signed_transactions = Vec::new();
    
    for (i, raw_tx) in raw_transactions.iter().enumerate() {
        let signing_message = raw_tx.signing_message();
        let signature = alice.sign_message(&signing_message)
            .map_err(|e| TransactionError::Processing { 
                message: format!("Failed to sign transaction {}: {}", i, e) 
            })?;
        
        signed_transactions.push((raw_tx.clone(), signature));
        println!("   ✅ Signed transaction {}", i + 1);
    }
    
    // Verify all signatures
    for (i, (raw_tx, signature)) in signed_transactions.iter().enumerate() {
        let signing_message = raw_tx.signing_message();
        let is_valid = alice.verify_signature(&signing_message, signature)
            .map_err(|e| TransactionError::Processing { 
                message: format!("Failed to verify signature {}: {}", i, e) 
            })?;
        
        if !is_valid {
            return Err(TransactionError::Processing {
                message: format!("Invalid signature for transaction {}", i)
            });
        }
    }
    
    println!("   ✅ All signatures verified for multi-party transaction");
    
    // Calculate total cost
    let total_amount: u64 = transfers.iter().map(|(_, amount)| amount).sum();
    let total_gas_cost = signed_transactions.len() as u64 * 2000 * 100; // gas_amount * gas_price
    
    println!("   💰 Transaction summary:");
    println!("      Total transfer amount: {} microAPT", total_amount);
    println!("      Estimated gas cost: {} microAPT", total_gas_cost);
    println!("      Number of transactions: {}", signed_transactions.len());
    
    println!();
    Ok(())
}

/// Example 3: Transaction validation across multiple accounts
async fn example_transaction_validation(accounts: &[Box<dyn Account>]) -> Result<()> {
    println!("🔍 Example 3: Transaction validation across accounts");
    println!("--------------------------------------------------");
    
    if accounts.len() < 2 {
        println!("   ⚠️ Need at least 2 accounts for validation example");
        return Ok(());
    }
    
    let sender = &accounts[0];
    let receiver = &accounts[1];
    
    // Test various validation scenarios
    println!("   Testing transaction validation scenarios:");
    
    // Scenario 1: Valid transaction
    let validation_result = TxValidator::validate_transaction_completely(
        &hex::encode(sender.address().to_vec()),
        0, // sequence_number
        100, // gas_unit_price
        2000, // max_gas_amount
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() + 300, // expiration
        "0x1", // module_address
        "aptos_account", // module_name
        "transfer", // function_name
        &[], // type_args
        &[
            receiver.address().to_vec(),
            1000000u64.to_le_bytes().to_vec(),
        ], // args
    );
    
    println!("   Scenario 1 - Valid transaction: {}", 
             if validation_result.is_valid { "✅ PASS" } else { "❌ FAIL" });
    
    if !validation_result.is_valid {
        for error in &validation_result.errors {
            println!("      Error: {}", error);
        }
    }
    
    for warning in &validation_result.warnings {
        println!("      Warning: {}", warning);
    }
    
    // Scenario 2: Invalid gas price (too low)
    let validation_result = TxValidator::validate_transaction_completely(
        &hex::encode(sender.address().to_vec()),
        0,
        50, // Too low gas price
        2000,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() + 300,
        "0x1",
        "aptos_account",
        "transfer",
        &[],
        &[
            receiver.address().to_vec(),
            1000000u64.to_le_bytes().to_vec(),
        ],
    );
    
    println!("   Scenario 2 - Low gas price: {}", 
             if validation_result.is_valid { "✅ PASS" } else { "❌ FAIL" });
    
    for error in &validation_result.errors {
        println!("      Error: {}", error);
    }
    
    // Scenario 3: Invalid recipient address
    let validation_result = TxValidator::validate_transaction_completely(
        &hex::encode(sender.address().to_vec()),
        0,
        100,
        2000,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() + 300,
        "0x1",
        "aptos_account",
        "transfer",
        &[],
        &[
            b"invalid_address".to_vec(), // Invalid address format
            1000000u64.to_le_bytes().to_vec(),
        ],
    );
    
    println!("   Scenario 3 - Invalid address: {}", 
             if validation_result.is_valid { "✅ PASS" } else { "❌ FAIL" });
    
    for error in &validation_result.errors {
        println!("      Error: {}", error);
    }
    
    // Scenario 4: Expired transaction
    let validation_result = TxValidator::validate_transaction_completely(
        &hex::encode(sender.address().to_vec()),
        0,
        100,
        2000,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() - 100, // Expired
        "0x1",
        "aptos_account",
        "transfer",
        &[],
        &[
            receiver.address().to_vec(),
            1000000u64.to_le_bytes().to_vec(),
        ],
    );
    
    println!("   Scenario 4 - Expired transaction: {}", 
             if validation_result.is_valid { "✅ PASS" } else { "❌ FAIL" });
    
    for error in &validation_result.errors {
        println!("      Error: {}", error);
    }
    
    println!();
    Ok(())
}

/// Example 4: Error handling in multi-account scenarios
async fn example_multi_account_error_handling(accounts: &[Box<dyn Account>]) -> Result<()> {
    println!("🛠️ Example 4: Multi-account error handling");
    println!("-----------------------------------------");
    
    if accounts.len() < 2 {
        println!("   ⚠️ Need at least 2 accounts for error handling example");
        return Ok(());
    }
    
    let mut recovery = TransactionRecovery::new(RetryConfig::default());
    
    // Test error scenarios and recovery
    println!("   Testing error scenarios:");
    
    // Scenario 1: Invalid transaction builder configuration
    let mut builder = TransactionBuilder::new();
    let result = builder
        .sender(accounts[0].address())
        .sequence_number(0)
        .max_gas_amount(0) // Invalid: zero gas
        .gas_unit_price(100)
        .entry_function(
            "0x1",
            "aptos_account",
            "transfer",
            vec![],
            vec![]
        )
        .build();
    
    match result {
        Ok(_) => println!("   ❌ Should have failed with zero gas"),
        Err(error) => {
            println!("   ✅ Correctly caught builder error: {}", error);
            
            if recovery.can_recover(&TransactionError::Builder(error.clone())) {
                let suggestions = recovery.recovery_suggestions(&TransactionError::Builder(error));
                println!("      💡 Recovery suggestions:");
                for suggestion in suggestions {
                    println!("         - {}", suggestion);
                }
            }
        }
    }
    
    // Scenario 2: Signature mismatch
    println!("\n   Testing signature mismatch:");
    
    let mut builder = TransactionBuilder::new();
    let raw_tx = builder
        .sender(accounts[0].address())
        .sequence_number(0)
        .max_gas_amount(2000)
        .gas_unit_price(100)
        .expiration_timestamp_secs(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs() + 300
        )
        .chain_id(ChainId::Testnet)
        .entry_function(
            "0x1",
            "aptos_account",
            "transfer",
            vec![],
            vec![
                accounts[1].address().to_vec(),
                1000000u64.to_le_bytes().to_vec(),
            ]
        )
        .build()
        .unwrap();
    
    let signing_message = raw_tx.signing_message();
    
    // Sign with account 0
    let signature = accounts[0].sign_message(&signing_message).unwrap();
    
    // Try to verify with account 1 (should fail)
    match accounts[1].verify_signature(&signing_message, &signature) {
        Ok(is_valid) => {
            if is_valid {
                println!("   ❌ Signature should not be valid for different account");
            } else {
                println!("   ✅ Correctly rejected signature from different account");
            }
        }
        Err(error) => {
            println!("   ✅ Signature verification failed as expected: {}", error);
        }
    }
    
    println!();
    Ok(())
}

/// Example 5: Complex transaction workflows
async fn example_complex_transaction_workflows(accounts: &[Box<dyn Account>]) -> Result<()> {
    println!("🔄 Example 5: Complex transaction workflows");
    println!("-----------------------------------------");
    
    if accounts.len() < 4 {
        println!("   ⚠️ Need at least 4 accounts for complex workflows");
        return Ok(());
    }
    
    // Scenario: Circular payment chain
    // Alice -> Bob -> Charlie -> Diana -> Alice
    println!("   Setting up circular payment chain:");
    
    let chain = vec![
        (0, 1, 250000u64), // Alice -> Bob
        (1, 2, 200000u64), // Bob -> Charlie  
        (2, 3, 150000u64), // Charlie -> Diana
        (3, 0, 100000u64), // Diana -> Alice
    ];
    
    let mut workflow_transactions = Vec::new();
    
    for (sender_idx, receiver_idx, amount) in &chain {
        let sender = &accounts[*sender_idx];
        let receiver = &accounts[*receiver_idx];
        
        println!("   {} -> {}: {} microAPT", 
                 get_account_name(*sender_idx),
                 get_account_name(*receiver_idx),
                 amount);
        
        let mut builder = TransactionBuilder::new();
        let raw_tx = builder
            .sender(sender.address())
            .sequence_number(0) // In practice, this would be fetched from chain
            .max_gas_amount(2000)
            .gas_unit_price(100)
            .expiration_timestamp_secs(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs() + 300
            )
            .chain_id(ChainId::Testnet)
            .entry_function(
                "0x1",
                "aptos_account",
                "transfer",
                vec![],
                vec![
                    receiver.address().to_vec(),
                    amount.to_le_bytes().to_vec(),
                ]
            )
            .build()
            .map_err(|e| anyhow::anyhow!("Failed to build transaction: {}", e))?;
        
        // Sign transaction
        let signing_message = raw_tx.signing_message();
        let signature = sender.sign_message(&signing_message)
            .map_err(|e| anyhow::anyhow!("Failed to sign: {}", e))?;
        
        workflow_transactions.push((raw_tx, signature, *sender_idx));
    }
    
    println!("   ✅ Built {} transactions for circular payment", workflow_transactions.len());
    
    // Verify all transactions in the workflow
    println!("\n   Verifying workflow integrity:");
    
    let mut total_amount = 0u64;
    let mut account_balances: HashMap<usize, i64> = HashMap::new();
    
    for (raw_tx, signature, sender_idx) in &workflow_transactions {
        let signing_message = raw_tx.signing_message();
        let sender = &accounts[*sender_idx];
        
        // Verify signature
        let is_valid = sender.verify_signature(&signing_message, signature)
            .map_err(|e| anyhow::anyhow!("Signature verification failed: {}", e))?;
        
        if !is_valid {
            return Err(anyhow::anyhow!("Invalid signature for transaction from {}", 
                                      get_account_name(*sender_idx)));
        }
        
        // Extract amount for balance calculation
        // In a real implementation, you'd parse the transaction payload properly
        if let Some((_, amount)) = chain.iter().find(|(s, _, _)| s == sender_idx) {
            total_amount += amount;
            *account_balances.entry(*sender_idx).or_insert(0) -= *amount as i64;
            
            // Find receiver
            if let Some((_, receiver_idx, _)) = chain.iter().find(|(s, _, _)| s == sender_idx) {
                *account_balances.entry(*receiver_idx).or_insert(0) += *amount as i64;
            }
        }
    }
    
    println!("   ✅ All {} signatures verified", workflow_transactions.len());
    println!("   💰 Total transaction volume: {} microAPT", total_amount);
    
    // Check balance changes
    println!("\n   Balance changes in circular payment:");
    for (account_idx, balance_change) in account_balances {
        let name = get_account_name(account_idx);
        if balance_change > 0 {
            println!("   {} receives: +{} microAPT", name, balance_change);
        } else if balance_change < 0 {
            println!("   {} sends: {} microAPT", name, balance_change);
        } else {
            println!("   {} net change: 0 microAPT", name);
        }
    }
    
    // Verify conservation (total should sum to zero in circular payment)
    let net_change: i64 = account_balances.values().sum();
    if net_change == 0 {
        println!("   ✅ Payment conservation verified (net change = 0)");
    } else {
        println!("   ❌ Payment conservation failed (net change = {})", net_change);
    }
    
    println!();
    Ok(())
}

/// Helper function to get account names
fn get_account_name(index: usize) -> &'static str {
    match index {
        0 => "Alice",
        1 => "Bob", 
        2 => "Charlie",
        3 => "Diana",
        4 => "Eve",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    
    #[tokio::test]
    async fn test_multi_account_creation() {
        let manager = AccountManager::new();
        let accounts = example_create_test_accounts(&manager).await;
        assert!(accounts.is_ok(), "Should create test accounts successfully");
        
        let accounts = accounts.unwrap();
        assert!(accounts.len() >= 3, "Should create multiple accounts");
    }
    
    #[tokio::test]
    async fn test_simple_transfer() {
        let manager = AccountManager::new();
        let accounts = example_create_test_accounts(&manager).await.unwrap();
        
        let result = example_simple_transfer(&accounts).await;
        assert!(result.is_ok(), "Simple transfer should build successfully");
    }
    
    #[tokio::test]
    async fn test_multi_party_transaction() {
        let manager = AccountManager::new();
        let accounts = example_create_test_accounts(&manager).await.unwrap();
        
        let result = example_multi_party_transaction(&accounts).await;
        assert!(result.is_ok(), "Multi-party transaction should build successfully");
    }
    
    #[tokio::test]
    async fn test_transaction_validation() {
        let manager = AccountManager::new();
        let accounts = example_create_test_accounts(&manager).await.unwrap();
        
        let result = example_transaction_validation(&accounts).await;
        assert!(result.is_ok(), "Transaction validation should complete");
    }
    
    #[tokio::test]
    async fn test_complex_workflows() {
        let manager = AccountManager::new();
        let accounts = example_create_test_accounts(&manager).await.unwrap();
        
        let result = example_complex_transaction_workflows(&accounts).await;
        assert!(result.is_ok(), "Complex workflows should complete successfully");
    }
}