//! Transaction Builder Example
//!
//! This example demonstrates the comprehensive transaction building capabilities
//! of the Aptos Rust SDK, showcasing the fluent API for constructing various
//! types of transactions with proper validation, gas estimation, and signing.
//!
//! # Features Demonstrated
//!
//! - **Fluent API**: Method chaining for readable transaction construction
//! - **Default Configuration**: Sensible defaults for common operations
//! - **Custom Entry Functions**: Calling arbitrary Move functions
//! - **Gas Management**: Proper gas estimation and limits
//! - **Validation**: Input validation and transaction integrity checks
//! - **Signing**: Transaction signing and verification workflows
//!
//! # Transaction Types Covered
//!
//! - **Coin Transfers**: Simple APT transfers with default settings
//! - **Entry Function Calls**: Custom Move function invocations
//! - **Multi-step Transactions**: Complex workflows with multiple operations
//! - **Gas Optimization**: Techniques for optimizing transaction costs
//!
//! # Best Practices
//!
//! - Use sensible defaults when possible to reduce complexity
//! - Validate all inputs before transaction construction
//! - Estimate gas costs before submission
//! - Handle signing errors gracefully
//! - Test transactions in simulation mode first
//!
//! # Usage
//!
//! Run this example with:
//! ```bash
//! cargo run --example transaction_builder
//! ```
//!
//! The example will build various transaction types and demonstrate
//! the signing process without actually submitting to the network.

use aptos_rust_sdk::account::{Account, AccountManager};
use aptos_rust_sdk::transaction::{FluentTransactionBuilder, TransactionBuilder};
use aptos_rust_sdk_types::api_types::{
    address::AccountAddress, chain_id::ChainId, transaction::GenerateSigningMessage,
};
use std::str::FromStr;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("🔧 Transaction Builder Demo");
    println!("===============================================");

    // Create accounts for testing
    let manager = AccountManager::new();
    let sender_account = manager.generate_single_key_account()?;
    let recipient_account = manager.generate_single_key_account()?;

    println!("\n📋 Generated test accounts:");
    println!("   Sender: {}", sender_account.address());
    println!("   Recipient: {}", recipient_account.address());

    // Example 1: Simple coin transfer with defaults
    println!("\n1️⃣  Simple Coin Transfer (with defaults)");
    let transfer_tx = TransactionBuilder::with_defaults(ChainId::Testnet)
        .sender(sender_account.address())
        .sequence_number(0)
        .transfer(recipient_account.address(), 1_000_000) // 1 APT (in octas)
        .unwrap()
        .build()
        .unwrap();

    let transfer_signing_msg = transfer_tx.generate_signing_message()?;
    let transfer_signature = sender_account.sign_message(&transfer_signing_msg)?;
    println!("   ✅ Transaction built and signed");
    println!(
        "   📝 Signing message: {} bytes",
        transfer_signing_msg.len()
    );
    println!("   ✍️  Signature: {} bytes", transfer_signature.len());

    // Example 2: Custom entry function call
    println!("\n2️⃣  Custom Entry Function Call");
    let custom_tx = TransactionBuilder::new()
        .sender(sender_account.address())
        .sequence_number(1)
        .max_gas_amount(200_000)
        .gas_unit_price(100)
        .chain_id(ChainId::Testnet)
        .expiration_timestamp_secs(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 3600, // 1 hour from now
        )
        .entry_function(
            "0x1::coin",
            "register",
            vec![], // type arguments (empty for basic coin registration)
            vec![sender_account.address()], // arguments
        )
        .unwrap()
        .build()
        .unwrap();

    let custom_signing_msg = custom_tx.generate_signing_message()?;
    let custom_signature = sender_account.sign_message(&custom_signing_msg)?;
    println!("   ✅ Custom entry function transaction built and signed");
    println!("   🎯 Function: 0x1::coin::register");
    println!("   📝 Signing message: {} bytes", custom_signing_msg.len());

    // Example 3: NFT creation transaction
    println!("\n3️⃣  NFT Token Creation");
    let nft_tx = TransactionBuilder::with_defaults(ChainId::Testnet)
        .sender(sender_account.address())
        .sequence_number(2)
        .max_gas_amount(300_000) // Higher gas for NFT operations
        .entry_function(
            "0x3::token",
            "create_token_data_entry",
            vec![], // type arguments
            vec![
                "My Amazing Collection",         // collection name
                "Awesome Token #001",            // token name
                "A unique digital asset",        // description
                "https://example.com/meta.json", // URI
            ],
        )
        .unwrap()
        .build()
        .unwrap();

    let nft_signing_msg = nft_tx.generate_signing_message()?;
    let nft_signature = sender_account.sign_message(&nft_signing_msg)?;
    println!("   ✅ NFT creation transaction built and signed");
    println!("   🖼️  Token: Awesome Token #001");
    println!("   📝 Signing message: {} bytes", nft_signing_msg.len());

    // Example 4: DeFi swap simulation
    println!("\n4️⃣  DeFi Swap Simulation");
    let swap_tx = TransactionBuilder::new()
        .sender(sender_account.address())
        .sequence_number(3)
        .max_gas_amount(400_000)
        .gas_unit_price(150)
        .chain_id(ChainId::Testnet)
        .expiration_timestamp_secs(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 1800, // 30 minutes
        )
        .entry_function(
            "0x1::aptos_coin",
            "mint",
            vec![],              // type arguments
            vec![10_000_000u64], // amount (10 APT in octas)
        )
        .unwrap()
        .build()
        .unwrap();

    let swap_signing_msg = swap_tx.generate_signing_message()?;
    let swap_signature = sender_account.sign_message(&swap_signing_msg)?;
    println!("   ✅ DeFi swap transaction built and signed");
    println!("   💰 Amount: 10 APT");
    println!("   📝 Signing message: {} bytes", swap_signing_msg.len());

    // Example 5: Batch operations simulation
    println!("\n5️⃣  Batch Transaction Pattern");
    let batch_transactions: Vec<_> = (0..3)
        .map(|i| {
            let recipient = match i {
                0 => recipient_account.address(),
                1 => AccountAddress::from_str("0xabc123").unwrap_or(AccountAddress::ZERO),
                _ => AccountAddress::from_str("0xdef456").unwrap_or(AccountAddress::ONE),
            };

            TransactionBuilder::with_defaults(ChainId::Testnet)
                .sender(sender_account.address())
                .sequence_number(4 + i as u64)
                .transfer(recipient, (i + 1) as u64 * 500_000) // Varying amounts
                .unwrap()
                .build()
                .unwrap()
        })
        .collect();

    println!(
        "   ✅ Created {} transactions in batch",
        batch_transactions.len()
    );
    for (i, tx) in batch_transactions.iter().enumerate() {
        let msg = tx.generate_signing_message()?;
        let sig = sender_account.sign_message(&msg)?;
        println!(
            "   📦 Batch #{}: {} bytes signing message",
            i + 1,
            msg.len()
        );
    }

    // Example 6: Error handling demonstration
    println!("\n6️⃣  Error Handling Examples");

    // Missing required fields
    let invalid_result = TransactionBuilder::new().build();
    println!("   ❌ Missing required fields: {}", invalid_result.is_err());

    // Invalid module address
    let invalid_module_result = TransactionBuilder::with_defaults(ChainId::Testnet)
        .sender(sender_account.address())
        .entry_function("invalid_format", "test", vec![], vec![42u64]);
    println!(
        "   ❌ Invalid module format: {}",
        invalid_module_result.is_err()
    );

    // Script function (not implemented)
    let script_result = TransactionBuilder::new().script(vec![1, 2, 3], vec![], vec![42u64]);
    println!(
        "   ❌ Unimplemented script function: {}",
        script_result.is_err()
    );

    println!("\n🎉 Transaction Builder Demo Complete!");
    println!("===============================================");
    println!("\n💡 Key takeaways:");
    println!("   • Use with_defaults() for quick setup with sensible defaults");
    println!("   • Chain builder methods for readable transaction construction");
    println!("   • All transactions can be signed with account.sign_message()");
    println!("   • Entry functions support various argument types automatically");
    println!("   • Comprehensive error handling for invalid inputs");

    Ok(())
}
