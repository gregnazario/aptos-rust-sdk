#!/usr/bin/env cargo

//! Simple Hello Blockchain Example
//!
//! This example demonstrates basic interaction patterns with a Move contract on Aptos.
//! It shows how to use the Aptos Rust SDK to:
//! 1. Create and manage accounts
//! 2. Prepare transaction payloads for Move entry functions
//! 3. Structure view function calls
//! 4. Handle basic blockchain operations
//!
//! Note: This example focuses on the SDK usage patterns rather than actual blockchain deployment
//! For real deployment, you would use the Aptos CLI: `aptos move publish --profile devnet`
//!
//! Usage:
//! cargo run --example hello_blockchain_simple

use anyhow::Result;
use aptos_rust_sdk::account::{Account, AccountManager};

// This example demonstrates the patterns and structure for blockchain interaction
// In a real deployment, you would connect to devnet and submit actual transactions

#[tokio::main]
async fn main() -> Result<()> {
    println!("🌟 Simple Hello Blockchain Demo");
    println!("===============================");

    // Create account manager
    let account_manager = AccountManager::new();

    // Generate accounts for our demo
    println!("\n📝 Creating accounts...");
    let contract_owner = account_manager.generate_single_key_account()?;
    let user_account = account_manager.generate_single_key_account()?;

    println!("Contract Owner Address: {}", contract_owner.address());
    println!("User Account Address: {}", user_account.address());

    // Demonstrate account capabilities
    demo_account_features(&contract_owner, &user_account)?;

    // Demonstrate how you would structure Move contract interactions
    demo_move_contract_patterns()?;

    println!("\n🎉 Demo completed! Next steps:");
    println!("1. Deploy the Move contract using: aptos move publish --profile devnet");
    println!("2. Use the Aptos CLI to initialize: aptos move run --function-id 'default::hello_blockchain::initialize'");
    println!("3. Call view functions using: aptos move view --function-id 'default::hello_blockchain::get_greeting'");

    Ok(())
}

fn demo_account_features(owner: &impl Account, user: &impl Account) -> Result<()> {
    println!("\n🔐 Account Features Demo:");
    println!("-------------------------");

    // Show authentication keys
    println!("Owner Auth Key: {}", owner.auth_key());
    println!("User Auth Key: {}", user.auth_key());

    // Demonstrate message signing (this will show the current limitation)
    println!("\n🖋️  Message Signing Demo:");
    let test_message = b"Hello from the blockchain!";

    match owner.sign_message(test_message) {
        Ok(signature) => {
            println!("✅ Message signed successfully!");
            println!("   Signature length: {} bytes", signature.len());

            // Verify the signature
            match owner.verify_signature(test_message, &signature) {
                Ok(is_valid) => {
                    println!(
                        "✅ Signature verification: {}",
                        if is_valid { "VALID" } else { "INVALID" }
                    );
                }
                Err(e) => {
                    println!("❌ Signature verification error: {}", e);
                }
            }
        }
        Err(e) => {
            println!("ℹ️  Signing not available: {}", e);
            println!("   This is expected for certain key types without test features enabled");
        }
    }

    Ok(())
}

fn demo_move_contract_patterns() -> Result<()> {
    println!("\n📋 Move Contract Interaction Patterns:");
    println!("--------------------------------------");

    // Show how to structure different types of Move calls
    demo_entry_function_patterns()?;
    demo_view_function_patterns()?;
    demo_transaction_patterns()?;

    Ok(())
}

fn demo_entry_function_patterns() -> Result<()> {
    println!("\n🔧 Entry Function Patterns:");

    // Pattern 1: Simple entry function with string argument
    println!("  1. initialize(greeting: String)");
    println!("     - Changes state: ✅");
    println!("     - Requires gas: ✅");
    println!("     - Arguments: String");
    println!("     - Events: None");

    // Pattern 2: Entry function with multiple arguments
    println!("  2. set_greeting(new_greeting: String)");
    println!("     - Changes state: ✅");
    println!("     - Requires gas: ✅");
    println!("     - Arguments: String");
    println!("     - Events: GreetingUpdated");

    // Pattern 3: Entry function with address and string
    println!("  3. post_message(contract_owner: address, message: String)");
    println!("     - Changes state: ✅");
    println!("     - Requires gas: ✅");
    println!("     - Arguments: address, String");
    println!("     - Events: MessagePosted");

    // Pattern 4: Batch operations
    println!("  4. post_messages_batch(contract_owner: address, messages: vector<String>)");
    println!("     - Changes state: ✅");
    println!("     - Requires gas: ✅");
    println!("     - Arguments: address, vector<String>");
    println!("     - Events: Multiple MessagePosted");

    Ok(())
}

fn demo_view_function_patterns() -> Result<()> {
    println!("\n👀 View Function Patterns:");

    // Pattern 1: Simple getter
    println!("  1. get_greeting(): String");
    println!("     - Changes state: ❌");
    println!("     - Requires gas: ❌");
    println!("     - Returns: String");

    // Pattern 2: Getter with metadata
    println!("  2. get_greeting_info(): (String, u64, u64)");
    println!("     - Changes state: ❌");
    println!("     - Requires gas: ❌");
    println!("     - Returns: (greeting, created_at, update_count)");

    // Pattern 3: Count/statistics
    println!("  3. get_message_count(): u64");
    println!("     - Changes state: ❌");
    println!("     - Requires gas: ❌");
    println!("     - Returns: u64");

    // Pattern 4: Complex query with filtering
    println!("  4. get_messages_from_sender(sender: address): vector<String>");
    println!("     - Changes state: ❌");
    println!("     - Requires gas: ❌");
    println!("     - Returns: vector<String>");

    // Pattern 5: Boolean check
    println!("  5. is_initialized(): bool");
    println!("     - Changes state: ❌");
    println!("     - Requires gas: ❌");
    println!("     - Returns: bool");

    Ok(())
}

fn demo_transaction_patterns() -> Result<()> {
    println!("\n💳 Transaction Patterns:");

    // Show different transaction types
    println!("  📤 Transaction Types:");
    println!("    • Entry Function Call - Calls a public entry function");
    println!("    • Script - Executes custom Move bytecode");
    println!("    • Module Bundle - Publishes Move modules");

    println!("  ⛽ Gas Considerations:");
    println!("    • View functions: Free (no gas)");
    println!("    • Entry functions: Requires gas payment");
    println!("    • Gas price varies by network load");
    println!("    • Complex operations cost more");

    println!("  🔐 Signing Requirements:");
    println!("    • All transactions must be signed");
    println!("    • Signature validates transaction authenticity");
    println!("    • Account sequence number prevents replay attacks");

    println!("  ⏱️  Transaction Lifecycle:");
    println!("    1. Create transaction payload");
    println!("    2. Sign transaction with private key");
    println!("    3. Submit to blockchain network");
    println!("    4. Wait for consensus and execution");
    println!("    5. Check transaction status and events");

    Ok(())
}

// Example helper functions that would be used in a real implementation

/// Example of how to structure a contract deployment
#[allow(dead_code)]
fn example_contract_deployment_pattern() {
    println!("📋 Contract Deployment Pattern:");
    println!("  1. Compile Move code: `aptos move compile`");
    println!("  2. Test locally: `aptos move test`");
    println!("  3. Deploy to devnet: `aptos move publish --profile devnet`");
    println!("  4. Verify deployment: check transaction hash");
    println!("  5. Initialize contract: call initialize entry function");
}

/// Example of how to structure view function calls  
#[allow(dead_code)]
fn example_view_call_pattern() {
    println!("📋 View Function Call Pattern:");
    println!("  1. Create module ID: ModuleId::new(address, module_name)");
    println!("  2. Specify function name and type arguments");
    println!("  3. Provide function arguments (BCS encoded)");
    println!("  4. Call client.view() method");
    println!("  5. Parse returned JSON response");
}

/// Example of how to structure entry function calls
#[allow(dead_code)]
fn example_entry_call_pattern() {
    println!("📋 Entry Function Call Pattern:");
    println!("  1. Create EntryFunction payload");
    println!("  2. Create UserTransaction with payload");
    println!("  3. Sign transaction with account private key");
    println!("  4. Submit signed transaction to client");
    println!("  5. Wait for transaction confirmation");
    println!("  6. Parse transaction events and status");
}

/// Example error handling patterns
#[allow(dead_code)]
fn example_error_handling_patterns() {
    println!("📋 Error Handling Patterns:");
    println!("  • Network errors: Retry with exponential backoff");
    println!("  • Transaction failures: Check error code and retry");
    println!("  • Account sequence errors: Refresh and retry");
    println!("  • Gas estimation errors: Increase gas limit");
    println!("  • View function errors: Check contract state");
}
