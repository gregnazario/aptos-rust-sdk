#!/usr/bin/env cargo

//! Hello Blockchain SDK Integration Example
//!
//! This example demonstrates how to use the Aptos Rust SDK to interact with
//! a deployed Move contract. It shows practical patterns for:
//!
//! 1. Setting up the client connection to devnet
//! 2. Creating and managing accounts
//! 3. Calling view functions (read-only)
//! 4. Preparing entry function calls (state-changing)
//! 5. Handling responses and errors
//!
//! Prerequisites:
//! - Deploy the hello_blockchain contract first using the script:
//!   ./hello_blockchain/scripts/deploy_and_test.sh
//!
//! Usage:
//! CONTRACT_ADDRESS=0x123... cargo run --example hello_blockchain_sdk

use anyhow::{anyhow, Result};
use aptos_rust_sdk::account::{Account, AccountManager};
use std::env;

// This example shows the SDK patterns for interacting with deployed contracts
// Note: Actual REST client integration would require additional implementation

#[tokio::main]
async fn main() -> Result<()> {
    println!("🌟 Hello Blockchain SDK Integration Example");
    println!("==========================================");

    // Get contract address from environment variable
    let contract_address = env::var("CONTRACT_ADDRESS").unwrap_or_else(|_| {
        println!("⚠️  CONTRACT_ADDRESS environment variable not set.");
        println!("   Using placeholder address for demonstration.");
        "0x1234567890abcdef1234567890abcdef12345678".to_string()
    });

    println!("📍 Contract Address: {}", contract_address);

    // Initialize SDK components
    let account_manager = AccountManager::new();

    // Create accounts for testing
    let user_account = account_manager.generate_single_key_account()?;
    println!("👤 User Account: {}", user_account.address());

    // Demonstrate SDK patterns
    demo_client_setup()?;
    demo_view_function_calls(&contract_address).await?;
    demo_entry_function_preparation(&contract_address, &user_account).await?;
    demo_transaction_lifecycle()?;
    demo_error_handling_patterns().await?;

    println!("\n🎉 SDK integration example completed!");
    println!("\n📚 Key takeaways:");
    println!("  • View functions are free and don't require gas");
    println!("  • Entry functions require signed transactions");
    println!("  • The SDK provides type-safe interaction patterns");
    println!("  • Error handling is crucial for production apps");

    Ok(())
}

fn demo_client_setup() -> Result<()> {
    println!("\n🔧 Client Setup Patterns:");
    println!("-------------------------");

    // Example of how to set up different client types
    println!("📋 REST Client Setup:");
    println!("  let client = Client::new(\"https://fullnode.devnet.aptoslabs.com/v1\")?;");

    println!("\n📋 Faucet Client Setup:");
    println!("  let faucet = FaucetClient::new(");
    println!("    \"https://faucet.devnet.aptoslabs.com\",");
    println!("    \"https://fullnode.devnet.aptoslabs.com/v1\"");
    println!("  )?;");

    println!("\n📋 Client Configuration Options:");
    println!("  • Timeout settings for network calls");
    println!("  • Retry policies for failed requests");
    println!("  • Rate limiting for API calls");
    println!("  • Connection pooling for efficiency");

    Ok(())
}

async fn demo_view_function_calls(contract_address: &str) -> Result<()> {
    println!("\n👀 View Function Call Patterns:");
    println!("--------------------------------");

    // Pattern 1: Simple view function call
    demo_simple_view_call(contract_address).await?;

    // Pattern 2: View function with arguments
    demo_view_call_with_args(contract_address).await?;

    // Pattern 3: Complex return types
    demo_complex_view_call(contract_address).await?;

    Ok(())
}

async fn demo_simple_view_call(contract_address: &str) -> Result<()> {
    println!("\n📞 Simple View Call Pattern:");
    println!("   Function: is_initialized()");

    // This is how you would structure the call
    println!("   Code Pattern:");
    println!("   ```rust");
    println!("   let response = client.view(ViewRequest {{");
    println!(
        "       function: \"{}::hello_blockchain::is_initialized\",",
        contract_address
    );
    println!("       type_arguments: vec![],");
    println!("       arguments: vec![contract_address.to_string()],");
    println!("   }}).await?;");
    println!("   ");
    println!("   let is_initialized: bool = serde_json::from_value(response[0].clone())?;");
    println!("   ```");

    // Simulate the response
    println!("   📤 Simulated Response: true");

    Ok(())
}

async fn demo_view_call_with_args(contract_address: &str) -> Result<()> {
    println!("\n📞 View Call with Arguments:");
    println!("   Function: get_personalized_greeting(user_addr: address)");

    println!("   Code Pattern:");
    println!("   ```rust");
    println!("   let user_address = \"0xabc123...\";");
    println!("   let response = client.view(ViewRequest {{");
    println!(
        "       function: \"{}::hello_blockchain::get_personalized_greeting\",",
        contract_address
    );
    println!("       type_arguments: vec![],");
    println!("       arguments: vec![");
    println!("           contract_address.to_string(),");
    println!("           user_address.to_string(),");
    println!("       ],");
    println!("   }}).await?;");
    println!("   ");
    println!("   let greeting: String = serde_json::from_value(response[0].clone())?;");
    println!("   ```");

    println!("   📤 Simulated Response: \"Hello, User!\"");

    Ok(())
}

async fn demo_complex_view_call(contract_address: &str) -> Result<()> {
    println!("\n📞 Complex View Call (Multiple Return Values):");
    println!("   Function: get_greeting_info() -> (String, u64, u64)");

    println!("   Code Pattern:");
    println!("   ```rust");
    println!("   let response = client.view(ViewRequest {{");
    println!(
        "       function: \"{}::hello_blockchain::get_greeting_info\",",
        contract_address
    );
    println!("       type_arguments: vec![],");
    println!("       arguments: vec![contract_address.to_string()],");
    println!("   }}).await?;");
    println!("   ");
    println!("   let greeting: String = serde_json::from_value(response[0].clone())?;");
    println!("   let created_at: u64 = serde_json::from_value(response[1].clone())?;");
    println!("   let update_count: u64 = serde_json::from_value(response[2].clone())?;");
    println!("   ```");

    println!("   📤 Simulated Response: (\"Hello, Aptos!\", 1699123456, 2)");

    Ok(())
}

async fn demo_entry_function_preparation(
    contract_address: &str,
    user: &impl Account,
) -> Result<()> {
    println!("\n✏️  Entry Function Preparation Patterns:");
    println!("----------------------------------------");

    // Pattern 1: Simple entry function
    demo_simple_entry_function(contract_address, user).await?;

    // Pattern 2: Entry function with multiple arguments
    demo_multi_arg_entry_function(contract_address, user).await?;

    // Pattern 3: Batch operations
    demo_batch_entry_function(contract_address, user).await?;

    Ok(())
}

async fn demo_simple_entry_function(contract_address: &str, user: &impl Account) -> Result<()> {
    println!("\n📝 Simple Entry Function Pattern:");
    println!("   Function: set_greeting(new_greeting: String)");

    println!("   Code Pattern:");
    println!("   ```rust");
    println!("   use aptos_sdk::types::{{EntryFunction, ModuleId}};");
    println!("   ");
    println!("   let payload = TransactionPayload::EntryFunction(EntryFunction::new(");
    println!("       ModuleId::new(");
    println!(
        "           AccountAddress::from_hex(\"{}\")?,",
        contract_address
    );
    println!("           \"hello_blockchain\".parse()?,");
    println!("       ),");
    println!("       \"set_greeting\".parse()?,");
    println!("       vec![], // type arguments");
    println!("       vec![");
    println!("           bcs::to_bytes(\"Hello from SDK!\")?,");
    println!("       ],");
    println!("   ));");
    println!("   ```");

    println!("   👤 Sender: {}", user.address());
    println!("   💰 Gas Required: Yes");
    println!("   🔐 Signature Required: Yes");

    Ok(())
}

async fn demo_multi_arg_entry_function(contract_address: &str, user: &impl Account) -> Result<()> {
    println!("\n📝 Multi-Argument Entry Function:");
    println!("   Function: post_message(contract_owner: address, message: String)");

    println!("   Code Pattern:");
    println!("   ```rust");
    println!("   let payload = TransactionPayload::EntryFunction(EntryFunction::new(");
    println!("       ModuleId::new(");
    println!(
        "           AccountAddress::from_hex(\"{}\")?,",
        contract_address
    );
    println!("           \"hello_blockchain\".parse()?,");
    println!("       ),");
    println!("       \"post_message\".parse()?,");
    println!("       vec![], // type arguments");
    println!("       vec![");
    println!(
        "           bcs::to_bytes(&AccountAddress::from_hex(\"{}\")?)?,",
        contract_address
    );
    println!("           bcs::to_bytes(\"My message from the SDK!\")?,");
    println!("       ],");
    println!("   ));");
    println!("   ```");

    println!("   👤 Sender: {}", user.address());
    println!("   📩 Message: \"My message from the SDK!\"");

    Ok(())
}

async fn demo_batch_entry_function(contract_address: &str, user: &impl Account) -> Result<()> {
    println!("\n📝 Batch Entry Function:");
    println!("   Function: post_messages_batch(contract_owner: address, messages: vector<String>)");

    println!("   Code Pattern:");
    println!("   ```rust");
    println!("   let messages = vec![");
    println!("       \"First batch message\".to_string(),");
    println!("       \"Second batch message\".to_string(),");
    println!("       \"Third batch message\".to_string(),");
    println!("   ];");
    println!("   ");
    println!("   let payload = TransactionPayload::EntryFunction(EntryFunction::new(");
    println!("       ModuleId::new(");
    println!(
        "           AccountAddress::from_hex(\"{}\")?,",
        contract_address
    );
    println!("           \"hello_blockchain\".parse()?,");
    println!("       ),");
    println!("       \"post_messages_batch\".parse()?,");
    println!("       vec![], // type arguments");
    println!("       vec![");
    println!(
        "           bcs::to_bytes(&AccountAddress::from_hex(\"{}\")?)?,",
        contract_address
    );
    println!("           bcs::to_bytes(&messages)?,");
    println!("       ],");
    println!("   ));");
    println!("   ```");

    println!("   👤 Sender: {}", user.address());
    println!("   📦 Batch Size: 3 messages");

    Ok(())
}

fn demo_transaction_lifecycle() -> Result<()> {
    println!("\n💳 Transaction Lifecycle:");
    println!("-------------------------");

    println!("📋 Complete Transaction Flow:");
    println!("   1️⃣  Create Transaction Payload");
    println!("      • EntryFunction with module, function, args");
    println!("      • Script with Move bytecode");
    println!("      • ModuleBundle for contract deployment");
    println!();

    println!("   2️⃣  Create User Transaction");
    println!("      • Set sender address");
    println!("      • Set sequence number (from account state)");
    println!("      • Set gas unit price and max gas amount");
    println!("      • Set expiration timestamp");
    println!("      • Add transaction payload");
    println!();

    println!("   3️⃣  Sign Transaction");
    println!("      • Create signing message from transaction");
    println!("      • Sign with account private key");
    println!("      • Create SignedTransaction with signature");
    println!();

    println!("   4️⃣  Submit to Network");
    println!("      • Submit SignedTransaction to REST API");
    println!("      • Receive transaction hash");
    println!("      • Transaction enters mempool");
    println!();

    println!("   5️⃣  Wait for Execution");
    println!("      • Poll transaction status by hash");
    println!("      • Transaction gets included in block");
    println!("      • Transaction executes (success/failure)");
    println!("      • Events are emitted");
    println!();

    println!("   Example Polling Code:");
    println!("   ```rust");
    println!("   let txn_hash = client.submit_transaction(&signed_txn).await?;");
    println!("   ");
    println!("   loop {{");
    println!("       let status = client.get_transaction_by_hash(&txn_hash).await?;");
    println!("       match status.success {{");
    println!("           Some(true) => {{");
    println!("               println!(\"Transaction successful!\");");
    println!("               break;");
    println!("           }}");
    println!("           Some(false) => return Err(anyhow!(\"Transaction failed\")),");
    println!("           None => {{");
    println!("               tokio::time::sleep(Duration::from_millis(500)).await;");
    println!("               continue;");
    println!("           }}");
    println!("       }}");
    println!("   }}");
    println!("   ```");

    Ok(())
}

async fn demo_error_handling_patterns() -> Result<()> {
    println!("\n❌ Error Handling Patterns:");
    println!("---------------------------");

    println!("📋 Common Error Types:");
    println!("   🌐 Network Errors");
    println!("      • Connection timeouts");
    println!("      • DNS resolution failures");
    println!("      • HTTP status errors (4xx, 5xx)");
    println!("      • Solution: Retry with exponential backoff");
    println!();

    println!("   ⛽ Gas Errors");
    println!("      • Insufficient gas limit");
    println!("      • Gas price too low");
    println!("      • Out of gas during execution");
    println!("      • Solution: Estimate gas and increase limits");
    println!();

    println!("   🔐 Account Errors");
    println!("      • Invalid sequence number");
    println!("      • Insufficient balance");
    println!("      • Authentication failures");
    println!("      • Solution: Refresh account state and retry");
    println!();

    println!("   📜 Contract Errors");
    println!("      • Function not found");
    println!("      • Type mismatch in arguments");
    println!("      • Move execution failures (assert! conditions)");
    println!("      • Solution: Validate inputs and handle Move errors");
    println!();

    println!("   Example Error Handling:");
    println!("   ```rust");
    println!("   match client.submit_transaction(&txn).await {{");
    println!("       Ok(hash) => println!(\"Transaction submitted: {{}}\", hash),");
    println!("       Err(e) => {{");
    println!("           if e.to_string().contains(\"sequence_number\") {{");
    println!("               // Refresh account and retry");
    println!("               let account = client.get_account(sender).await?;");
    println!("               // Update sequence number and retry");
    println!("           }} else if e.to_string().contains(\"insufficient_gas\") {{");
    println!("               // Increase gas limit and retry");
    println!("               txn.gas_unit_price *= 2;");
    println!("           }} else {{");
    println!("               return Err(e);");
    println!("           }}");
    println!("       }}");
    println!("   }}");
    println!("   ```");

    Ok(())
}

// Example helper functions that demonstrate SDK integration patterns

#[allow(dead_code)]
struct ViewRequest {
    function: String,
    type_arguments: Vec<String>,
    arguments: Vec<String>,
}

#[allow(dead_code)]
async fn example_real_view_call() -> Result<()> {
    // This is how a real view call would be structured
    println!("📋 Real View Call Implementation:");
    println!("   ```rust");
    println!("   use aptos_rest_client::{{Client, Response}};");
    println!("   ");
    println!("   let client = Client::new(url);");
    println!("   let request = ViewRequest {{");
    println!("       function: \"0x123::module::function\".to_string(),");
    println!("       type_arguments: vec![],");
    println!("       arguments: vec![\"arg1\".to_string()],");
    println!("   }};");
    println!("   ");
    println!("   let response = client");
    println!("       .view(&request, None)");
    println!("       .await?;");
    println!("   ```");

    Ok(())
}

#[allow(dead_code)]
async fn example_real_transaction_submission() -> Result<()> {
    // This is how a real transaction submission would work
    println!("📋 Real Transaction Submission:");
    println!("   ```rust");
    println!("   use aptos_sdk::{{");
    println!("       crypto::{{ed25519::Ed25519PrivateKey, PrivateKey}},");
    println!("       types::{{LocalAccount, ChainId}},");
    println!("       rest_client::Client,");
    println!("   }};");
    println!("   ");
    println!("   let private_key = Ed25519PrivateKey::from_encoded_string(&key_string)?;");
    println!("   let account = LocalAccount::new(address, private_key, 0);");
    println!("   let client = Client::new(url);");
    println!("   ");
    println!("   let txn = account");
    println!("       .sign_with_transaction_builder(");
    println!("           client.transaction_builder(ChainId::new(2)).await?");
    println!("       )");
    println!("       .entry_function(payload)");
    println!("       .build();");
    println!("   ");
    println!("   let response = client.submit(&txn).await?;");
    println!("   client.wait_for_transaction(&response).await?;");
    println!("   ```");

    Ok(())
}
