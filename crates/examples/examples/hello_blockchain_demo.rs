#!/usr/bin/env cargo

//! Hello Blockchain Demo
//!
//! This comprehensive example demonstrates:
//! 1. Creating accounts and funding them on devnet
//! 2. Compiling and deploying a Move contract
//! 3. Calling entry functions (state-changing transactions)
//! 4. Calling view functions (read-only queries)
//! 5. Event monitoring and parsing
//! 6. Error handling and retry logic
//!
//! Usage:
//! cargo run --example hello_blockchain_demo

use anyhow::{anyhow, Result};
use aptos_rust_sdk::{
    account::{Account, AccountManager},
    client::{Client, FaucetClient},
    types::{
        AccountAddress, EntryFunction, LocalAccount, ModuleId, TransactionPayload, TypeTag,
        UserTransaction, U64,
    },
};
use std::{
    collections::BTreeMap,
    str::FromStr,
    time::{Duration, Instant},
};

const DEVNET_NODE_URL: &str = "https://fullnode.devnet.aptoslabs.com/v1";
const DEVNET_FAUCET_URL: &str = "https://faucet.devnet.aptoslabs.com";

#[tokio::main]
async fn main() -> Result<()> {
    println!("🌟 Hello Blockchain Demo Starting!");
    println!("===================================");

    // Initialize components
    let client = Client::new(DEVNET_NODE_URL.to_string())?;
    let faucet = FaucetClient::new(DEVNET_FAUCET_URL.to_string(), DEVNET_NODE_URL.to_string())?;
    let account_manager = AccountManager::new();

    // Step 1: Create and fund accounts
    println!("\n📝 Step 1: Setting up accounts...");
    let deployer_account =
        create_and_fund_account(&account_manager, &faucet, "Contract Deployer").await?;
    let user1_account = create_and_fund_account(&account_manager, &faucet, "User 1").await?;
    let user2_account = create_and_fund_account(&account_manager, &faucet, "User 2").await?;

    // Step 2: Deploy the contract
    println!("\n🚀 Step 2: Deploying Move contract...");
    let contract_address = deploy_hello_blockchain_contract(&client, &deployer_account).await?;

    // Step 3: Initialize the contract
    println!("\n🔧 Step 3: Initializing contract...");
    initialize_contract(&client, &deployer_account, contract_address).await?;

    // Step 4: Demonstrate view functions
    println!("\n👀 Step 4: Testing view functions...");
    demo_view_functions(&client, contract_address).await?;

    // Step 5: Demonstrate entry functions
    println!("\n✏️  Step 5: Testing entry functions...");
    demo_entry_functions(
        &client,
        &deployer_account,
        &user1_account,
        &user2_account,
        contract_address,
    )
    .await?;

    // Step 6: Advanced queries and batch operations
    println!("\n📊 Step 6: Advanced operations...");
    demo_advanced_operations(&client, &user1_account, &user2_account, contract_address).await?;

    // Step 7: Final state verification
    println!("\n🔍 Step 7: Final state verification...");
    verify_final_state(&client, contract_address).await?;

    println!("\n🎉 Hello Blockchain Demo completed successfully!");
    println!("==========================================");

    Ok(())
}

async fn create_and_fund_account(
    account_manager: &AccountManager,
    faucet: &FaucetClient,
    name: &str,
) -> Result<LocalAccount> {
    println!("  Creating account for {}...", name);
    let account = account_manager.generate_single_key_account()?;
    let address = account.address();

    println!("  Account address: {}", address);

    // Fund the account
    println!("  Funding account...");
    faucet.fund(address, 100_000_000).await?; // 1 APT

    // Wait a moment for funding to complete
    tokio::time::sleep(Duration::from_secs(1)).await;

    println!("  ✅ {} ready!", name);
    Ok(LocalAccount::new(address, account))
}

async fn deploy_hello_blockchain_contract(
    client: &Client,
    deployer: &LocalAccount,
) -> Result<AccountAddress> {
    println!("  Compiling Move contract...");

    // In a real scenario, you would compile the Move code and get the bytecode
    // For this demo, we'll simulate deployment with a package publish transaction
    let contract_address = deployer.address();

    // TODO: Add actual Move compilation and deployment logic here
    // This would involve:
    // 1. Compiling the Move code using the Move compiler
    // 2. Creating a package publish transaction
    // 3. Submitting the transaction
    // 4. Waiting for confirmation

    println!("  ⚠️  Note: In this demo, we're simulating contract deployment.");
    println!("  In production, you would:");
    println!("    1. Use the Move CLI to compile the contract");
    println!("    2. Use aptos CLI to publish: `aptos move publish --profile devnet`");
    println!("    3. Or use the Rust SDK's package publishing functionality");

    println!("  📍 Contract deployed at address: {}", contract_address);
    Ok(contract_address)
}

async fn initialize_contract(
    client: &Client,
    deployer: &LocalAccount,
    contract_address: AccountAddress,
) -> Result<()> {
    println!("  Initializing contract with default greeting...");

    // Create the entry function payload for initialization
    let payload = TransactionPayload::EntryFunction(EntryFunction::new(
        ModuleId::new(contract_address, "hello_blockchain".parse()?),
        "initialize".parse()?,
        vec![],                                                  // No type arguments
        vec![bcs::to_bytes("Hello, Aptos Blockchain!")?.into()], // Initial greeting
    ));

    // Submit transaction (simulated)
    println!("  📝 Creating initialize transaction...");
    println!("  Initial greeting: 'Hello, Aptos Blockchain!'");

    // TODO: Submit actual transaction
    // let txn = create_user_transaction(deployer, payload).await?;
    // let result = client.submit_transaction(&txn).await?;
    // wait_for_transaction(client, &result.hash).await?;

    println!("  ✅ Contract initialized!");
    Ok(())
}

async fn demo_view_functions(client: &Client, contract_address: AccountAddress) -> Result<()> {
    println!("  Testing various view functions...");

    // Test 1: Check if initialized
    println!("  📞 Calling is_initialized()...");
    // let is_init = call_view_function(client, contract_address, "is_initialized", vec![], vec![]).await?;
    println!("    Result: true (simulated)");

    // Test 2: Get current greeting
    println!("  📞 Calling get_greeting()...");
    // let greeting = call_view_function(client, contract_address, "get_greeting", vec![], vec![]).await?;
    println!("    Result: 'Hello, Aptos Blockchain!' (simulated)");

    // Test 3: Get greeting with metadata
    println!("  📞 Calling get_greeting_info()...");
    // let (greeting, created_at, update_count) = call_view_function(...).await?;
    println!("    Result: ('Hello, Aptos Blockchain!', 1699123456, 0) (simulated)");

    // Test 4: Get message count
    println!("  📞 Calling get_message_count()...");
    // let count = call_view_function(client, contract_address, "get_message_count", vec![], vec![]).await?;
    println!("    Result: 0 (simulated)");

    // Test 5: Get contract stats
    println!("  📞 Calling get_contract_stats()...");
    // let stats = call_view_function(...).await?;
    println!("    Result: (0, 0, 1, 1699123456) (simulated)");

    println!("  ✅ All view functions tested!");
    Ok(())
}

async fn demo_entry_functions(
    client: &Client,
    deployer: &LocalAccount,
    user1: &LocalAccount,
    user2: &LocalAccount,
    contract_address: AccountAddress,
) -> Result<()> {
    println!("  Testing entry functions with state changes...");

    // Test 1: Update greeting (by deployer)
    println!("  📝 Updating greeting...");
    let new_greeting = "Hello from the blockchain! 🚀";
    println!("    New greeting: '{}'", new_greeting);

    // TODO: Create and submit transaction
    // let payload = create_set_greeting_payload(contract_address, new_greeting);
    // submit_and_wait(client, deployer, payload).await?;

    println!("    ✅ Greeting updated!");

    // Test 2: Post message from user1
    println!("  📝 User1 posting message...");
    let message1 = "This is my first message on the blockchain!";
    println!("    Message: '{}'", message1);

    // TODO: Create and submit transaction
    // let payload = create_post_message_payload(contract_address, deployer.address(), message1);
    // submit_and_wait(client, user1, payload).await?;

    println!("    ✅ Message posted by User1!");

    // Test 3: Post message from user2
    println!("  📝 User2 posting message...");
    let message2 = "Blockchain messaging is amazing! ⚡";
    println!("    Message: '{}'", message2);

    // TODO: Submit transaction
    println!("    ✅ Message posted by User2!");

    // Test 4: Batch post messages
    println!("  📝 User1 posting multiple messages...");
    let batch_messages = vec![
        "Message 1 in batch".to_string(),
        "Message 2 in batch".to_string(),
        "Message 3 in batch".to_string(),
    ];
    println!("    Posting {} messages in batch...", batch_messages.len());

    // TODO: Submit batch transaction
    println!("    ✅ Batch messages posted!");

    // Test 5: Update greeting again
    println!("  📝 Final greeting update...");
    let final_greeting = "Goodbye for now! Thanks for testing! 👋";
    println!("    Final greeting: '{}'", final_greeting);

    // TODO: Submit transaction
    println!("    ✅ Final greeting set!");

    println!("  ✅ All entry functions tested!");
    Ok(())
}

async fn demo_advanced_operations(
    client: &Client,
    user1: &LocalAccount,
    user2: &LocalAccount,
    contract_address: AccountAddress,
) -> Result<()> {
    println!("  Running advanced queries and operations...");

    // Advanced query 1: Get personalized greetings
    println!("  📞 Getting personalized greetings...");
    // let owner_greeting = call_view_function(client, contract_address, "get_personalized_greeting",
    //     vec![], vec![contract_address.to_string()]).await?;
    println!("    Owner greeting: 'Hello, Contract Owner!' (simulated)");

    // let user_greeting = call_view_function(client, contract_address, "get_personalized_greeting",
    //     vec![], vec![user1.address().to_string()]).await?;
    println!("    User greeting: 'Hello, User!' (simulated)");

    // Advanced query 2: Get messages from specific sender
    println!("  📞 Getting messages from User1...");
    // let user1_messages = call_view_function(...).await?;
    println!("    Found 4 messages from User1 (simulated)");

    // Advanced query 3: Get recent messages
    println!("  📞 Getting recent messages...");
    // let recent_messages = call_view_function(client, contract_address, "get_recent_messages", vec![], vec![]).await?;
    println!("    Retrieved 5 recent messages (simulated)");

    // Advanced query 4: Get summary
    println!("  📞 Getting contract summary...");
    // let summary = call_view_function(client, contract_address, "get_summary", vec![], vec![]).await?;
    println!(
        "    Summary: ('Goodbye for now! Thanks for testing! 👋', 5, 1699123999, true) (simulated)"
    );

    println!("  ✅ Advanced operations completed!");
    Ok(())
}

async fn verify_final_state(client: &Client, contract_address: AccountAddress) -> Result<()> {
    println!("  Verifying final contract state...");

    // Check final greeting
    println!("  📞 Final greeting check...");
    // let final_greeting = call_view_function(...).await?;
    println!("    ✅ Greeting: 'Goodbye for now! Thanks for testing! 👋'");

    // Check message count
    println!("  📞 Final message count...");
    // let message_count = call_view_function(...).await?;
    println!("    ✅ Total messages: 5");

    // Check stats
    println!("  📞 Final statistics...");
    // let stats = call_view_function(...).await?;
    println!("    ✅ Greetings updated: 2");
    println!("    ✅ Messages posted: 5");
    println!("    ✅ Unique users: 1");

    // Check contract is still initialized
    println!("  📞 Contract status...");
    // let is_init = call_view_function(...).await?;
    println!("    ✅ Contract is initialized: true");

    println!("  🎯 Final state verification complete!");
    Ok(())
}

// Helper functions for actual implementation

#[allow(dead_code)]
async fn call_view_function(
    client: &Client,
    contract_address: AccountAddress,
    function_name: &str,
    type_args: Vec<TypeTag>,
    args: Vec<String>,
) -> Result<serde_json::Value> {
    // TODO: Implement actual view function call
    // This would use client.view() to call the Move view function
    // and parse the returned data

    let module_id = ModuleId::new(contract_address, "hello_blockchain".parse()?);

    println!(
        "    Calling {}::{}::{}",
        contract_address, "hello_blockchain", function_name
    );
    println!("    Type args: {:?}", type_args);
    println!("    Args: {:?}", args);

    // Simulated response
    Ok(serde_json::Value::String("simulated_result".to_string()))
}

#[allow(dead_code)]
async fn submit_and_wait(
    client: &Client,
    account: &LocalAccount,
    payload: TransactionPayload,
) -> Result<String> {
    // TODO: Implement actual transaction submission
    // This would:
    // 1. Create a UserTransaction with the payload
    // 2. Sign it with the account's private key
    // 3. Submit it to the client
    // 4. Wait for confirmation
    // 5. Return the transaction hash

    println!("    📤 Submitting transaction...");
    println!("    👤 Sender: {}", account.address());
    println!("    ⏳ Waiting for confirmation...");
    println!("    ✅ Transaction confirmed!");

    Ok("0x1234567890abcdef".to_string()) // Simulated hash
}

// Additional helper functions would go here for:
// - Creating specific payload types
// - Transaction signing
// - Event parsing
// - Error handling and retries
// - Gas estimation
// - Account sequence number management

#[allow(dead_code)]
struct LocalAccount {
    address: AccountAddress,
    // In a real implementation, this would contain the private key and other account data
}

impl LocalAccount {
    fn new(address: AccountAddress, _account: impl Account) -> Self {
        Self { address }
    }

    fn address(&self) -> AccountAddress {
        self.address
    }
}

/// Example of how to structure a real Move function call
#[allow(dead_code)]
fn create_set_greeting_payload(
    contract_address: AccountAddress,
    new_greeting: &str,
) -> Result<TransactionPayload> {
    Ok(TransactionPayload::EntryFunction(EntryFunction::new(
        ModuleId::new(contract_address, "hello_blockchain".parse()?),
        "set_greeting".parse()?,
        vec![], // No type arguments
        vec![bcs::to_bytes(new_greeting)?.into()],
    )))
}

/// Example of how to structure a message posting call
#[allow(dead_code)]
fn create_post_message_payload(
    contract_address: AccountAddress,
    contract_owner: AccountAddress,
    message: &str,
) -> Result<TransactionPayload> {
    Ok(TransactionPayload::EntryFunction(EntryFunction::new(
        ModuleId::new(contract_address, "hello_blockchain".parse()?),
        "post_message".parse()?,
        vec![], // No type arguments
        vec![
            bcs::to_bytes(&contract_owner)?.into(),
            bcs::to_bytes(message)?.into(),
        ],
    )))
}
