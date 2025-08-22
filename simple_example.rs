use aptos_rust_sdk::account::{AccountManager, Account};
use aptos_rust_sdk::client::builder::AptosClientBuilder;
use aptos_rust_sdk::client::config::AptosNetwork;
use aptos_rust_sdk_types::api_types::address::AccountAddress;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("🚀 Aptos Rust SDK Simple Example");
    println!("=================================");

    // Create an account manager
    let account_manager = AccountManager::new();
    
    // Generate a new account
    let account = account_manager.generate_account()?;
    println!("✅ Generated new account: {}", account.address());
    
    // Get the public key
    let public_key = account.public_key()?;
    println!("🔑 Public key: {}", hex::encode(public_key.to_bytes()));
    
    // Create a client
    let client = AptosClientBuilder::new(AptosNetwork::testnet()).build();
    
    // Get chain information
    match client.get_state().await {
        Ok(state) => {
            println!("🌐 Connected to Aptos testnet");
            println!("   Chain ID: {}", state.chain_id);
            println!("   Ledger Version: {}", state.ledger_version);
            println!("   Timestamp: {}", state.timestamp_usecs);
        }
        Err(e) => {
            println!("❌ Failed to connect to testnet: {}", e);
        }
    }
    
    // Test message signing
    let test_message = b"Hello, Aptos!";
    match account.sign_message(test_message) {
        Ok(signature) => {
            println!("✍️  Signed message successfully");
            println!("   Signature: {}", hex::encode(&signature));
            
            // Verify the signature
            match account.verify_signature(test_message, &signature) {
                Ok(is_valid) => {
                    if is_valid {
                        println!("✅ Signature verification successful");
                    } else {
                        println!("❌ Signature verification failed");
                    }
                }
                Err(e) => {
                    println!("❌ Signature verification error: {}", e);
                }
            }
        }
        Err(e) => {
            println!("❌ Failed to sign message: {}", e);
        }
    }
    
    println!("\n🎉 Example completed successfully!");
    Ok(())
}
