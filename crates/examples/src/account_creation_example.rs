//! Account Creation Example
//!
//! This example demonstrates comprehensive account creation and management using the
//! enhanced Aptos Rust SDK. It covers secure key generation, account validation,
//! error handling, and recovery strategies for building robust blockchain applications.
//!
//! # Features Demonstrated
//!
//! - **Secure Account Generation**: Using cryptographically secure random number generation
//! - **Private Key Import**: Creating accounts from existing hex-encoded private keys
//! - **Comprehensive Validation**: Input validation for keys, addresses, and parameters
//! - **Error Handling**: Detailed error analysis with recovery suggestions
//! - **Account Operations**: Signing, verification, and address derivation
//! - **Best Practices**: Security patterns and error recovery mechanisms
//!
//! # Security Considerations
//!
//! - All private keys are validated for entropy and security
//! - Cryptographically secure random number generation is used
//! - Input validation prevents common security issues
//! - Error messages provide actionable recovery information
//!
//! # Usage
//!
//! Run this example with:
//! ```bash
//! cargo run --example account_creation
//! ```
//!
//! This will demonstrate all account creation patterns with detailed output
//! showing the process and results of each operation.

use anyhow::Result;
use aptos_rust_sdk::{
    account::{Account, AccountError, AccountManager, AccountResult},
    error_recovery::{AccountRecovery, ErrorRecovery, RetryConfig},
    validation::{AddressValidator, KeyValidator},
};

#[tokio::main]
async fn main() -> Result<()> {
    println!("🚀 Aptos Account Creation Example");
    println!("=================================\n");

    // Initialize account manager
    let account_manager = AccountManager::new();

    // Example 1: Create a new random account
    example_create_random_account(&account_manager).await?;

    // Example 2: Create account from existing private key
    example_create_from_private_key(&account_manager).await?;

    // Example 3: Account validation examples
    example_account_validation().await?;

    // Example 4: Error handling and recovery
    example_error_handling_and_recovery(&account_manager).await?;

    // Example 5: Multiple account creation with validation
    example_multiple_account_creation(&account_manager).await?;

    println!("\n✅ All account creation examples completed successfully!");
    Ok(())
}

/// Example 1: Create a new random account with Ed25519 key
///
/// Demonstrates the creation of a new account with a randomly generated Ed25519 private key.
/// This is the most common way to create new accounts, using cryptographically secure
/// random number generation to ensure private key security.
///
/// # Security Features
///
/// - Uses `OsRng` for cryptographically secure random number generation
/// - Validates the generated private key for security compliance
/// - Demonstrates signature creation and verification
/// - Shows deterministic address derivation from keys
///
/// # Operations Performed
///
/// 1. Generate a new random Ed25519 private key
/// 2. Create account from the generated key
/// 3. Display account address and authentication key
/// 4. Test message signing capability
/// 5. Verify signature validity
///
/// # Arguments
///
/// * `manager` - The AccountManager instance to use for account creation
///
/// # Returns
///
/// Returns `Ok(())` on success, or an `AccountError` if any operation fails.
async fn example_create_random_account(manager: &AccountManager) -> AccountResult<()> {
    println!("📝 Example 1: Creating a new random account");
    println!("-------------------------------------------");

    // Create a new random account
    let account = manager.generate_single_key_account()?;

    // Display account information
    let address = account.address();
    let auth_key = account.auth_key();

    println!("✅ Successfully created random account:");
    println!("   Address: {}", hex::encode(address.to_vec()));
    println!("   Auth Key: {}", hex::encode(auth_key.to_vec()));

    // Test signing capability
    let test_message = b"Hello, Aptos!";
    let signature = account.sign_message(test_message)?;
    println!("   Signature length: {} bytes", signature.len());

    // Test signature verification
    let is_valid = account.verify_signature(test_message, &signature)?;
    println!("   Signature valid: {}", is_valid);

    println!();
    Ok(())
}

/// Example 2: Create account from existing private key
async fn example_create_from_private_key(manager: &AccountManager) -> AccountResult<()> {
    println!("🔑 Example 2: Creating account from private key");
    println!("----------------------------------------------");

    // Use a test private key (32 bytes for Ed25519)
    let test_private_key = "a11ce8b6a4d9c8e2d45e8d1234567890abcdef1234567890abcdef1234567890";

    println!("   Using private key: {}...", &test_private_key[..16]);

    // Create account from hex string
    match manager.single_key_account_from_hex(test_private_key) {
        Ok(account) => {
            let address = account.address();
            let auth_key = account.auth_key();

            println!("✅ Successfully created account from private key:");
            println!("   Address: {}", hex::encode(address.to_vec()));
            println!("   Auth Key: {}", hex::encode(auth_key.to_vec()));

            // Test deterministic address generation
            let account2 = manager.single_key_account_from_hex(test_private_key)?;
            let address2 = account2.address();

            if address.to_vec() == address2.to_vec() {
                println!("✅ Deterministic address generation confirmed");
            } else {
                println!("❌ Address generation is not deterministic");
            }
        }
        Err(e) => {
            println!("❌ Failed to create account: {}", e);
            return Err(e);
        }
    }

    println!();
    Ok(())
}

/// Example 3: Account validation examples
async fn example_account_validation() -> Result<()> {
    println!("🔍 Example 3: Account validation examples");
    println!("---------------------------------------");

    // Test address validation
    let valid_addresses = vec![
        "0x1",
        "0x123",
        "0xabcdef1234567890",
        "0x0000000000000000000000000000000000000000000000000000000000000001",
    ];

    let invalid_addresses = vec!["", "123", "0xgg", "not_an_address"];

    println!("   Testing valid addresses:");
    for addr in &valid_addresses {
        let result = AddressValidator::validate_address_string(addr);
        println!(
            "   {} -> {}",
            addr,
            if result.is_valid {
                "✅ Valid"
            } else {
                "❌ Invalid"
            }
        );
        if !result.warnings.is_empty() {
            for warning in &result.warnings {
                println!("      ⚠️  {}", warning);
            }
        }
    }

    println!("\n   Testing invalid addresses:");
    for addr in &invalid_addresses {
        let result = AddressValidator::validate_address_string(addr);
        println!(
            "   {} -> {}",
            addr,
            if result.is_valid {
                "✅ Valid"
            } else {
                "❌ Invalid"
            }
        );
        if !result.errors.is_empty() {
            for error in &result.errors {
                println!("      ❌ {}", error);
            }
        }
    }

    // Test key validation
    println!("\n   Testing key validation:");

    // Valid Ed25519 private key (32 bytes)
    let valid_key = vec![1u8; 32];
    let key_result = KeyValidator::validate_ed25519_private_key(&valid_key);
    println!(
        "   32-byte key -> {}",
        if key_result.is_valid {
            "✅ Valid"
        } else {
            "❌ Invalid"
        }
    );

    // Invalid key (wrong size)
    let invalid_key = vec![1u8; 16];
    let key_result = KeyValidator::validate_ed25519_private_key(&invalid_key);
    println!(
        "   16-byte key -> {}",
        if key_result.is_valid {
            "✅ Valid"
        } else {
            "❌ Invalid"
        }
    );

    // Zero key (weak)
    let zero_key = vec![0u8; 32];
    let key_result = KeyValidator::validate_ed25519_private_key(&zero_key);
    println!(
        "   Zero key -> {}",
        if key_result.is_valid {
            "✅ Valid"
        } else {
            "❌ Invalid"
        }
    );
    for error in &key_result.errors {
        println!("      ❌ {}", error);
    }

    println!();
    Ok(())
}

/// Example 4: Error handling and recovery
async fn example_error_handling_and_recovery(manager: &AccountManager) -> Result<()> {
    println!("🛠️ Example 4: Error handling and recovery");
    println!("----------------------------------------");

    // Initialize error recovery system
    let mut recovery = AccountRecovery::new(RetryConfig::default());

    // Test with invalid private key
    println!("   Testing invalid private key handling:");
    let invalid_hex = "invalid_hex_string";

    match manager.single_key_account_from_hex(invalid_hex) {
        Ok(_) => {
            println!("   ❌ Should have failed with invalid hex");
        }
        Err(error) => {
            println!("   ✅ Correctly caught error: {}", error);

            // Check if recovery is possible
            if recovery.can_recover(&error) {
                println!("   🔄 Recovery possible");
                let suggestions = recovery.recovery_suggestions(&error);
                for suggestion in suggestions {
                    println!("      💡 {}", suggestion);
                }
            } else {
                println!("   ❌ No recovery possible for this error");
            }
        }
    }

    // Test with empty private key
    println!("\n   Testing empty private key handling:");
    match manager.single_key_account_from_hex("") {
        Ok(_) => {
            println!("   ❌ Should have failed with empty key");
        }
        Err(error) => {
            println!("   ✅ Correctly caught error: {}", error);

            // Get recovery suggestions
            let suggestions = recovery.recovery_suggestions(&error);
            if !suggestions.is_empty() {
                println!("   💡 Recovery suggestions:");
                for suggestion in suggestions {
                    println!("      - {}", suggestion);
                }
            }
        }
    }

    // Test successful recovery scenario
    println!("\n   Testing successful account creation after error:");
    let valid_key = "b7e2c8a5d4e9f1234567890abcdef1234567890abcdef1234567890abcdef12";
    match manager.single_key_account_from_hex(valid_key) {
        Ok(account) => {
            println!("   ✅ Successfully recovered and created account");
            println!("      Address: {}", hex::encode(account.address().to_vec()));
        }
        Err(error) => {
            println!("   ❌ Recovery failed: {}", error);
        }
    }

    println!();
    Ok(())
}

/// Example 5: Multiple account creation with validation
async fn example_multiple_account_creation(manager: &AccountManager) -> Result<()> {
    println!("👥 Example 5: Multiple account creation and validation");
    println!("----------------------------------------------------");

    let mut accounts = Vec::new();
    let mut addresses = Vec::new();

    // Create multiple accounts
    println!("   Creating 5 random accounts:");
    for i in 1..=5 {
        match manager.generate_single_key_account() {
            Ok(account) => {
                let address = account.address();
                let address_hex = format!("0x{}", hex::encode(address.to_vec()));

                println!("   Account {}: {}", i, &address_hex[..18]);
                accounts.push(account);
                addresses.push(address_hex);
            }
            Err(error) => {
                println!("   ❌ Failed to create account {}: {}", i, error);
                return Err(error.into());
            }
        }
    }

    // Validate address uniqueness
    println!("\n   Validating address uniqueness:");
    let validation_result = AddressValidator::validate_unique_addresses(&addresses);

    if validation_result.is_valid {
        println!("   ✅ All addresses are unique");
    } else {
        println!("   ❌ Address validation failed:");
        for error in &validation_result.errors {
            println!("      {}", error);
        }
    }

    // Test cross-account signature verification
    println!("\n   Testing cross-account signature verification:");
    if accounts.len() >= 2 {
        let message = b"Cross-account test message";

        // Sign with first account
        let signature = accounts[0].sign_message(message)?;

        // Try to verify with second account (should fail)
        match accounts[1].verify_signature(message, &signature) {
            Ok(is_valid) => {
                if is_valid {
                    println!("   ❌ Signature incorrectly validated with wrong account");
                } else {
                    println!("   ✅ Signature correctly rejected by different account");
                }
            }
            Err(error) => {
                println!("   ✅ Signature verification properly failed: {}", error);
            }
        }

        // Verify with correct account (should succeed)
        match accounts[0].verify_signature(message, &signature) {
            Ok(is_valid) => {
                if is_valid {
                    println!("   ✅ Signature correctly validated with original account");
                } else {
                    println!("   ❌ Signature incorrectly rejected by original account");
                }
            }
            Err(error) => {
                println!(
                    "   ❌ Signature verification failed unexpectedly: {}",
                    error
                );
            }
        }
    }

    println!();
    Ok(())
}

/// Utility function to demonstrate error propagation
fn demonstrate_error_propagation() -> AccountResult<()> {
    // This function shows how errors propagate through the call stack
    let manager = AccountManager::new();

    // This will fail and the error will propagate up
    let _account = manager.single_key_account_from_hex("")?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_account_creation_example() {
        let manager = AccountManager::new();

        // Test that we can create an account
        let result = example_create_random_account(&manager).await;
        assert!(result.is_ok(), "Random account creation should succeed");

        // Test private key account creation
        let result = example_create_from_private_key(&manager).await;
        assert!(
            result.is_ok(),
            "Private key account creation should succeed"
        );
    }

    #[tokio::test]
    async fn test_validation_examples() {
        let result = example_account_validation().await;
        assert!(
            result.is_ok(),
            "Validation examples should complete successfully"
        );
    }

    #[tokio::test]
    async fn test_error_propagation() {
        let result = demonstrate_error_propagation();
        assert!(result.is_err(), "Empty key should cause error propagation");

        // Verify the error type
        match result {
            Err(AccountError::PrivateKey(_)) => {
                // Expected error type
            }
            _ => panic!("Expected PrivateKeyError"),
        }
    }

    #[tokio::test]
    async fn test_multiple_account_creation() {
        let manager = AccountManager::new();
        let result = example_multiple_account_creation(&manager).await;
        assert!(result.is_ok(), "Multiple account creation should succeed");
    }
}
