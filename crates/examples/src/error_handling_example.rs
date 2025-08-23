//! Comprehensive Error Handling Example
//!
//! This example demonstrates the comprehensive error handling and recovery
//! capabilities of the Aptos Rust SDK, including domain-specific error types,
//! validation, recovery strategies, circuit breakers, and best practices for
//! building resilient blockchain applications.
//!
//! # Error Handling Features
//!
//! - **Domain-Specific Errors**: Detailed error types for accounts, transactions, and validation
//! - **Error Context**: Rich error context with operation details and debugging information
//! - **Recovery Strategies**: Automatic retry logic with exponential backoff and jitter
//! - **Circuit Breakers**: Fault tolerance patterns to prevent cascading failures
//! - **Validation Errors**: Comprehensive input validation with actionable error messages
//! - **Error Aggregation**: Collecting and reporting multiple related errors
//!
//! # Patterns Demonstrated
//!
//! ## Error Recovery
//! - Retry policies with configurable backoff strategies
//! - Circuit breaker implementation for preventing failure cascades
//! - Error classification and automatic recovery suggestions
//! - Graceful degradation when operations cannot be recovered
//!
//! ## Error Analysis
//! - Error categorization and prioritization
//! - Contextual error information for debugging
//! - Error correlation across multiple operations
//! - Performance impact measurement during error scenarios
//!
//! ## Best Practices
//! - Fail-fast validation to catch errors early
//! - Detailed error messages with recovery guidance
//! - Proper error propagation and context preservation
//! - Error monitoring and alerting patterns
//!
//! # Usage
//!
//! Run this example with:
//! ```bash
//! cargo run --example error_handling
//! ```
//!
//! The example will demonstrate various error scenarios and recovery strategies,
//! showing how to build robust applications that gracefully handle failures.

use anyhow::Result;
use aptos_rust_sdk::{
    account::{
        Account, AccountError, AccountManagementError, AccountManager, AccountResult,
        AuthenticationError, ErrorContext, PrivateKeyError, ValidationResult, WithContext,
    },
    error_recovery::{
        AccountRecovery, CircuitBreakerConfig, ErrorRecovery, RetryConfig, RetryExecutor,
        TransactionRecovery,
    },
    transaction::{
        BatchManagerBuilder, BatchTransactionManager, FluentTransactionBuilder, TransactionBuilder,
        TransactionBuilderError, TransactionError, TransactionErrorContext, TransactionResult,
        TransactionSubmissionError, TransactionValidationError, WithTransactionContext,
    },
    validation::{
        validate_transaction_completely, AddressValidator, KeyValidator, TransactionValidator,
    },
};
use std::str::FromStr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[tokio::main]
async fn main() -> Result<()> {
    println!("🚀 Comprehensive Error Handling Example");
    println!("=======================================\n");

    // Example 1: Account error handling and recovery
    example_account_error_handling().await?;

    // Example 2: Transaction error handling
    example_transaction_error_handling().await?;

    // Example 3: Validation error scenarios
    example_validation_errors().await?;

    // Example 4: Error recovery strategies
    example_error_recovery_strategies().await?;

    // Example 5: Circuit breaker and retry logic
    example_circuit_breaker_and_retry().await?;

    // Example 6: Error aggregation and reporting
    example_error_aggregation().await?;

    // Example 7: Best practices for error handling
    example_error_handling_best_practices().await?;

    println!("\n✅ All error handling examples completed successfully!");
    Ok(())
}

/// Example 1: Account error handling and recovery
async fn example_account_error_handling() -> Result<()> {
    println!("👤 Example 1: Account error handling and recovery");
    println!("------------------------------------------------");

    let account_manager = AccountManager::new();

    // Error Scenario 1: Invalid private key format
    println!("   🔑 Testing invalid private key scenarios:");

    let invalid_keys = vec![
        ("", "Empty key"),
        ("invalid_hex", "Invalid hex format"),
        ("0x123", "Too short key"),
        (&format!("0x{}", "ff".repeat(16)), "Wrong length key"),
        (&format!("0x{}", "00".repeat(32)), "All zeros key"),
    ];

    for (key, description) in invalid_keys {
        print!("      Testing {}: ", description);
        match account_manager.single_key_account_from_hex(key) {
            Ok(_) => println!("❌ Should have failed"),
            Err(error) => {
                println!("✅ Correctly failed");

                // Demonstrate error analysis
                match &error {
                    AccountError::PrivateKey(pk_error) => match pk_error {
                        PrivateKeyError::InvalidFormat { reason } => {
                            println!("         Error: Invalid format - {}", reason);
                        }
                        PrivateKeyError::DeserializationFailed { reason } => {
                            println!("         Error: Deserialization failed - {}", reason);
                        }
                        _ => println!("         Error: Other private key error"),
                    },
                    _ => println!("         Error: Unexpected error type"),
                }
            }
        }
    }

    // Error Scenario 2: Account creation with error context
    println!("\n   📋 Testing error context propagation:");

    let result = create_account_with_context(&account_manager, "").await;
    match result {
        Ok(_) => println!("      ❌ Should have failed"),
        Err(error) => {
            println!("      ✅ Error with context: {}", error);

            // In a real application, you could extract context information
            // from the error for debugging or logging
        }
    }

    // Recovery demonstration
    println!("\n   🔄 Testing error recovery:");

    let mut recovery = AccountRecovery::new(RetryConfig::default());
    let error = AccountError::PrivateKey(PrivateKeyError::GenerationFailed {
        reason: "Simulated entropy failure".to_string(),
    });

    if recovery.can_recover(&error) {
        println!("      ✅ Recovery possible for private key generation failure");
        let suggestions = recovery.recovery_suggestions(&error);
        for suggestion in suggestions {
            println!("         💡 {}", suggestion);
        }
    }

    println!();
    Ok(())
}

/// Helper function to demonstrate error context
async fn create_account_with_context(
    manager: &AccountManager,
    key: &str,
) -> AccountResult<Box<dyn Account>> {
    let context = ErrorContext::new("create_account_with_context")
        .with_info("input_key", key)
        .with_info("caller", "error_handling_example");

    let account = manager
        .single_key_account_from_hex(key)
        .with_context(context)?;

    Ok(Box::new(account))
}

/// Example 2: Transaction error handling
async fn example_transaction_error_handling() -> Result<()> {
    println!("💸 Example 2: Transaction error handling");
    println!("---------------------------------------");

    // Create test account for transaction building
    let account_manager = AccountManager::new();
    let sender_account = account_manager
        .generate_single_key_account()
        .map_err(|e| anyhow::anyhow!("Failed to create sender account: {}", e))?;

    let receiver_account = account_manager
        .generate_single_key_account()
        .map_err(|e| anyhow::anyhow!("Failed to create receiver account: {}", e))?;

    println!("   🏗️ Testing transaction builder errors:");

    // Error Scenario 1: Missing required fields
    let mut builder = TransactionBuilder::new();
    match builder.build() {
        Ok(_) => println!("      ❌ Should have failed with missing fields"),
        Err(error) => {
            println!("      ✅ Correctly failed: {}", error);

            match error {
                TransactionBuilderError::MissingField { field } => {
                    println!("         Missing field: {}", field);
                }
                _ => println!("         Unexpected error type"),
            }
        }
    }

    // Error Scenario 2: Invalid configuration
    let mut builder = TransactionBuilder::new();
    let result = builder
        .sender(sender_account.address())
        .sequence_number(0)
        .max_gas_amount(0) // Invalid: zero gas
        .gas_unit_price(100)
        .expiration_timestamp_secs(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                + 300,
        )
        .build();

    match result {
        Ok(_) => println!("      ❌ Should have failed with zero gas"),
        Err(error) => {
            println!("      ✅ Correctly caught invalid gas: {}", error);
        }
    }

    // Error Scenario 3: Transaction with context
    println!("\n   📋 Testing transaction error context:");

    let context = TransactionErrorContext::new("build_transfer_transaction")
        .with_sender(sender_account.address())
        .with_sequence_number(0)
        .with_info("transfer_type", "test_transfer");

    let mut builder = TransactionBuilder::new();
    let result = builder
        .sender(sender_account.address())
        .sequence_number(0)
        .max_gas_amount(2000)
        .gas_unit_price(50) // Too low, will trigger validation warning
        .build()
        .with_context(context);

    match result {
        Ok(_) => println!("      ✅ Transaction built (with warnings)"),
        Err(error) => {
            println!("      ❌ Transaction failed: {}", error);
        }
    }

    // Error Scenario 4: Simulated submission errors
    println!("\n   🌐 Testing transaction submission errors:");

    let submission_errors = vec![
        (
            "Insufficient balance",
            TransactionError::Submission(TransactionSubmissionError::InsufficientBalance {
                required: 1000000,
                available: 500000,
            }),
        ),
        (
            "Gas limit exceeded",
            TransactionError::Submission(TransactionSubmissionError::GasLimitExceeded {
                used: 2500,
                limit: 2000,
            }),
        ),
        (
            "Sequence number too old",
            TransactionError::Submission(TransactionSubmissionError::SequenceNumberTooOld {
                expected: 10,
                actual: 5,
            }),
        ),
        (
            "Transaction timeout",
            TransactionError::Submission(TransactionSubmissionError::Timeout {
                duration_ms: 30000,
            }),
        ),
    ];

    for (description, error) in submission_errors {
        println!("      Testing {}: {}", description, error);

        // Demonstrate error analysis
        let recovery = TransactionRecovery::new(RetryConfig::default());
        if recovery.can_recover(&error) {
            println!("         🔄 Recovery possible");
            let suggestions = recovery.recovery_suggestions(&error);
            for suggestion in &suggestions[..2] {
                // Show first 2 suggestions
                println!("            💡 {}", suggestion);
            }
        } else {
            println!("         ❌ No automatic recovery available");
        }
    }

    println!();
    Ok(())
}

/// Example 3: Validation error scenarios
async fn example_validation_errors() -> Result<()> {
    println!("🔍 Example 3: Validation error scenarios");
    println!("---------------------------------------");

    // Address validation errors
    println!("   🏠 Testing address validation:");

    let long_address = format!("0x{}", "1".repeat(70));
    let invalid_addresses = vec![
        ("", "Empty address"),
        ("not_hex", "Non-hex address"),
        ("0xgg", "Invalid hex characters"),
        (&long_address, "Too long address"),
    ];

    for (address, description) in invalid_addresses {
        let result = AddressValidator::validate_address_string(address);
        print!("      {}: ", description);

        if result.is_valid {
            println!("❌ Should have failed");
        } else {
            println!("✅ Correctly failed");
            for error in &result.errors {
                println!("         Error: {}", error);
            }
        }
    }

    // Key validation errors
    println!("\n   🔑 Testing key validation:");

    let invalid_keys = vec![
        (vec![], "Empty key"),
        (vec![0u8; 16], "Too short key"),
        (vec![0u8; 32], "All zeros key"),
        (vec![0xFFu8; 32], "All ones key"),
        (vec![1u8; 64], "Too long key"),
    ];

    for (key, description) in invalid_keys {
        let result = KeyValidator::validate_ed25519_private_key(&key);
        print!("      {}: ", description);

        if result.is_valid {
            println!("❌ Should have failed or warned");
        } else {
            println!("✅ Correctly failed");
            for error in &result.errors {
                println!("         Error: {}", error);
            }
        }
    }

    // Transaction validation errors
    println!("\n   💸 Testing transaction validation:");

    let validation_scenarios = vec![
        (
            "Low gas price",
            "0x1",
            0,
            50,
            2000,
            "0x1",
            "aptos_account",
            "transfer",
        ),
        (
            "Zero gas amount",
            "0x1",
            0,
            100,
            0,
            "0x1",
            "aptos_account",
            "transfer",
        ),
        (
            "Invalid module",
            "0x1",
            0,
            100,
            2000,
            "",
            "aptos_account",
            "transfer",
        ),
        (
            "Invalid function",
            "0x1",
            0,
            100,
            2000,
            "0x1",
            "aptos_account",
            "",
        ),
    ];

    for (description, sender, seq, gas_price, gas_amount, module, mod_name, func_name) in
        validation_scenarios
    {
        let current_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let result = validate_transaction_completely(
            sender,
            seq,
            gas_price,
            gas_amount,
            current_time + 300, // 5 minutes from now
            module,
            mod_name,
            func_name,
            &[], // type args
            &[], // args
        );

        print!("      {}: ", description);
        if result.is_valid {
            println!("⚠️ Passed (may have warnings)");
            for warning in &result.warnings {
                println!("         Warning: {}", warning);
            }
        } else {
            println!("✅ Correctly failed");
            for error in &result.errors[..2] {
                // Show first 2 errors
                println!("         Error: {}", error);
            }
        }
    }

    println!();
    Ok(())
}

/// Example 4: Error recovery strategies
async fn example_error_recovery_strategies() -> Result<()> {
    println!("🔄 Example 4: Error recovery strategies");
    println!("--------------------------------------");

    // Automatic retry with exponential backoff
    println!("   ⚡ Testing automatic retry strategies:");

    let retry_configs = vec![
        ("Conservative", RetryConfig::conservative()),
        ("Default", RetryConfig::default()),
        ("Aggressive", RetryConfig::aggressive()),
    ];

    for (name, config) in retry_configs {
        println!("      {} retry config:", name);
        println!("         Max attempts: {}", config.max_attempts);
        println!("         Initial delay: {:?}", config.initial_delay);
        println!("         Max delay: {:?}", config.max_delay);
        println!("         Backoff multiplier: {}", config.backoff_multiplier);
        println!("         Jitter: {}", config.jitter);

        // Calculate example delays
        print!("         Delay sequence: ");
        for attempt in 0..3 {
            let delay = config.calculate_delay(attempt);
            print!("{:?}", delay);
            if attempt < 2 {
                print!(", ");
            }
        }
        println!();
    }

    // Error-specific recovery strategies
    println!("\n   🎯 Testing error-specific recovery:");

    let account_recovery = AccountRecovery::new(RetryConfig::default());
    let transaction_recovery = TransactionRecovery::new(RetryConfig::default());

    // Account error recovery
    let account_errors = vec![
        AccountError::PrivateKey(PrivateKeyError::GenerationFailed {
            reason: "Entropy failure".to_string(),
        }),
        AccountError::Management(AccountManagementError::OperationTimeout {
            address: aptos_rust_sdk_types::api_types::address::AccountAddress::from_str("0x1")
                .unwrap(),
            operation: "account_creation".to_string(),
        }),
    ];

    for (i, error) in account_errors.iter().enumerate() {
        println!("      Account error {}: {}", i + 1, error);

        if account_recovery.can_recover(error) {
            println!("         🔄 Recovery possible");
            let suggestions = account_recovery.recovery_suggestions(error);
            for suggestion in &suggestions[..2] {
                println!("            💡 {}", suggestion);
            }
        } else {
            println!("         ❌ No recovery available");
        }
    }

    // Transaction error recovery
    let transaction_errors = vec![
        TransactionError::Submission(TransactionSubmissionError::Timeout { duration_ms: 30000 }),
        TransactionError::Submission(TransactionSubmissionError::NetworkError {
            reason: "Connection refused".to_string(),
        }),
    ];

    for (i, error) in transaction_errors.iter().enumerate() {
        println!("      Transaction error {}: {}", i + 1, error);

        if transaction_recovery.can_recover(error) {
            println!("         🔄 Recovery possible");
            let suggestions = transaction_recovery.recovery_suggestions(error);
            for suggestion in &suggestions[..2] {
                println!("            💡 {}", suggestion);
            }
        } else {
            println!("         ❌ No recovery available");
        }
    }

    println!();
    Ok(())
}

/// Example 5: Circuit breaker and retry logic
async fn example_circuit_breaker_and_retry() -> Result<()> {
    println!("🔌 Example 5: Circuit breaker and retry logic");
    println!("--------------------------------------------");

    let retry_executor = RetryExecutor::new(RetryConfig::default())
        .with_circuit_breaker(CircuitBreakerConfig::default());

    println!("   ⚡ Circuit breaker configuration:");
    let circuit_config = CircuitBreakerConfig::default();
    println!(
        "      Failure threshold: {}",
        circuit_config.failure_threshold
    );
    println!(
        "      Recovery timeout: {:?}",
        circuit_config.recovery_timeout
    );
    println!(
        "      Half-open max calls: {}",
        circuit_config.half_open_max_calls
    );

    // Simulate operations with varying success rates
    println!("\n   🧪 Testing circuit breaker behavior:");

    let test_scenarios = vec![
        ("Healthy service", 0.9, 5),  // 90% success rate, 5 calls
        ("Degraded service", 0.6, 5), // 60% success rate, 5 calls
        ("Failed service", 0.1, 10),  // 10% success rate, 10 calls
        ("Recovery attempt", 0.8, 3), // 80% success rate, 3 calls
    ];

    for (scenario_name, success_rate, call_count) in test_scenarios {
        println!(
            "      Scenario: {} ({}% success, {} calls)",
            scenario_name,
            (success_rate * 100.0) as u32,
            call_count
        );

        let mut successes = 0;
        let mut failures = 0;

        for i in 0..call_count {
            // Simulate an operation with the given success rate
            let success = fastrand::f32() < success_rate;

            if success {
                successes += 1;
                println!("         Call {}: ✅ Success", i + 1);
            } else {
                failures += 1;
                println!("         Call {}: ❌ Failure", i + 1);

                // In a real circuit breaker, this would trigger state changes
                if failures >= circuit_config.failure_threshold {
                    println!(
                        "         🔌 Circuit breaker would OPEN after {} failures",
                        failures
                    );
                    break;
                }
            }

            // Small delay between calls
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let success_rate_actual = successes as f64 / (successes + failures) as f64 * 100.0;
        println!(
            "         Result: {}/{} success ({:.1}%)",
            successes,
            successes + failures,
            success_rate_actual
        );
        println!();
    }

    // Demonstrate retry with backoff
    println!("   🔄 Testing retry with exponential backoff:");

    let retry_config = RetryConfig::default();
    let mut attempt = 0;

    loop {
        attempt += 1;

        // Simulate an operation that fails initially but eventually succeeds
        let success = attempt >= 3 || fastrand::f32() < 0.3;

        if success {
            println!("      ✅ Operation succeeded on attempt {}", attempt);
            break;
        } else {
            println!("      ❌ Attempt {} failed", attempt);

            if attempt < retry_config.max_attempts {
                let delay = retry_config.calculate_delay(attempt - 1);
                println!("         Retrying in {:?}...", delay);
                tokio::time::sleep(delay).await;
            } else {
                println!("         💥 Max attempts reached, giving up");
                break;
            }
        }
    }

    println!();
    Ok(())
}

/// Example 6: Error aggregation and reporting  
async fn example_error_aggregation() -> Result<()> {
    println!("📊 Example 6: Error aggregation and reporting");
    println!("--------------------------------------------");

    // Simulate collecting errors from multiple operations
    let mut error_collector = ErrorCollector::new();

    // Add various types of errors
    error_collector.add_account_error(AccountError::PrivateKey(PrivateKeyError::InvalidFormat {
        reason: "Invalid hex encoding".to_string(),
    }));

    error_collector.add_account_error(AccountError::Management(AccountManagementError::NotFound {
        address: aptos_rust_sdk_types::api_types::address::AccountAddress::from_str("0x123")
            .unwrap(),
    }));

    error_collector.add_transaction_error(TransactionError::Submission(
        TransactionSubmissionError::InsufficientBalance {
            required: 1000000,
            available: 500000,
        },
    ));

    error_collector.add_transaction_error(TransactionError::Validation(
        TransactionValidationError::InvalidFormat {
            reason: "Invalid transaction payload".to_string(),
        },
    ));

    // Generate error report
    let report = error_collector.generate_report();

    println!("   📋 Error Report:");
    println!("      Total errors: {}", report.total_errors);
    println!("      Account errors: {}", report.account_errors);
    println!("      Transaction errors: {}", report.transaction_errors);
    println!();

    println!("   📊 Error Breakdown:");
    for (error_type, count) in report.error_breakdown {
        println!("      {}: {} occurrences", error_type, count);
    }

    println!("\n   🔍 Most Common Errors:");
    for (i, (error, count)) in report.most_common_errors.iter().enumerate() {
        if i < 3 {
            // Show top 3
            println!("      {}. {} ({} times)", i + 1, error, count);
        }
    }

    println!("\n   💡 Recommended Actions:");
    for action in report.recommended_actions {
        println!("      • {}", action);
    }

    println!();
    Ok(())
}

/// Example 7: Best practices for error handling
async fn example_error_handling_best_practices() -> Result<()> {
    println!("⭐ Example 7: Error handling best practices");
    println!("-----------------------------------------");

    println!("   📋 Error Handling Best Practices:");
    println!();

    // Best Practice 1: Use specific error types
    println!("   1. ✅ Use specific error types instead of generic errors:");
    println!("      Good: AccountError::PrivateKey(PrivateKeyError::InvalidFormat{{...}})");
    println!("      Bad:  anyhow::anyhow!(\"Private key error\")");
    println!();

    // Best Practice 2: Add context to errors
    println!("   2. ✅ Add context to errors for better debugging:");
    demonstrate_error_context().await?;
    println!();

    // Best Practice 3: Validate early and often
    println!("   3. ✅ Validate inputs early in the process:");
    demonstrate_early_validation().await?;
    println!();

    // Best Practice 4: Use appropriate retry strategies
    println!("   4. ✅ Use appropriate retry strategies:");
    println!("      • Transient network errors: Retry with exponential backoff");
    println!("      • Invalid input errors: Don't retry, fix input");
    println!("      • Authentication errors: Don't retry, fix credentials");
    println!("      • Rate limiting: Retry with longer delays");
    println!();

    // Best Practice 5: Implement circuit breakers for external services
    println!("   5. ✅ Implement circuit breakers for external services:");
    println!("      • Prevents cascading failures");
    println!("      • Allows services to recover");
    println!("      • Provides fallback mechanisms");
    println!();

    // Best Practice 6: Log errors appropriately
    println!("   6. ✅ Log errors with appropriate detail:");
    demonstrate_error_logging().await?;
    println!();

    // Best Practice 7: Provide helpful error messages
    println!("   7. ✅ Provide helpful error messages to users:");
    demonstrate_helpful_error_messages().await?;
    println!();

    println!("   🎯 Summary of Best Practices:");
    println!("      • Use domain-specific error types");
    println!("      • Add context information to errors");
    println!("      • Validate inputs early and comprehensively");
    println!("      • Choose appropriate retry strategies");
    println!("      • Implement circuit breakers for resilience");
    println!("      • Log errors with sufficient detail");
    println!("      • Provide actionable error messages");

    println!();
    Ok(())
}

/// Demonstrate error context best practices
async fn demonstrate_error_context() -> Result<()> {
    let account_manager = AccountManager::new();

    // Example with context
    let context = ErrorContext::new("user_account_creation")
        .with_info("user_id", "12345")
        .with_info("operation_type", "registration")
        .with_info(
            "timestamp",
            &format!(
                "{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
            ),
        );

    match account_manager.single_key_account_from_hex("") {
        Ok(_) => {}
        Err(_error) => {
            // In practice, you'd attach the context to the error
            println!(
                "      Error with context: Operation '{}' failed",
                context.operation
            );
            println!("      Additional info: {:?}", context.additional_info);
        }
    }

    Ok(())
}

/// Demonstrate early validation
async fn demonstrate_early_validation() -> Result<()> {
    let test_address = "invalid_address";

    // Validate immediately at function entry
    let validation = AddressValidator::validate_address_string(test_address);
    if !validation.is_valid {
        println!("      Input validation failed immediately:");
        for error in &validation.errors {
            println!("         • {}", error);
        }
        return Ok(()); // Exit early instead of proceeding with invalid input
    }

    println!("      Input validation passed, proceeding with operation");
    Ok(())
}

/// Demonstrate error logging practices
async fn demonstrate_error_logging() -> Result<()> {
    // Simulate different error logging levels
    println!("      Error logging examples:");
    println!("         DEBUG: Detailed error context for developers");
    println!("         INFO:  High-level operation status");
    println!("         WARN:  Recoverable errors that need attention");
    println!("         ERROR: Serious errors requiring immediate action");

    Ok(())
}

/// Demonstrate helpful error messages
async fn demonstrate_helpful_error_messages() -> Result<()> {
    println!("      Examples of helpful vs. unhelpful error messages:");
    println!();
    println!("      ❌ Unhelpful: \"Invalid input\"");
    println!(
        "      ✅ Helpful:   \"Private key must be 32 bytes (64 hex characters), got 16 bytes\""
    );
    println!();
    println!("      ❌ Unhelpful: \"Transaction failed\"");
    println!("      ✅ Helpful:   \"Transaction failed due to insufficient balance. Required: 1.5 APT, Available: 0.8 APT\"");
    println!();
    println!("      ❌ Unhelpful: \"Network error\"");
    println!("      ✅ Helpful:   \"Network timeout after 30s. Try again or check network connectivity\"");

    Ok(())
}

/// Simple error collector for demonstration
struct ErrorCollector {
    account_errors: Vec<AccountError>,
    transaction_errors: Vec<TransactionError>,
}

impl ErrorCollector {
    fn new() -> Self {
        Self {
            account_errors: Vec::new(),
            transaction_errors: Vec::new(),
        }
    }

    fn add_account_error(&mut self, error: AccountError) {
        self.account_errors.push(error);
    }

    fn add_transaction_error(&mut self, error: TransactionError) {
        self.transaction_errors.push(error);
    }

    fn generate_report(&self) -> ErrorReport {
        let mut error_breakdown = std::collections::HashMap::new();
        let mut most_common_errors = Vec::new();

        // Categorize account errors
        for error in &self.account_errors {
            let error_type = match error {
                AccountError::PrivateKey(_) => "PrivateKey",
                AccountError::PublicKey(_) => "PublicKey",
                AccountError::Signature(_) => "Signature",
                AccountError::Management(_) => "Management",
                AccountError::Authentication(_) => "Authentication",
                AccountError::MultiKey(_) => "MultiKey",
                AccountError::Validation { .. } => "Validation",
                AccountError::Configuration { .. } => "Configuration",
            };
            *error_breakdown.entry(error_type.to_string()).or_insert(0) += 1;
            most_common_errors.push((error.to_string(), 1));
        }

        // Categorize transaction errors
        for error in &self.transaction_errors {
            let error_type = match error {
                TransactionError::Builder(_) => "Builder",
                TransactionError::Submission(_) => "Submission",
                TransactionError::Simulation(_) => "Simulation",
                TransactionError::Validation(_) => "Validation",
                TransactionError::Argument(_) => "Argument",
                TransactionError::Batch(_) => "Batch",
                TransactionError::GasEstimation(_) => "GasEstimation",
                TransactionError::Processing { .. } => "Processing",
                TransactionError::Configuration { .. } => "Configuration",
            };
            *error_breakdown.entry(error_type.to_string()).or_insert(0) += 1;
            most_common_errors.push((error.to_string(), 1));
        }

        let recommended_actions = vec![
            "Implement input validation for all user inputs".to_string(),
            "Add retry logic for transient network errors".to_string(),
            "Use circuit breaker pattern for external service calls".to_string(),
            "Monitor error rates and set up alerting".to_string(),
        ];

        ErrorReport {
            total_errors: self.account_errors.len() + self.transaction_errors.len(),
            account_errors: self.account_errors.len(),
            transaction_errors: self.transaction_errors.len(),
            error_breakdown,
            most_common_errors,
            recommended_actions,
        }
    }
}

struct ErrorReport {
    total_errors: usize,
    account_errors: usize,
    transaction_errors: usize,
    error_breakdown: std::collections::HashMap<String, usize>,
    most_common_errors: Vec<(String, usize)>,
    recommended_actions: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_account_error_handling() {
        let result = example_account_error_handling().await;
        assert!(result.is_ok(), "Account error handling should complete");
    }

    #[tokio::test]
    async fn test_transaction_error_handling() {
        let result = example_transaction_error_handling().await;
        assert!(result.is_ok(), "Transaction error handling should complete");
    }

    #[tokio::test]
    async fn test_validation_errors() {
        let result = example_validation_errors().await;
        assert!(result.is_ok(), "Validation error testing should complete");
    }

    #[tokio::test]
    async fn test_error_recovery() {
        let result = example_error_recovery_strategies().await;
        assert!(result.is_ok(), "Error recovery testing should complete");
    }

    #[tokio::test]
    async fn test_circuit_breaker() {
        let result = example_circuit_breaker_and_retry().await;
        assert!(result.is_ok(), "Circuit breaker testing should complete");
    }

    #[tokio::test]
    async fn test_error_aggregation() {
        let result = example_error_aggregation().await;
        assert!(result.is_ok(), "Error aggregation should complete");
    }

    #[tokio::test]
    async fn test_error_collector() {
        let mut collector = ErrorCollector::new();

        collector.add_account_error(AccountError::Validation {
            message: "Test error".to_string(),
        });

        let report = collector.generate_report();
        assert_eq!(report.total_errors, 1);
        assert_eq!(report.account_errors, 1);
        assert_eq!(report.transaction_errors, 0);
    }
}
