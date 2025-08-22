# Aptos Rust SDK - Architecture Documentation

This document provides comprehensive documentation of the enhanced Aptos Rust SDK architecture, including the new account management patterns, transaction builder usage, development commands, and error handling patterns.

## 🏗️ Architecture Overview

The Aptos Rust SDK is designed with a modular, type-safe architecture that leverages Rust's strengths in performance, safety, and concurrency. The SDK is organized into several key modules:

```
aptos-rust-sdk/
├── src/
│   ├── account/           # Account management and cryptographic operations
│   ├── transaction/       # Transaction building and batch processing
│   ├── client/           # REST API client and network communication
│   ├── validation/       # Input validation and security checks
│   ├── error_recovery/   # Error handling and recovery strategies
│   └── lib.rs           # Main library exports
└── examples/            # Comprehensive usage examples
```

## 📖 Core Concepts

### Account Management

The SDK provides a unified `Account` trait that abstracts over different cryptographic schemes:

```rust
pub trait Account {
    fn address(&self) -> AccountAddress;
    fn auth_key(&self) -> AuthenticationKey;
    fn sign_message(&self, message: &[u8]) -> AptosResult<Vec<u8>>;
    fn verify_signature(&self, message: &[u8], signature: &[u8]) -> AptosResult<bool>;
}
```

### Transaction Builder

The transaction builder uses a fluent API pattern for type-safe transaction construction:

```rust
let tx = TransactionBuilder::new()
    .sender(account.address())
    .sequence_number(0)
    .max_gas_amount(1000)
    .gas_unit_price(100)
    .chain_id(ChainId::Testnet)
    .entry_function("0x1", "aptos_account", "transfer", vec![], vec![])
    .build()?;
```

### Error Handling

The SDK uses comprehensive error types with recovery strategies:

```rust
pub enum AccountError {
    PrivateKey(PrivateKeyError),
    Management(AccountManagementError),
    Authentication(AuthenticationError),
    Validation { message: String },
}
```

## 🔑 Account Management Patterns

### 1. Account Creation

#### Random Account Generation
```rust
use aptos_rust_sdk::account::{AccountManager, Account};

let manager = AccountManager::new();
let account = manager.generate_single_key_account()?;

println!("Address: {:?}", account.address());
println!("Auth Key: {:?}", account.auth_key());
```

#### Account from Private Key
```rust
// From hex string
let hex_key = "a11ce8b6a4d9c8e2d45e8d1234567890abcdef1234567890abcdef1234567890";
let account = manager.single_key_account_from_hex(hex_key)?;

// From Ed25519PrivateKey
use aptos_crypto::{ed25519::Ed25519PrivateKey, Uniform};
let private_key = Ed25519PrivateKey::generate(&mut rand::thread_rng());
let account = manager.single_key_account_from_private_key(private_key)?;
```

### 2. Message Signing and Verification

```rust
let message = b"Hello, Aptos!";

// Sign message
let signature = account.sign_message(message)?;

// Verify signature
let is_valid = account.verify_signature(message, &signature)?;
assert!(is_valid);
```

### 3. Multi-Account Management

```rust
use std::collections::HashMap;

let mut accounts = HashMap::new();
for i in 0..5 {
    let account = manager.generate_single_key_account()?;
    accounts.insert(format!("user_{}", i), account);
}

// Use accounts for different purposes
let alice = &accounts["user_0"];
let bob = &accounts["user_1"];
```

### 4. Account Security Patterns

#### Input Validation
```rust
use aptos_rust_sdk::validation::{AddressValidator, KeyValidator};

// Validate address before use
let result = AddressValidator::validate_address_string("0x1");
if !result.is_valid {
    for error in result.errors {
        eprintln!("Address validation error: {}", error);
    }
    return Err("Invalid address".into());
}

// Validate private key before account creation
let key_bytes = hex::decode(hex_key.trim_start_matches("0x"))?;
let validation = KeyValidator::validate_ed25519_private_key(&key_bytes);
if !validation.is_valid {
    return Err("Invalid private key".into());
}
```

## 🔧 Transaction Builder Usage

### 1. Basic Transaction Building

#### Simple Coin Transfer
```rust
use aptos_rust_sdk::transaction::{TransactionBuilder, FluentTransactionBuilder};
use aptos_rust_sdk_types::api_types::chain_id::ChainId;

let transfer_tx = TransactionBuilder::with_defaults(ChainId::Testnet)
    .sender(sender_account.address())
    .sequence_number(0)
    .transfer(recipient_account.address(), 1_000_000) // 1 APT in octas
    .build()?;
```

#### Custom Entry Function Call
```rust
let custom_tx = TransactionBuilder::new()
    .sender(account.address())
    .sequence_number(1)
    .max_gas_amount(200_000)
    .gas_unit_price(100)
    .chain_id(ChainId::Testnet)
    .expiration_timestamp_secs(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)?
            .as_secs() + 600
    )
    .entry_function(
        "0x1",
        "coin",
        "transfer",
        vec!["0x1::aptos_coin::AptosCoin".to_string()],
        vec![
            recipient_address.to_vec(),
            1_000_000u64.to_le_bytes().to_vec(),
        ]
    )
    .build()?;
```

### 2. Type-Safe Argument Conversion

The SDK provides type-safe argument conversion for Move function calls:

```rust
use aptos_rust_sdk::transaction::IntoTransactionArgument;

// Built-in types
let amount: u64 = 1_000_000;
let recipient = AccountAddress::from_hex_literal("0x123")?;

// Custom types
struct TransferParams {
    amount: u64,
    recipient: AccountAddress,
}

impl IntoTransactionArgument for TransferParams {
    fn into_transaction_argument(self) -> AptosResult<Vec<u8>> {
        // Custom serialization logic
        Ok(aptos_bcs::to_bytes(&(self.amount, self.recipient))?)
    }
}
```

### 3. Transaction Signing and Submission

```rust
use aptos_rust_sdk_types::api_types::transaction::GenerateSigningMessage;

// Generate signing message
let signing_message = transaction.generate_signing_message()?;

// Sign transaction
let signature = account.sign_message(&signing_message)?;

// Create signed transaction for submission
let signed_tx = create_signed_transaction(transaction, signature, account.public_key());

// Submit to network (using client)
let result = client.submit_transaction(signed_tx).await?;
```

### 4. Batch Transaction Processing

#### Basic Batch Submission
```rust
use aptos_rust_sdk::transaction::{BatchTransactionManager, BatchManagerBuilder};
use aptos_rust_sdk_types::api_types::batch::BatchPriority;

let batch_manager = BatchManagerBuilder::new()
    .max_batch_size(10)
    .enable_priority_processing(true)
    .build();

// Create multiple transactions
let transactions = vec![tx1, tx2, tx3];

// Submit as batch with priority
let result = batch_manager
    .submit_batch(transactions, Some(BatchPriority::High))
    .await?;

println!("Batch submitted with ID: {}", result.batch_id);
```

#### Advanced Batch Configuration
```rust
use aptos_rust_sdk::transaction::BatchManagerBuilder;
use aptos_rust_sdk::error_recovery::{RetryConfig, CircuitBreakerConfig};

let retry_config = RetryConfig {
    max_attempts: 5,
    initial_delay: Duration::from_millis(100),
    max_delay: Duration::from_secs(30),
    backoff_multiplier: 2.0,
    jitter: true,
};

let circuit_config = CircuitBreakerConfig {
    failure_threshold: 3,
    recovery_timeout: Duration::from_secs(60),
    half_open_max_calls: 2,
};

let batch_manager = BatchManagerBuilder::new()
    .max_batch_size(50)
    .retry_config(retry_config)
    .circuit_breaker_config(circuit_config)
    .enable_performance_monitoring(true)
    .build();
```

## 🚨 Error Handling Patterns

### 1. Comprehensive Error Types

The SDK provides domain-specific error types for different operations:

#### Account Errors
```rust
use aptos_rust_sdk::account::{AccountError, AccountResult};

match account_operation() {
    Ok(result) => println!("Success: {:?}", result),
    Err(AccountError::PrivateKey(key_error)) => {
        match key_error {
            PrivateKeyError::GenerationFailed { reason } => {
                eprintln!("Key generation failed: {}", reason);
                // Retry with different entropy source
            },
            PrivateKeyError::WeakKey { reason } => {
                eprintln!("Weak key detected: {}", reason);
                // Generate new key
            },
            _ => eprintln!("Other private key error: {:?}", key_error),
        }
    },
    Err(AccountError::Validation { message }) => {
        eprintln!("Validation error: {}", message);
        // Fix input and retry
    },
    Err(e) => eprintln!("Other error: {:?}", e),
}
```

#### Transaction Errors
```rust
use aptos_rust_sdk::transaction::{TransactionError, TransactionResult};

match transaction_operation() {
    Ok(result) => println!("Transaction successful"),
    Err(TransactionError::Submission(sub_error)) => {
        match sub_error {
            TransactionSubmissionError::InsufficientBalance { required, available } => {
                eprintln!("Insufficient balance: need {}, have {}", required, available);
                // Add funds or reduce amount
            },
            TransactionSubmissionError::SequenceNumberTooOld { expected, provided } => {
                eprintln!("Sequence number too old: expected {}, provided {}", expected, provided);
                // Fetch current sequence number and retry
            },
            _ => eprintln!("Other submission error: {:?}", sub_error),
        }
    },
    Err(e) => eprintln!("Other transaction error: {:?}", e),
}
```

### 2. Error Recovery Strategies

#### Automatic Retry with Backoff
```rust
use aptos_rust_sdk::error_recovery::{
    RetryExecutor, RetryConfig, ErrorRecovery, AccountRecovery
};

let retry_config = RetryConfig {
    max_attempts: 3,
    initial_delay: Duration::from_millis(100),
    max_delay: Duration::from_secs(5),
    backoff_multiplier: 2.0,
    jitter: true,
};

let executor = RetryExecutor::new(retry_config);

// Retry operation with exponential backoff
let result = executor.execute(|| async {
    // Your operation here
    risky_operation().await
}).await?;
```

#### Circuit Breaker Pattern
```rust
use aptos_rust_sdk::error_recovery::{CircuitBreaker, CircuitBreakerConfig};

let config = CircuitBreakerConfig {
    failure_threshold: 5,
    recovery_timeout: Duration::from_secs(30),
    half_open_max_calls: 3,
};

let mut breaker = CircuitBreaker::new(config);

if breaker.can_execute() {
    match perform_operation().await {
        Ok(result) => {
            breaker.record_success();
            Ok(result)
        },
        Err(e) => {
            breaker.record_failure();
            Err(e)
        }
    }
} else {
    Err("Circuit breaker is open".into())
}
```

#### Error Analysis and Recovery
```rust
use aptos_rust_sdk::error_recovery::{AccountRecovery, TransactionRecovery};

let mut account_recovery = AccountRecovery::new(RetryConfig::default());

match account_recovery.can_recover(&error) {
    true => {
        let suggestions = account_recovery.recovery_suggestions(&error);
        println!("Recovery suggestions:");
        for suggestion in suggestions {
            println!("- {}", suggestion);
        }
        
        // Attempt recovery
        match account_recovery.recover(&error).await {
            Ok(_) => println!("Recovery successful"),
            Err(e) => println!("Recovery failed: {:?}", e),
        }
    },
    false => println!("Error cannot be automatically recovered"),
}
```

### 3. Validation and Error Prevention

#### Input Validation
```rust
use aptos_rust_sdk::validation::{
    AddressValidator, KeyValidator, TransactionValidator, 
    validate_transaction_completely
};

// Comprehensive transaction validation
let validation_result = validate_transaction_completely(
    sender_address,
    sequence_number,
    gas_unit_price,
    max_gas_amount,
    expiration_timestamp,
    module_address,
    module_name,
    function_name,
    &type_args,
    &args,
);

if !validation_result.is_valid {
    for error in validation_result.errors {
        eprintln!("Validation error: {}", error);
    }
    return Err("Transaction validation failed".into());
}

for warning in validation_result.warnings {
    println!("Warning: {}", warning);
}
```

#### Security Validation
```rust
use aptos_rust_sdk::validation::SecurityValidator;

// Check for potentially dangerous transaction patterns
let security_result = SecurityValidator::validate_transaction_security(
    sender_address,
    Some(receiver_address),
    Some(amount),
    gas_unit_price,
    max_gas_amount,
);

for warning in security_result.warnings {
    println!("Security warning: {}", warning);
}
```

## 🛠️ Development Commands

### Building and Testing

```bash
# Build all crates
cargo build --all-features

# Build specific crate
cargo build -p aptos-rust-sdk
cargo build -p aptos-rust-sdk-types

# Run all tests
cargo test --all

# Run tests with output
cargo test --all -- --nocapture

# Run specific test module
cargo test -p aptos-rust-sdk account::tests

# Run integration tests
cargo test --test integration_tests

# Build documentation
cargo doc --open --all-features
```

### Code Quality

```bash
# Format code
cargo fmt --all

# Check for issues
cargo clippy --all-features

# Check for security issues
cargo audit

# Check for unused dependencies
cargo machete

# Run benchmarks
cargo bench
```

### Running Examples

```bash
# Account management examples
cargo run --example account_creation_example
cargo run --example account_management_example

# Transaction examples  
cargo run --example transaction_builder_demo
cargo run --example multi_account_transaction_example

# Batch processing examples
cargo run --example batch_transaction_example

# Error handling examples
cargo run --example error_handling_example

# View function examples
cargo run --example view_function_example
```

### Development Workflow

```bash
# 1. Make changes to code
# 2. Format and check
cargo fmt && cargo clippy

# 3. Run tests
cargo test --all

# 4. Run relevant examples
cargo run --example <relevant_example>

# 5. Build documentation
cargo doc --open

# 6. Commit changes
git add .
git commit -m "feat: your change description"
```

### Testing with Different Networks

```bash
# Test with testnet
APTOS_NETWORK=testnet cargo test

# Test with devnet
APTOS_NETWORK=devnet cargo test

# Test with custom node
APTOS_NODE_URL=http://localhost:8080 cargo test
```

## 📊 Performance and Monitoring

### Benchmarking

```bash
# Run performance benchmarks
cargo bench --features benchmarks

# Profile memory usage
cargo run --example batch_transaction_example --features profiling

# Measure transaction throughput
cargo run --example performance_test --release
```

### Monitoring and Debugging

```bash
# Enable debug logging
RUST_LOG=debug cargo run --example account_creation_example

# Enable trace logging for specific module
RUST_LOG=aptos_rust_sdk::account=trace cargo test

# Profile with flamegraph
cargo flamegraph --example batch_transaction_example
```

## 🔧 Configuration

### Environment Variables

```bash
# Network configuration
export APTOS_NETWORK=testnet          # testnet, devnet, mainnet
export APTOS_NODE_URL=https://...     # Custom node URL
export APTOS_FAUCET_URL=https://...   # Custom faucet URL

# Logging configuration
export RUST_LOG=info                  # error, warn, info, debug, trace
export RUST_BACKTRACE=1               # Enable backtraces

# Performance tuning
export APTOS_MAX_BATCH_SIZE=100       # Maximum batch size
export APTOS_RETRY_ATTEMPTS=5         # Default retry attempts
export APTOS_TIMEOUT_SECS=30          # Default timeout
```

### Client Configuration

```rust
use aptos_rust_sdk::client::{AptosClientBuilder, AptosNetwork};

// Basic client
let client = AptosClientBuilder::new(AptosNetwork::Testnet).build();

// Custom configuration
let client = AptosClientBuilder::new(AptosNetwork::Custom {
    node_url: "https://fullnode.testnet.aptoslabs.com".to_string(),
    faucet_url: Some("https://faucet.testnet.aptoslabs.com".to_string()),
})
.with_timeout(Duration::from_secs(30))
.with_retry_config(RetryConfig::conservative())
.build();
```

## 🎯 Best Practices

### Account Management
- Always validate private keys before account creation
- Use secure random number generation for new accounts
- Store private keys securely (never in plain text)
- Validate addresses before use in transactions
- Use appropriate key derivation for hierarchical accounts

### Transaction Building
- Use the fluent API for readable transaction construction
- Always set appropriate gas limits and prices
- Validate all transaction parameters before signing
- Use batch processing for multiple related transactions
- Implement proper sequence number management

### Error Handling
- Use domain-specific error types for better debugging
- Implement retry logic for transient failures
- Use circuit breakers to prevent cascading failures
- Provide clear error messages with recovery suggestions
- Log errors appropriately for debugging

### Performance
- Use batch operations when possible
- Implement connection pooling for high-throughput applications
- Cache frequently used data (account sequences, gas prices)
- Use appropriate timeout values
- Monitor performance metrics in production

### Security
- Validate all inputs before processing
- Use secure coding practices for cryptographic operations
- Implement proper access controls
- Audit dependencies regularly
- Follow principle of least privilege

## 🔗 Integration Examples

### Web Application Integration

```rust
// Using with Actix Web
use actix_web::{web, App, HttpResponse, HttpServer, Result};
use aptos_rust_sdk::account::AccountManager;

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    let manager = AccountManager::new();
    
    HttpServer::new(move || {
        App::new()
            .app_data(web::Data::new(manager.clone()))
            .route("/create_account", web::post().to(create_account))
    })
    .bind("127.0.0.1:8080")?
    .run()
    .await
}

async fn create_account(manager: web::Data<AccountManager>) -> Result<HttpResponse> {
    match manager.generate_single_key_account() {
        Ok(account) => Ok(HttpResponse::Ok().json(serde_json::json!({
            "address": account.address().to_string(),
            "auth_key": account.auth_key().to_string(),
        }))),
        Err(e) => Ok(HttpResponse::InternalServerError().json(serde_json::json!({
            "error": e.to_string(),
        }))),
    }
}
```

### CLI Application Integration

```rust
use clap::{Parser, Subcommand};
use aptos_rust_sdk::account::AccountManager;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    CreateAccount,
    Transfer { to: String, amount: u64 },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let manager = AccountManager::new();

    match cli.command {
        Commands::CreateAccount => {
            let account = manager.generate_single_key_account()?;
            println!("Created account: {}", account.address());
        },
        Commands::Transfer { to, amount } => {
            // Implementation for transfer
            println!("Transferring {} to {}", amount, to);
        },
    }

    Ok(())
}
```

## 📚 Additional Resources

### Documentation
- [Rust Documentation](https://docs.rs/aptos-rust-sdk)
- [API Reference](https://docs.rs/aptos-rust-sdk/latest/aptos_rust_sdk/)
- [Examples Directory](./examples/)
- [Aptos Developer Documentation](https://aptos.dev/)

### Community
- [GitHub Repository](https://github.com/aptos-labs/aptos-rust-sdk)
- [Discord](https://discord.gg/aptoslabs)
- [Developer Forum](https://forum.aptoslabs.com/)

### Tools and Utilities
- [Aptos CLI](https://aptos.dev/cli-tools/aptos-cli-tool/)
- [Move Language](https://move-language.github.io/move/)
- [Aptos Explorer](https://explorer.aptoslabs.com/)

---

*This documentation is maintained as part of the Aptos Rust SDK project. For the most up-to-date information, refer to the official documentation and examples.*