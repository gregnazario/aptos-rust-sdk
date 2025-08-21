# Aptos Rust SDK

A comprehensive Rust SDK for the Aptos blockchain, providing type-safe APIs for account management, transaction building, and blockchain interaction.

## Features

- 🔐 **Account Management**: Create and manage accounts with Ed25519 and Secp256k1 support
- 📝 **Transaction Building**: Fluent API for constructing and signing transactions
- 🌐 **REST API Client**: Full-featured client for interacting with Aptos nodes
- 🧪 **Comprehensive Testing**: Extensive test coverage and examples
- 📚 **Documentation**: Complete API documentation with examples

## Quick Start

### Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
aptos-rust-sdk = "0.1.1"
```

### Basic Usage

```rust
use aptos_rust_sdk::account::AccountManager;
use aptos_rust_sdk::client::builder::AptosClientBuilder;
use aptos_rust_sdk::client::config::AptosNetwork;

// Create an account
let manager = AccountManager::new();
let account = manager.generate_single_key_account()?;

// Create a client
let client = AptosClientBuilder::new(AptosNetwork::testnet()).build();

// Get account info
let account_info = client.get_account_info(&account.address().to_string()).await?;
```

## Documentation

### Building Documentation

```bash
# Quick build and view
cargo docs

# Build with private items
cargo docs-serve

# Using Makefile
make docs
make docs-serve
```

### Viewing Documentation

- **Local**: Run `cargo docs` to build and open in browser
- **Online**: Documentation will be available at [docs.aptos.dev](https://docs.aptos.dev) (when published)

## Development

### Building

```bash
# Build all crates
cargo build

# Build with all features
cargo build --all-features

# Build for release
cargo build --release
```

### Testing

```bash
# Run all tests
cargo test

# Run tests with output
cargo test -- --nocapture

# Run specific test
cargo test test_name
```

### Examples

```bash
# Run account management example
cargo run --example account_demo

# Run all examples
cargo run --package examples
```

## Project Status

This SDK is actively under development. Current status:

- ✅ **Account Management**: Complete with Ed25519 support
- ✅ **Transaction Builder**: Fluent API implemented
- ✅ **REST API Client**: Basic endpoints implemented
- 🔄 **Multi-Key Support**: In development
- 🔄 **Secp256k1 Support**: Planned
- 🔄 **Keyless Authentication**: Planned

See [ROADMAP.md](ROADMAP.md) for detailed development plans.

## Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for details.

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.
