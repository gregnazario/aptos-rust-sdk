# Aptos Rust SDK Documentation Build System

This document describes the comprehensive documentation build system for the Aptos Rust SDK.

## Overview

The documentation build system provides multiple ways to generate and view API documentation for the Aptos Rust SDK, with support for:

- **Cargo Aliases**: Quick commands for common documentation tasks
- **Makefile Targets**: Comprehensive build system with validation
- **Custom Styling**: Aptos-branded documentation with modern design
- **Multiple Output Formats**: Public API, private items, and deployment builds

## Quick Start

### Using Cargo Aliases (Recommended)

```bash
# Build and open documentation (public API only)
cargo docs

# Build and open documentation (including dependencies)
cargo docs-all

# Build documentation without opening
cargo docs-build

# Build and serve with private items
cargo docs-serve
```

### Using Makefile

```bash
# Show all available targets
make help

# Build and open documentation
make docs

# Build documentation with private items
make docs-serve

# Clean documentation artifacts
make docs-clean

# Validate documentation
make docs-validate
```

## Available Commands

### Cargo Aliases

| Command | Description |
|---------|-------------|
| `cargo docs` | Build and open documentation (public API only) |
| `cargo docs-all` | Build and open documentation (including dependencies) |
| `cargo docs-build` | Build documentation without opening |
| `cargo docs-build-all` | Build documentation without opening (including dependencies) |
| `cargo docs-serve` | Build and serve with private items |
| `cargo docs-serve-all` | Build and serve with private items and dependencies |

### Makefile Targets

| Target | Description |
|--------|-------------|
| `make docs` | Build and open documentation (public API only) |
| `make docs-all` | Build and open documentation (including dependencies) |
| `make docs-build` | Build documentation without opening |
| `make docs-build-all` | Build documentation without opening (including dependencies) |
| `make docs-serve` | Build and serve with private items |
| `make docs-serve-all` | Build and serve with private items and dependencies |
| `make docs-clean` | Clean documentation build artifacts |
| `make docs-check` | Check if documentation builds without warnings |
| `make docs-deploy` | Build documentation for deployment |
| `make docs-validate` | Validate documentation links and examples |
| `make docs-tools` | Install documentation tools |
| `make docs-sdk` | Build aptos-rust-sdk documentation only |
| `make docs-types` | Build aptos-rust-sdk-types documentation only |
| `make docs-crypto` | Build aptos-crypto documentation only |
| `make docs-features` | Build with all features |
| `make docs-examples` | Build examples documentation |
| `make dev-docs` | Development documentation workflow |
| `make ci-docs` | CI documentation workflow |

## Documentation Structure

```
docs/
├── README.md              # Documentation system guide
├── rustdoc.toml          # Rustdoc configuration
├── header.html           # Custom header template
├── custom.css            # Custom styling
├── before-content.html   # Content before main docs
├── after-content.html    # Content after main docs
└── examples/             # Documentation examples
```

## Customization

### Styling

The documentation uses custom CSS defined in `docs/custom.css` with:

- Modern, clean design with Aptos branding
- Responsive layout for mobile devices
- Improved code block styling
- Better typography and spacing
- Custom badges for API stability

### Header

The custom header (`docs/header.html`) includes:

- Aptos branding and version information
- Quick links to GitHub, documentation, and community
- Gradient background with modern styling

### Configuration

The `docs/rustdoc.toml` file configures:

- HTML output settings
- Documentation generation options
- Search and indexing settings
- Performance optimizations

## Building for Different Purposes

### Development

```bash
# Quick development build
make docs

# Build with validation
make dev-docs
```

### Production

```bash
# Build for deployment
make docs-deploy

# Build with all features
make docs-features
```

### CI/CD

```bash
# CI documentation workflow
make ci-docs

# Check for warnings
make docs-check
```

## Documentation Tools

### Required Tools

```bash
# Install documentation tools
make docs-tools

# Or install manually
cargo install cargo-deadlinks
cargo install mdbook
```

### Validation

```bash
# Check for dead links
cargo deadlinks --dir target/doc

# Validate documentation
make docs-validate
```

## API Documentation

### Individual Crates

```bash
# Build SDK documentation
make docs-sdk

# Build types documentation
make docs-types

# Build crypto documentation
make docs-crypto

# Build examples documentation
make docs-examples
```

### Features

```bash
# Build with all features
make docs-features
```

## Best Practices

### Writing Documentation

1. **Use comprehensive doc comments** for all public APIs
2. **Include examples** in doc comments
3. **Add stability badges** for API versions
4. **Link to related APIs** using `[`link`]` syntax
5. **Use proper markdown formatting**

### Example Doc Comment

```rust
/// Creates a new account with the specified authentication scheme.
///
/// # Examples
///
/// ```rust
/// use aptos_rust_sdk::account::AccountManager;
///
/// let manager = AccountManager::new();
/// let account = manager.generate_single_key_account()?;
/// println!("Account address: {}", account.address());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
///
/// # Errors
///
/// Returns an error if account generation fails.
///
/// # Stability
///
/// This API is stable and ready for production use.
pub fn generate_single_key_account(&self) -> AccountResult<SingleKeyAccount> {
    // Implementation...
}
```

### Documentation Standards

1. **Consistency**: Use consistent formatting and style
2. **Completeness**: Document all public APIs
3. **Examples**: Include working code examples
4. **Error Handling**: Document error conditions
5. **Stability**: Mark API stability levels

## Troubleshooting

### Common Issues

1. **Documentation not building**: Run `make docs-clean` and try again
2. **Missing dependencies**: Install with `make docs-tools`
3. **Dead links**: Run `make docs-validate` to check
4. **Styling issues**: Check `docs/custom.css` for conflicts

### Getting Help

- Check the [Rust Book documentation chapter](https://doc.rust-lang.org/book/ch14-02-publishing-to-crates-io.html#making-useful-documentation-comments)
- Review [rustdoc documentation](https://doc.rust-lang.org/rustdoc/)
- Ask questions in the [Aptos Discord](https://discord.gg/aptos)

## Contributing

When adding new documentation:

1. Update this README if needed
2. Add examples for new APIs
3. Update styling if adding new UI elements
4. Test documentation builds locally
5. Validate links and examples

## Deployment

The documentation can be deployed to:

- GitHub Pages
- Netlify
- Vercel
- Any static hosting service

Use `make docs-deploy` to build optimized documentation for deployment.

## Generated Files

After building documentation, the following files are generated in `target/doc/`:

```
target/doc/
├── aptos_crypto/           # Crypto crate documentation
├── aptos_crypto_derive/    # Crypto derive crate documentation
├── aptos_rust_sdk/         # Main SDK documentation
├── aptos_rust_sdk_types/   # Types crate documentation
├── crates.js              # Crate information
├── help.html              # Help page
├── search-index.js        # Search functionality
├── settings.html          # Settings page
├── src/                   # Source files
├── static.files/          # Static assets
├── trait.impl/            # Trait implementations
└── type.impl/             # Type implementations
```

## Integration with CI/CD

The documentation build system is designed to integrate seamlessly with CI/CD pipelines:

```yaml
# Example GitHub Actions workflow
- name: Build Documentation
  run: make ci-docs

- name: Deploy Documentation
  run: |
    make docs-deploy
    # Deploy to hosting service
```

## Performance Considerations

- Documentation builds are optimized for speed
- Custom CSS is minified for production
- Search indexing is optimized for large codebases
- Static assets are cached appropriately

---

*Generated: 2025-01-27*  
*Last Updated: 2025-01-27*
