# Aptos Rust SDK Documentation

This directory contains the documentation build system and assets for the Aptos Rust SDK.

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

## Documentation Structure

```
docs/
├── README.md              # This file
├── rustdoc.toml          # Rustdoc configuration
├── header.html           # Custom header template
├── custom.css            # Custom styling
├── before-content.html   # Content before main docs
├── after-content.html    # Content after main docs
└── examples/             # Documentation examples
```

## Customization

### Styling

The documentation uses custom CSS defined in `docs/custom.css`. Key features:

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
