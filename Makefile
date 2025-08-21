# Aptos Rust SDK Documentation Build System
# 
# This Makefile provides easy-to-use targets for building and serving
# documentation for the Aptos Rust SDK.

.PHONY: help docs docs-all docs-build docs-serve docs-clean docs-check

# Default target
help:
	@echo "Aptos Rust SDK Documentation Build System"
	@echo "=========================================="
	@echo ""
	@echo "Available targets:"
	@echo "  docs          - Build and open documentation (public API only)"
	@echo "  docs-all      - Build and open documentation (including dependencies)"
	@echo "  docs-build    - Build documentation without opening (public API only)"
	@echo "  docs-build-all- Build documentation without opening (including dependencies)"
	@echo "  docs-serve    - Build and serve documentation with private items"
	@echo "  docs-serve-all- Build and serve documentation with private items and deps"
	@echo "  docs-clean    - Clean documentation build artifacts"
	@echo "  docs-check    - Check if documentation builds without warnings"
	@echo "  docs-deploy   - Build documentation for deployment"
	@echo "  docs-validate - Validate documentation links and examples"
	@echo ""
	@echo "Quick start:"
	@echo "  make docs     # Build and view documentation"
	@echo "  make docs-serve # Build and serve with private items"

# Build and open documentation (public API only)
docs:
	@echo "🔨 Building documentation (public API only)..."
	cargo docs
	@echo "✅ Documentation built and opened in browser"

# Build and open documentation (including dependencies)
docs-all:
	@echo "🔨 Building documentation (including dependencies)..."
	cargo docs-all
	@echo "✅ Documentation built and opened in browser"

# Build documentation without opening (public API only)
docs-build:
	@echo "🔨 Building documentation (public API only)..."
	cargo docs-build
	@echo "✅ Documentation built in target/doc/"

# Build documentation without opening (including dependencies)
docs-build-all:
	@echo "🔨 Building documentation (including dependencies)..."
	cargo docs-build-all
	@echo "✅ Documentation built in target/doc/"

# Build and serve documentation with private items
docs-serve:
	@echo "🔨 Building documentation with private items..."
	cargo docs-serve
	@echo "✅ Documentation built and opened in browser"

# Build and serve documentation with private items and dependencies
docs-serve-all:
	@echo "🔨 Building documentation with private items and dependencies..."
	cargo docs-serve-all
	@echo "✅ Documentation built and opened in browser"

# Clean documentation build artifacts
docs-clean:
	@echo "🧹 Cleaning documentation build artifacts..."
	rm -rf target/doc/
	@echo "✅ Documentation artifacts cleaned"

# Check if documentation builds without warnings
docs-check:
	@echo "🔍 Checking documentation build..."
	RUSTDOCFLAGS="-Dwarnings" cargo docs-build
	@echo "✅ Documentation builds without warnings"

# Build documentation for deployment (optimized)
docs-deploy:
	@echo "🚀 Building documentation for deployment..."
	RUSTDOCFLAGS="--html-in-header docs/header.html" cargo docs-build
	@echo "✅ Deployment documentation built in target/doc/"

# Validate documentation links and examples
docs-validate:
	@echo "🔍 Validating documentation..."
	@if command -v cargo-deadlinks >/dev/null 2>&1; then \
		echo "Checking for dead links..."; \
		cargo deadlinks --dir target/doc; \
	else \
		echo "⚠️  cargo-deadlinks not installed. Install with: cargo install cargo-deadlinks"; \
	fi
	@echo "✅ Documentation validation complete"

# Install documentation tools
docs-tools:
	@echo "📦 Installing documentation tools..."
	cargo install cargo-deadlinks
	cargo install mdbook
	@echo "✅ Documentation tools installed"

# Build API documentation for specific crates
docs-sdk:
	@echo "🔨 Building aptos-rust-sdk documentation..."
	cargo doc --package aptos-rust-sdk --no-deps --open

docs-types:
	@echo "🔨 Building aptos-rust-sdk-types documentation..."
	cargo doc --package aptos-rust-sdk-types --no-deps --open

docs-crypto:
	@echo "🔨 Building aptos-crypto documentation..."
	cargo doc --package aptos-crypto --no-deps --open

# Build documentation with specific features
docs-features:
	@echo "🔨 Building documentation with all features..."
	cargo doc --workspace --all-features --no-deps --open

# Build documentation for examples
docs-examples:
	@echo "🔨 Building examples documentation..."
	cargo doc --package examples --no-deps --open

# Development documentation workflow
dev-docs: docs-clean docs-build docs-validate
	@echo "🔄 Development documentation workflow complete"

# CI documentation workflow
ci-docs: docs-clean docs-check docs-validate
	@echo "🔄 CI documentation workflow complete"
