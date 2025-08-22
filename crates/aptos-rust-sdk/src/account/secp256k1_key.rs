//! Secp256k1-based account implementation
//!
//! This module provides account management using secp256k1 ECDSA cryptography,
//! which is compatible with Ethereum and Bitcoin ecosystems. It offers an
//! alternative to Ed25519 for applications requiring secp256k1 compatibility.
//!
//! # Features
//!
//! - **Cross-chain Compatibility**: Works with Ethereum and Bitcoin tooling
//! - **Standard ECDSA**: Uses industry-standard secp256k1 curve
//! - **Secure Key Management**: Cryptographically secure key generation
//! - **Address Derivation**: Deterministic address calculation from public key
//!
//! # Examples
//!
//! ```rust,no_run
//! use aptos_rust_sdk::account::{AccountManager, Account, Secp256k1Account};
//!
//! // Create a new secp256k1 account
//! let manager = AccountManager::new();
//! let account = manager.generate_secp256k1_account().unwrap();
//!
//! // Sign and verify a message
//! let message = b"Hello, secp256k1!";
//! let signature = account.sign_message(message).unwrap();
//! let is_valid = account.verify_signature(message, &signature).unwrap();
//! assert!(is_valid);
//! ```

use super::{Account, AccountResult, WithContext, ErrorContext};
use aptos_crypto::secp256k1_ecdsa::{
    PrivateKey as Secp256k1PrivateKey, 
    PublicKey as Secp256k1PublicKey,
    Signature as Secp256k1Signature,
};
use aptos_crypto::{Signature as CryptoSignature};
use aptos_rust_sdk_types::{
    api_types::{
        address::AccountAddress,
        transaction_authenticator::AuthenticationKey,
    },
    AptosResult,
};
use serde::{Deserialize, Serialize};

/// A single-key account using secp256k1 ECDSA cryptography
///
/// Represents an account that uses a single secp256k1 private key for signing
/// operations. This account type is compatible with Ethereum and Bitcoin
/// ecosystems while working seamlessly with Aptos.
///
/// # Security Model
///
/// - Private key is securely generated using cryptographically secure randomness
/// - Address derivation is deterministic based on the public key
/// - Signatures use standard ECDSA with secp256k1 curve
/// - Private key material is protected and never exposed in logs or debug output
///
/// # Compatibility
///
/// - Works with existing Ethereum tooling and libraries
/// - Compatible with Bitcoin address derivation methods
/// - Fully interoperable with Aptos transaction signing
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Secp256k1Account {
    /// The secp256k1 private key for signing operations (None for watch-only accounts)
    private_key: Option<Secp256k1PrivateKey>,
    /// The corresponding public key
    public_key: Secp256k1PublicKey,
    /// The account address derived from the public key
    address: AccountAddress,
    /// The authentication key used for address derivation
    auth_key: AuthenticationKey,
}

impl Secp256k1Account {
    /// Create a new secp256k1 account from a private key
    ///
    /// Creates an account using the provided secp256k1 private key. The public key,
    /// address, and authentication key are all derived deterministically from the
    /// private key.
    ///
    /// # Arguments
    ///
    /// * `private_key` - A valid secp256k1 private key
    ///
    /// # Returns
    ///
    /// Returns a new `Secp256k1Account` or an error if key operations fail.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::Secp256k1Account;
    /// use aptos_crypto::{secp256k1_ecdsa::PrivateKey, Uniform};
    ///
    /// let private_key = PrivateKey::generate(&mut rand::thread_rng());
    /// let account = Secp256k1Account::from_private_key(private_key)?;
    /// ```
    pub fn from_private_key(private_key: Secp256k1PrivateKey) -> AccountResult<Self> {
        let context = ErrorContext::new("Secp256k1Account::from_private_key");
        
        // Derive public key
        let public_key = Secp256k1PublicKey::from(&private_key);
        
        // Derive authentication key and address
        let auth_key = AuthenticationKey::single_key(&public_key);
        let address = auth_key.account_address();
        
        Ok(Secp256k1Account {
            private_key: Some(private_key),
            public_key,
            address,
            auth_key,
        }).with_context(context)
    }

    /// Create a watch-only secp256k1 account from a public key
    ///
    /// Creates an account that can verify signatures but cannot sign. Useful for
    /// monitoring accounts or external signature verification scenarios.
    ///
    /// # Arguments
    ///
    /// * `public_key` - A valid secp256k1 public key
    ///
    /// # Returns
    ///
    /// Returns a new watch-only `Secp256k1Account` or an error if operations fail.
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::Secp256k1Account;
    /// use aptos_crypto::secp256k1_ecdsa::PublicKey;
    ///
    /// let public_key = PublicKey::try_from(public_key_bytes.as_slice())?;
    /// let watch_account = Secp256k1Account::from_public_key(public_key)?;
    /// 
    /// // This account can verify signatures but cannot sign
    /// assert!(!watch_account.can_sign());
    /// ```
    pub fn from_public_key(public_key: Secp256k1PublicKey) -> AccountResult<Self> {
        let context = ErrorContext::new("Secp256k1Account::from_public_key");
        
        // Derive authentication key and address
        let auth_key = AuthenticationKey::single_key(&public_key);
        let address = auth_key.account_address();
        
        Ok(Secp256k1Account {
            private_key: None, // Watch-only account has no private key
            public_key,
            address,
            auth_key,
        }).with_context(context)
    }

    /// Get the secp256k1 public key
    pub fn public_key(&self) -> &Secp256k1PublicKey {
        &self.public_key
    }

    /// Check if this account can sign (has a valid private key)
    pub fn can_sign(&self) -> bool {
        self.private_key.is_some()
    }

    /// Convert this account to bytes for serialization
    pub fn to_bytes(&self) -> Vec<u8> {
        if let Some(private_key) = &self.private_key {
            private_key.to_bytes()
        } else {
            // For watch-only accounts, return public key bytes
            self.public_key.to_bytes()
        }
    }

    /// Get the private key (only if this is not a watch-only account)
    pub fn private_key(&self) -> Option<&Secp256k1PrivateKey> {
        self.private_key.as_ref()
    }
}

impl Account for Secp256k1Account {
    fn address(&self) -> AccountAddress {
        self.address
    }
    
    fn auth_key(&self) -> AuthenticationKey {
        self.auth_key
    }
    
    /// Sign a message using secp256k1 ECDSA
    ///
    /// Creates a secp256k1 ECDSA signature over the provided message. The signature
    /// is deterministic and can be verified using the account's public key.
    fn sign_message(&self, message: &[u8]) -> AptosResult<Vec<u8>> {
        let private_key = self.private_key.as_ref()
            .ok_or_else(|| anyhow::anyhow!("Watch-only account cannot sign messages"))?;
        
        let signature = private_key.sign_arbitrary_message(message);
        Ok(signature.to_bytes())
    }
    
    /// Verify a secp256k1 ECDSA signature against this account's public key
    fn verify_signature(&self, message: &[u8], signature: &[u8]) -> AptosResult<bool> {
        let secp_signature = Secp256k1Signature::try_from(signature)
            .map_err(|e| anyhow::anyhow!("Invalid signature format: {:?}", e))?;
        
        match secp_signature.verify_arbitrary_msg(message, &self.public_key) {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_crypto::Uniform;
    use rand::thread_rng;
    
    #[test]
    fn test_secp256k1_account_creation() {
        let mut rng = thread_rng();
        let private_key = Secp256k1PrivateKey::generate(&mut rng);
        
        let account = Secp256k1Account::from_private_key(private_key).unwrap();
        assert!(account.can_sign());
        
        // Verify we can get basic account info
        let _address = account.address();
        let _auth_key = account.auth_key();
        let _public_key = account.public_key();
    }
    
    #[test]
    fn test_secp256k1_account_signing_and_verification() {
        let mut rng = thread_rng();
        let private_key = Secp256k1PrivateKey::generate(&mut rng);
        
        let account = Secp256k1Account::from_private_key(private_key).unwrap();
        let message = b"test message for secp256k1";
        
        // Test signing and verification
        let signature = account.sign_message(message).unwrap();
        let is_valid = account.verify_signature(message, &signature).unwrap();
        assert!(is_valid);
        
        // Test with wrong message
        let is_valid = account.verify_signature(b"wrong message", &signature).unwrap();
        assert!(!is_valid);
    }
    
    #[test]
    fn test_secp256k1_watch_only_account() {
        let mut rng = thread_rng();
        let private_key = Secp256k1PrivateKey::generate(&mut rng);
        let public_key = Secp256k1PublicKey::from(&private_key);
        
        // Create watch-only account
        let watch_account = Secp256k1Account::from_public_key(public_key).unwrap();
        assert!(!watch_account.can_sign());
        
        // Should not be able to sign
        let result = watch_account.sign_message(b"test");
        assert!(result.is_err());
        
        // But should be able to verify signatures from the original account
        let signing_account = Secp256k1Account::from_private_key(private_key).unwrap();
        let message = b"test message";
        let signature = signing_account.sign_message(message).unwrap();
        
        let is_valid = watch_account.verify_signature(message, &signature).unwrap();
        assert!(is_valid);
    }
    
    #[test]
    fn test_secp256k1_account_deterministic_address() {
        let mut rng = thread_rng();
        let private_key_bytes = {
            let key = Secp256k1PrivateKey::generate(&mut rng);
            key.to_bytes()
        };
        
        // Create two accounts from the same private key bytes
        let private_key1 = Secp256k1PrivateKey::try_from(private_key_bytes.as_slice()).unwrap();
        let private_key2 = Secp256k1PrivateKey::try_from(private_key_bytes.as_slice()).unwrap();
        
        let account1 = Secp256k1Account::from_private_key(private_key1).unwrap();
        let account2 = Secp256k1Account::from_private_key(private_key2).unwrap();
        
        // Addresses should be identical
        assert_eq!(account1.address(), account2.address());
        assert_eq!(account1.auth_key(), account2.auth_key());
    }
    
    #[test]
    fn test_secp256k1_cross_account_verification() {
        let mut rng = thread_rng();
        
        // Create two different accounts
        let account1 = Secp256k1Account::from_private_key(
            Secp256k1PrivateKey::generate(&mut rng)
        ).unwrap();
        let account2 = Secp256k1Account::from_private_key(
            Secp256k1PrivateKey::generate(&mut rng)
        ).unwrap();
        
        let message = b"cross-account test";
        let signature = account1.sign_message(message).unwrap();
        
        // Account2 should not be able to verify account1's signature
        let is_valid = account2.verify_signature(message, &signature).unwrap();
        assert!(!is_valid);
        
        // But account1 should verify its own signature
        let is_valid = account1.verify_signature(message, &signature).unwrap();
        assert!(is_valid);
    }
}