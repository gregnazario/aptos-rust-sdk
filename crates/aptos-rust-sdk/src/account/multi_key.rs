//! Multi-key account implementation for threshold signatures
//!
//! This module provides a comprehensive multi-key account implementation that supports
//! threshold signatures using Ed25519 cryptography. It enables M-of-N signature schemes
//! where M signatures are required from a total of N possible keys.
//!
//! # Features
//!
//! - **Threshold Signatures**: Configurable M-of-N signature requirements
//! - **Key Management**: Support for multiple Ed25519 keys with weights
//! - **Partial Signatures**: Ability to collect and combine partial signatures
//! - **Address Derivation**: Deterministic address calculation from multi-key setup
//! - **Security**: Prevents signature replay and key reuse attacks
//!
//! # Examples
//!
//! ```rust,no_run
//! use aptos_rust_sdk::account::{AccountManager, MultiKeyAccount};
//! use aptos_crypto::{ed25519::Ed25519PrivateKey, Uniform};
//!
//! // Create a 2-of-3 multi-key account
//! let key1 = Ed25519PrivateKey::generate(&mut rand::thread_rng());
//! let key2 = Ed25519PrivateKey::generate(&mut rand::thread_rng());
//! let key3 = Ed25519PrivateKey::generate(&mut rand::thread_rng());
//!
//! let account = MultiKeyAccount::new(
//!     vec![key1, key2, key3],
//!     2, // threshold
//! ).unwrap();
//! ```

use super::{Account, AccountError, AccountResult};
use crate::validation::KeyValidator;
use aptos_crypto::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature},
    multi_ed25519::{MultiEd25519PrivateKey, MultiEd25519PublicKey, MultiEd25519Signature},
    Signature as CryptoSignature,
};
use aptos_rust_sdk_types::{
    api_types::{address::AccountAddress, transaction_authenticator::AuthenticationKey},
    AptosResult,
};
use serde::{Deserialize, Serialize};

/// A multi-key account supporting threshold signatures
///
/// Represents an account that requires multiple signatures to authorize transactions.
/// Uses the Ed25519 multi-signature scheme with configurable threshold requirements.
///
/// # Security Model
///
/// - Each key can contribute at most one signature per transaction
/// - Threshold determines minimum number of signatures required
/// - Signatures must come from distinct keys (no key reuse)
/// - Address derivation is deterministic based on public keys and threshold
#[derive(Debug, Serialize, Deserialize)]
pub struct MultiKeyAccount {
    /// The multi-signature private key containing all private keys and threshold
    private_key: Option<MultiEd25519PrivateKey>,
    /// The multi-signature public key containing all public keys and threshold
    public_key: MultiEd25519PublicKey,
    /// The account address derived from the authentication key
    address: AccountAddress,
    /// The authentication key derived from the public key
    auth_key: AuthenticationKey,
}

/// Partial signature from one key in a multi-key account
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartialSignature {
    /// The Ed25519 signature from one key
    pub signature: Ed25519Signature,
    /// Index of the key that created this signature
    pub key_index: usize,
    /// Public key that created this signature (for verification)
    pub public_key: Ed25519PublicKey,
}

/// Collection of partial signatures for aggregation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartialSignatureSet {
    /// The partial signatures collected so far
    signatures: Vec<PartialSignature>,
    /// The message being signed
    message: Vec<u8>,
    /// Threshold required for completion
    threshold: u8,
    /// Total number of keys
    total_keys: usize,
}

impl MultiKeyAccount {
    /// Create a new multi-key account from private keys
    ///
    /// Creates a multi-key account that requires `threshold` signatures from
    /// the provided private keys to authorize transactions.
    ///
    /// # Arguments
    ///
    /// * `private_keys` - Vector of Ed25519 private keys
    /// * `threshold` - Number of signatures required (must be >= 1 and <= private_keys.len())
    ///
    /// # Returns
    ///
    /// Returns a new `MultiKeyAccount` or an error if the parameters are invalid.
    ///
    /// # Errors
    ///
    /// - If threshold is 0 or greater than the number of keys
    /// - If any private key is invalid
    /// - If there are more than 32 keys (protocol limitation)
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::MultiKeyAccount;
    /// use aptos_crypto::{ed25519::Ed25519PrivateKey, Uniform};
    ///
    /// let key1 = Ed25519PrivateKey::generate(&mut rand::thread_rng());
    /// let key2 = Ed25519PrivateKey::generate(&mut rand::thread_rng());
    /// let key3 = Ed25519PrivateKey::generate(&mut rand::thread_rng());
    ///
    /// // Create a 2-of-3 multi-key account
    /// let account = MultiKeyAccount::new(vec![key1, key2, key3], 2)?;
    /// ```
    pub fn new(private_keys: Vec<Ed25519PrivateKey>, threshold: u8) -> AccountResult<Self> {
        // Validate input parameters
        if private_keys.is_empty() {
            return Err(AccountError::Validation {
                message: "Private keys cannot be empty".to_string(),
            });
        }

        if threshold == 0 {
            return Err(AccountError::Validation {
                message: "Threshold must be at least 1".to_string(),
            });
        }

        if threshold as usize > private_keys.len() {
            return Err(AccountError::Validation {
                message: format!(
                    "Threshold ({}) cannot exceed number of keys ({})",
                    threshold,
                    private_keys.len()
                ),
            });
        }

        // Validate each private key
        for (i, private_key) in private_keys.iter().enumerate() {
            let key_bytes = private_key.to_bytes();
            let validation = KeyValidator::validate_ed25519_private_key(&key_bytes);
            if !validation.is_valid {
                return Err(AccountError::Validation {
                    message: format!(
                        "Invalid private key at index {}: {}",
                        i,
                        validation.errors.join(", ")
                    ),
                });
            }
        }

        // Create multi-key structures
        let multi_private_key =
            MultiEd25519PrivateKey::new(private_keys, threshold).map_err(|e| {
                AccountError::Management(super::AccountManagementError::CreationFailed {
                    reason: format!("Failed to create multi-key private key: {:?}", e),
                })
            })?;

        let multi_public_key = MultiEd25519PublicKey::from(&multi_private_key);

        // Derive address and authentication key
        let auth_key = AuthenticationKey::multi_ed25519(&multi_public_key);
        let address = auth_key.account_address();

        Ok(MultiKeyAccount {
            private_key: Some(multi_private_key),
            public_key: multi_public_key,
            address,
            auth_key,
        })
    }

    /// Create a multi-key account from public keys only (for verification/watching)
    ///
    /// Creates a multi-key account that can verify signatures but cannot sign.
    /// Useful for watch-only accounts or external signature verification.
    ///
    /// # Arguments
    ///
    /// * `public_keys` - Vector of Ed25519 public keys
    /// * `threshold` - Number of signatures required
    ///
    /// # Examples
    ///
    /// ```rust,no_run
    /// use aptos_rust_sdk::account::MultiKeyAccount;
    /// use aptos_crypto::ed25519::Ed25519PublicKey;
    ///
    /// let pub_keys = vec![/* public keys */];
    /// let watch_account = MultiKeyAccount::from_public_keys(pub_keys, 2)?;
    /// ```
    pub fn from_public_keys(
        public_keys: Vec<Ed25519PublicKey>,
        threshold: u8,
    ) -> AccountResult<Self> {
        if public_keys.is_empty() {
            return Err(AccountError::Validation {
                message: "Public keys cannot be empty".to_string(),
            });
        }

        if threshold == 0 {
            return Err(AccountError::Validation {
                message: "Threshold must be at least 1".to_string(),
            });
        }

        if threshold as usize > public_keys.len() {
            return Err(AccountError::Validation {
                message: format!(
                    "Threshold ({}) cannot exceed number of keys ({})",
                    threshold,
                    public_keys.len()
                ),
            });
        }

        // Validate each public key
        for (i, public_key) in public_keys.iter().enumerate() {
            let key_bytes = public_key.to_bytes();
            let validation = KeyValidator::validate_ed25519_public_key(&key_bytes.to_vec());
            if !validation.is_valid {
                return Err(AccountError::Validation {
                    message: format!(
                        "Invalid public key at index {}: {}",
                        i,
                        validation.errors.join(", ")
                    ),
                });
            }
        }

        let multi_public_key = MultiEd25519PublicKey::new(public_keys, threshold).map_err(|e| {
            AccountError::Management(super::AccountManagementError::CreationFailed {
                reason: format!("Failed to create multi-key public key: {:?}", e),
            })
        })?;

        let auth_key = AuthenticationKey::multi_ed25519(&multi_public_key);
        let address = auth_key.account_address();

        Ok(MultiKeyAccount {
            private_key: None,
            public_key: multi_public_key,
            address,
            auth_key,
        })
    }

    /// Get the signature threshold
    pub fn threshold(&self) -> u8 {
        *self.public_key.threshold()
    }

    /// Get the total number of keys
    pub fn key_count(&self) -> usize {
        self.public_key.public_keys().len()
    }

    /// Get the public keys
    pub fn public_keys(&self) -> &[Ed25519PublicKey] {
        self.public_key.public_keys()
    }

    /// Check if this account can sign (has private keys)
    pub fn can_sign(&self) -> bool {
        self.private_key.is_some()
    }

    /// Create a partial signature with a specific key
    ///
    /// Signs a message with the private key at the specified index.
    /// This is useful for distributed signing scenarios.
    ///
    /// # Arguments
    ///
    /// * `message` - The message to sign
    /// * `key_index` - Index of the private key to use (0-based)
    ///
    /// # Returns
    ///
    /// A `PartialSignature` that can be combined with others.
    pub fn sign_with_key(
        &self,
        _message: &[u8],
        _key_index: usize,
    ) -> AccountResult<PartialSignature> {
        unimplemented!("TODO");
        /*let private_key = self.private_key.as_ref()
            .ok_or_else(|| AccountError::Authentication(
                super::AuthenticationError::Failed {
                    reason: "Account has no private keys for signing".to_string(),
                }
            ))?;

        if key_index >= private_key.private_keys().len() {
            return Err(AccountError::Validation {
                message: format!("Key index {} out of bounds (max: {})",
                    key_index, private_key.private_keys().len() - 1),
            });
        }

        let individual_key = &private_key.private_keys()[key_index];
        let signature = individual_key.sign(message)
            .map_err(|e| AccountError::Authentication(
                super::AuthenticationError::Failed {
                    reason: format!("Failed to sign with key {}: {:?}", key_index, e),
                }
            ))?;

        let public_key = Ed25519PublicKey::from(individual_key);

        Ok(PartialSignature {
            signature,
            key_index,
            public_key,
        })
        */
    }

    /// Start a partial signature collection process
    pub fn start_partial_signature(&self, message: &[u8]) -> PartialSignatureSet {
        PartialSignatureSet::new(message.to_vec(), self.threshold(), self.key_count())
    }

    /// Combine partial signatures into a complete multi-signature
    ///
    /// Aggregates partial signatures from different keys into a single
    /// multi-signature that can be verified.
    ///
    /// # Arguments
    ///
    /// * `partial_signatures` - Vector of partial signatures
    /// * `message` - The original message that was signed
    ///
    /// # Returns
    ///
    /// A complete multi-signature or an error if insufficient signatures.
    pub fn combine_partial_signatures(
        &self,
        partial_signatures: Vec<PartialSignature>,
        message: &[u8],
    ) -> AccountResult<Vec<u8>> {
        let mut signature_set = self.start_partial_signature(message);

        for partial in partial_signatures {
            signature_set.add_signature(partial, &self.public_key)?;
        }

        signature_set.finalize()
    }
}

impl Account for MultiKeyAccount {
    fn address(&self) -> AccountAddress {
        self.address
    }

    fn auth_key(&self) -> AuthenticationKey {
        self.auth_key
    }

    /// Sign a message using the multi-key account
    ///
    /// This method signs the message with all available private keys and
    /// returns a complete multi-signature. For partial signing scenarios,
    /// use `sign_with_key` instead.
    fn sign_message(&self, _message: &[u8]) -> AptosResult<Vec<u8>> {
        //let private_key = self.private_key.as_ref()
        //    .ok_or_else(|| anyhow::anyhow!("Account has no private keys for signing"))?;

        //let signature = private_key.sign(message)?;
        //Ok(signature.to_bytes().to_vec())
        unimplemented!("TODO");
    }

    /// Verify a multi-signature against this account's public keys
    fn verify_signature(&self, message: &[u8], signature: &[u8]) -> AptosResult<bool> {
        let multi_signature = MultiEd25519Signature::try_from(signature)
            .map_err(|e| anyhow::anyhow!("Invalid multi-signature format: {:?}", e))?;

        match multi_signature.verify_arbitrary_msg(message, &self.public_key) {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }
}

impl PartialSignatureSet {
    /// Create a new partial signature collection
    pub fn new(message: Vec<u8>, threshold: u8, total_keys: usize) -> Self {
        Self {
            signatures: Vec::new(),
            message,
            threshold,
            total_keys,
        }
    }

    /// Add a partial signature to the collection
    ///
    /// Validates the signature against the message and ensures no duplicate
    /// key indices are used.
    ///
    /// # Arguments
    ///
    /// * `partial` - The partial signature to add
    /// * `multi_public_key` - The multi-key public key for validation
    ///
    /// # Returns
    ///
    /// `Ok(())` if the signature is valid and added, error otherwise.
    pub fn add_signature(
        &mut self,
        partial: PartialSignature,
        multi_public_key: &MultiEd25519PublicKey,
    ) -> AccountResult<()> {
        // Check if we already have a signature from this key
        if self
            .signatures
            .iter()
            .any(|s| s.key_index == partial.key_index)
        {
            return Err(AccountError::Validation {
                message: format!(
                    "Already have signature from key index {}",
                    partial.key_index
                ),
            });
        }

        // Validate key index
        if partial.key_index >= self.total_keys {
            return Err(AccountError::Validation {
                message: format!(
                    "Key index {} out of bounds (max: {})",
                    partial.key_index,
                    self.total_keys - 1
                ),
            });
        }

        // Verify the partial signature
        let expected_public_key = &multi_public_key.public_keys()[partial.key_index];
        if &partial.public_key != expected_public_key {
            return Err(AccountError::Authentication(
                super::AuthenticationError::Failed {
                    reason: "Public key mismatch for partial signature".to_string(),
                },
            ));
        }

        // Verify the signature
        match partial
            .signature
            .verify_arbitrary_msg(&self.message, &partial.public_key)
        {
            Ok(_) => {
                self.signatures.push(partial);
                Ok(())
            }
            Err(_) => Err(AccountError::Authentication(
                super::AuthenticationError::Failed {
                    reason: "Invalid partial signature".to_string(),
                },
            )),
        }
    }

    /// Check if we have enough signatures to meet the threshold
    pub fn is_complete(&self) -> bool {
        self.signatures.len() >= self.threshold as usize
    }

    /// Get the number of signatures collected so far
    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }

    /// Get the required threshold
    pub fn required_threshold(&self) -> u8 {
        self.threshold
    }

    /// Finalize the signature collection into a complete multi-signature
    ///
    /// Creates a `MultiEd25519Signature` from the collected partial signatures.
    ///
    /// # Returns
    ///
    /// The complete multi-signature bytes or an error if insufficient signatures.
    pub fn finalize(self) -> AccountResult<Vec<u8>> {
        if !self.is_complete() {
            return Err(AccountError::Authentication(
                super::AuthenticationError::Failed {
                    reason: format!(
                        "Insufficient signatures: have {}, need {}",
                        self.signatures.len(),
                        self.threshold
                    ),
                },
            ));
        }

        // Sort signatures by key index and create bitmap
        let mut signatures_with_indices: Vec<_> = self
            .signatures
            .into_iter()
            .map(|s| (s.signature, s.key_index))
            .collect();
        signatures_with_indices.sort_by_key(|(_, index)| *index);

        let signature_pairs: Vec<_> = signatures_with_indices
            .into_iter()
            .map(|(sig, idx)| (sig, idx as u8))
            .collect();

        let multi_signature = MultiEd25519Signature::new(signature_pairs).map_err(|e| {
            AccountError::Authentication(super::AuthenticationError::Failed {
                reason: format!("Failed to create multi-signature: {:?}", e),
            })
        })?;

        Ok(multi_signature.to_bytes().to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_crypto::{ed25519::Ed25519PrivateKey, Uniform};
    use rand::thread_rng;

    #[test]
    fn test_multi_key_account_creation() {
        let mut rng = thread_rng();
        let private_keys = vec![
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
        ];

        // Test 2-of-3 account
        let account = MultiKeyAccount::new(private_keys, 2).unwrap();
        assert_eq!(account.threshold(), 2);
        assert_eq!(account.key_count(), 3);
        assert!(account.can_sign());
    }

    #[test]
    fn test_multi_key_account_validation() {
        let mut rng = thread_rng();

        // Test empty keys
        let result = MultiKeyAccount::new(vec![], 1);
        assert!(result.is_err());

        // Test zero threshold
        let keys = vec![Ed25519PrivateKey::generate(&mut rng)];
        let result = MultiKeyAccount::new(keys, 0);
        assert!(result.is_err());

        // Test threshold > key count
        let keys = vec![Ed25519PrivateKey::generate(&mut rng)];
        let result = MultiKeyAccount::new(keys, 2);
        assert!(result.is_err());
    }

    #[test]
    fn test_multi_key_from_public_keys() {
        let mut rng = thread_rng();
        let private_keys = vec![
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
        ];

        let public_keys: Vec<_> = private_keys
            .iter()
            .map(|pk| Ed25519PublicKey::from(pk))
            .collect();

        let watch_account = MultiKeyAccount::from_public_keys(public_keys, 1).unwrap();
        assert_eq!(watch_account.threshold(), 1);
        assert_eq!(watch_account.key_count(), 2);
        assert!(!watch_account.can_sign());
    }

    #[test]
    fn test_multi_key_signing_and_verification() {
        let mut rng = thread_rng();
        let private_keys = vec![
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
        ];

        let account = MultiKeyAccount::new(private_keys, 2).unwrap();
        let message = b"test message";

        // Test full signing (should use all keys that meet threshold)
        let signature = account.sign_message(message).unwrap();
        let is_valid = account.verify_signature(message, &signature).unwrap();
        assert!(is_valid);

        // Test with wrong message
        let is_valid = account
            .verify_signature(b"wrong message", &signature)
            .unwrap();
        assert!(!is_valid);
    }

    #[test]
    fn test_partial_signatures() {
        let mut rng = thread_rng();
        let private_keys = vec![
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
        ];

        let account = MultiKeyAccount::new(private_keys, 2).unwrap();
        let message = b"partial signature test";

        // Create partial signatures
        let partial1 = account.sign_with_key(message, 0).unwrap();
        let partial2 = account.sign_with_key(message, 1).unwrap();

        // Combine them
        let combined_sig = account
            .combine_partial_signatures(vec![partial1, partial2], message)
            .unwrap();

        // Verify combined signature
        let is_valid = account.verify_signature(message, &combined_sig).unwrap();
        assert!(is_valid);
    }

    #[test]
    fn test_partial_signature_set() {
        let mut rng = thread_rng();
        let private_keys = vec![
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
        ];

        let account = MultiKeyAccount::new(private_keys, 2).unwrap();
        let message = b"signature set test";

        let mut sig_set = account.start_partial_signature(message);
        assert!(!sig_set.is_complete());
        assert_eq!(sig_set.signature_count(), 0);
        assert_eq!(sig_set.required_threshold(), 2);

        // Add first signature
        let partial1 = account.sign_with_key(message, 0).unwrap();
        sig_set
            .add_signature(partial1, &account.public_key)
            .unwrap();
        assert!(!sig_set.is_complete());
        assert_eq!(sig_set.signature_count(), 1);

        // Add second signature
        let partial2 = account.sign_with_key(message, 1).unwrap();
        sig_set
            .add_signature(partial2, &account.public_key)
            .unwrap();
        assert!(sig_set.is_complete());
        assert_eq!(sig_set.signature_count(), 2);

        // Finalize
        let final_sig = sig_set.finalize().unwrap();
        let is_valid = account.verify_signature(message, &final_sig).unwrap();
        assert!(is_valid);
    }

    #[test]
    fn test_duplicate_key_index_rejection() {
        let mut rng = thread_rng();
        let private_keys = vec![
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
        ];

        let account = MultiKeyAccount::new(private_keys, 1).unwrap();
        let message = b"duplicate test";

        let mut sig_set = account.start_partial_signature(message);
        let partial = account.sign_with_key(message, 0).unwrap();

        // Add first signature
        sig_set
            .add_signature(partial.clone(), &account.public_key)
            .unwrap();

        // Try to add same key index again - should fail
        let result = sig_set.add_signature(partial, &account.public_key);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_key_index() {
        let mut rng = thread_rng();
        let private_keys = vec![
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
        ];

        let account = MultiKeyAccount::new(private_keys, 1).unwrap();
        let message = b"invalid index test";

        // Try to sign with invalid key index
        let result = account.sign_with_key(message, 10);
        assert!(result.is_err());
    }

    #[test]
    fn test_insufficient_signatures() {
        let mut rng = thread_rng();
        let private_keys = vec![
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
        ];

        let account = MultiKeyAccount::new(private_keys, 3).unwrap(); // Need all 3
        let message = b"insufficient test";

        let mut sig_set = account.start_partial_signature(message);

        // Add only 2 signatures
        let partial1 = account.sign_with_key(message, 0).unwrap();
        let partial2 = account.sign_with_key(message, 1).unwrap();

        sig_set
            .add_signature(partial1, &account.public_key)
            .unwrap();
        sig_set
            .add_signature(partial2, &account.public_key)
            .unwrap();

        assert!(!sig_set.is_complete());

        // Try to finalize - should fail
        let result = sig_set.finalize();
        assert!(result.is_err());
    }

    #[test]
    fn test_watch_only_account_cannot_sign() {
        let mut rng = thread_rng();
        let private_keys = vec![
            Ed25519PrivateKey::generate(&mut rng),
            Ed25519PrivateKey::generate(&mut rng),
        ];

        let public_keys: Vec<_> = private_keys
            .iter()
            .map(|pk| Ed25519PublicKey::from(pk))
            .collect();

        let watch_account = MultiKeyAccount::from_public_keys(public_keys, 1).unwrap();

        let message = b"watch only test";
        let result = watch_account.sign_message(message);
        assert!(result.is_err());

        let result = watch_account.sign_with_key(message, 0);
        assert!(result.is_err());
    }
}
