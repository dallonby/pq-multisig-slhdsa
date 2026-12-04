// SPDX-License-Identifier: MIT
pragma solidity ^0.8.39;

/// @title ISLHDSAVerifier
/// @notice Interface for NIST FIPS 205 SLH-DSA-SHA2-128s post-quantum signature verification.
/// @dev Implementations MUST be pure/view, deterministic, and MUST return `false` (never revert)
///      for syntactically invalid inputs (wrong signature length, ctx length > 255, bad signature).
///      Implementations MUST revert if an underlying SHA-256 precompile call fails (e.g. OOG) so
///      gas-starvation cannot corrupt verification results.
interface ISLHDSAVerifier {
    /// @notice NIST FIPS 205 Algorithm 24 (`slh_verify`) — Pure SLH-DSA-SHA2-128s verification.
    /// @dev Constructs M' = 0x00 || len(ctx) || ctx || message and executes Algorithm 20.
    /// @param publicKey 32-byte SLH-DSA-SHA2-128s public key (PK.seed[0..15] || PK.root[16..31]).
    /// @param message Arbitrary-length message M.
    /// @param ctx Context string (MUST be <= 255 bytes; returns false if > 255).
    /// @param signature 7,856-byte SLH-DSA-SHA2-128s signature.
    /// @return valid True iff the signature is cryptographically valid under FIPS 205.
    function verify(
        bytes32 publicKey,
        bytes calldata message,
        bytes calldata ctx,
        bytes calldata signature
    ) external view returns (bool valid);

    /// @notice Fast-path FIPS 205 Algorithm 24 verification for fixed 32-byte message digests.
    /// @dev Cryptographically identical to `verify(publicKey, abi.encodePacked(digest), ctx, signature)`.
    /// @param publicKey 32-byte SLH-DSA-SHA2-128s public key.
    /// @param digest 32-byte message digest M.
    /// @param ctx Context string (MUST be <= 255 bytes; returns false if > 255).
    /// @param signature 7,856-byte SLH-DSA-SHA2-128s signature.
    /// @return valid True iff the signature is cryptographically valid under FIPS 205.
    function verifyDigest32(
        bytes32 publicKey,
        bytes32 digest,
        bytes calldata ctx,
        bytes calldata signature
    ) external view returns (bool valid);

    /// @notice NIST FIPS 205 Algorithm 20 (`slh_verify_internal`) — Internal SLH-DSA-SHA2-128s verification.
    /// @dev Exposed for direct NIST ACVP internal test-vector conformance testing.
    /// @param publicKey 32-byte SLH-DSA-SHA2-128s public key.
    /// @param message Internal message M'.
    /// @param signature 7,856-byte SLH-DSA-SHA2-128s signature.
    /// @return valid True iff the signature is cryptographically valid under FIPS 205.
    function verifyInternal(
        bytes32 publicKey,
        bytes calldata message,
        bytes calldata signature
    ) external view returns (bool valid);
}
