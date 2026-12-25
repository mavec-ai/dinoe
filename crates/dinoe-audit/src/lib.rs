//! Deterministic Phase 0 security audit/fuzz harness.
//!
//! The crate intentionally contains no production code. Its integration tests
//! exercise hostile/malformed inputs against the public engine, codec, OCI, MCP
//! and snapshot surfaces using a fixed-seed xorshift PRNG so failures reproduce
//! exactly in CI without external fuzzing infrastructure.

#![forbid(unsafe_code)]
