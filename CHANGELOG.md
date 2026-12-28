# Changelog

## 1.0.0 - 2026-12-28

Initial public release of `keycage`.

- Zero-dependency static Go binary (`CGO_ENABLED=0`, stdlib only) keeping real API keys and AWS credentials completely out of child `process.env`.
- Format-preserving cryptographic phantom tokens across 25+ providers with strict per-secret host, method, and path allowlists (`keycage.toml`, fail-closed by default).
- RAM-only ephemeral ECDSA P-256 Root CA and TLS 1.3 HTTP/HTTPS CONNECT MITM proxy with anti-domain-fronting SNI/Host verification and SSE-safe chunk-overlap response scrubbing.
- Multi-encoding exfiltration kill-switch (`403 Forbidden`) catching raw, URL-encoded, Base64, Base64URL, Hex, and HTTP Basic Auth leaks.
- Full in-flight AWS Signature Version 4 (HMAC-SHA256) re-signing for `*.amazonaws.com`.
- OS-level anti-bypass sandbox (`--lock`): macOS Seatbelt (`sandbox-exec` with symlink-resolved canonical credential paths and loopback-only egress pinning) and Linux Landlock LSM probing.
- AES-256-GCM + PBKDF2-HMAC-SHA256 (600,000 iterations) encrypted vault (`keycage seal`), macOS Keychain integration, SHA-256 hash-chained JSONL audit log (`keycage verify`), live local SSE web inspector (`--ui`), and 5-scenario live `keycage demo`.
