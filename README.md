# 🛡️ Media Security & Anti-Tamper Vault Engine

A high-performance Java backend security pipeline engineered to ingest, screen, verify, and encrypt large media assets (such as tactical telemetry and high-bitrate video logs) while maintaining a strictly bounded memory footprint.

## 🏗️ System Architecture

```text
[ Incoming Untrusted Asset ]
             │
             ▼
┌─────────────────────────────────────────┐
│ 1. SecurityAgentDetector (AI & DLP)     │
│  • Threat & Prompt Injection Screening  │
│  • Autonomous Secret/API Key Redaction  │
└───────────────────┬─────────────────────┘
                    │ (If APPROVED or REDACTED)
                    ▼  (4KB Fixed-Size Memory Buffer)
┌─────────────────────────────────────────┐
│ 2. PhysicalFileVault & Stream Engine    │
│  • Path Traversal & Disk DoS Defenses   │
│  • Real-Time SHA-256 Chunk Hashing      │
│  • AES-256-GCM Authenticated Encryption │
└─────────────────────────────────────────┘
```

## 🔐 Core Engineering & Security Principles

* **O(1) Auxiliary Memory Budgeting (`SecureStreamEngine`):** Streams incoming binary payloads through a fixed **4,096-byte (4KB)** buffer aligned with standard OS memory pages. Prevents Out-Of-Memory (OOM) server crashes during concurrent multi-gigabyte uploads.
* **Autonomous Threat & DLP Screening (`SecurityAgentDetector`):** Evaluates incoming content via a deterministic state machine (`APPROVED`, `REDACTED_AND_APPROVED`, `QUARANTINED`), stripping exposed credentials before disk serialization and blocking injection payloads.
* **Tamper-Evident Integrity (`SHA-256`):** Feeds exact byte slices (`bytesRead`) into a stateful `MessageDigest` during ingestion to prevent buffer contamination and generate a 64-character cryptographic fingerprint, verified bit-for-bit upon decryption.
* **Authenticated Encryption at Rest (`AES-256-GCM`):** Protects stored `.enc` payloads using 256-bit keys, `SecureRandom` 96-bit Initialization Vectors (IV), and 128-bit GCM authentication tags (`AEADBadTagException`).
* **Hardened I/O & Decoupled DTOs:** Enforces path normalization against directory traversal (`../`), stream size limits against disk exhaustion, deterministic `try-with-resources` stream cleanup, and `static` nested Data Transfer Objects (`AgentAuditReport`) to prevent outer-reference memory leaks.

## 🚀 Roadmap & Upcoming Modules

- [x] **Phase 1:** Memory-bounded binary streaming & defensive input validation
- [x] **Phase 2:** Real-time SHA-256 fingerprinting & AES-256-GCM encryption
- [x] **Phase 3:** Physical disk I/O file vaulting (`.enc` serialization, path traversal & DoS defenses)
- [x] **Phase 4:** Autonomous AI Security Agent for metadata profiling & DLP redaction
- [x] **Phase 5:** Relational SQL audit logging & cryptographic hash indexing

## 💻 Tech Stack
* **Language:** Java 21
* **Build System:** Maven
* **Cryptography & I/O:** Java Cryptography Architecture (`javax.crypto`, `java.security`), Java NIO (`java.nio.file`)
