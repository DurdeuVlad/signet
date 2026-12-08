# Signet — Rust subsystem specifications

This is the Rust design for a future local eToken signing toolkit, not an implementation. The first 14 numbered documents map to the existing [functional checklists](../checklists/README.md); subsequent documents specify additional capabilities. Their specified contracts preserve the user's three function types: skill guidance, read-only eye/preview, and an explicit execute operation.

Start with the [system contract](00-system-contract.md), which defines workspace ownership, compatibility with the current Python CLI, security boundaries, common states and evidence gates. Work one subsystem at a time; each document contains its own interfaces, data flow, acceptance tests, failure handling and unresolved interoperability facts.

| Slice | Rust specification | Source checklist |
| --- | --- | --- |
| 01 | [PDF verification and revocation](01-pdf-verification.md) | [01](../checklists/01-pdf-verification.md) |
| 02 | [PDF appearance and multiple signers](02-pdf-appearance.md) | [02](../checklists/02-pdf-appearance.md) |
| 03 | [Timestamps and long-term validation](03-timestamps.md) | [03](../checklists/03-timestamps.md) |
| 04 | [CMS P7M/P7S](04-cms-p7.md) | [04](../checklists/04-cms-p7.md) |
| 05 | [XML signing and verification](05-xml.md) | [05](../checklists/05-xml.md) |
| 06 | [Encryption and decryption](06-encryption.md) | [06](../checklists/06-encryption.md) |
| 07 | [Batch operations](07-batch.md) | [07](../checklists/07-batch.md) |
| 08 | [Token and certificate lifecycle](08-certificates.md) | [08](../checklists/08-certificates.md) |
| 09 | [Certificate renewal](09-renewal.md) | [09](../checklists/09-renewal.md) |
| 10 | [CLI, results and audit](10-cli-audit.md) | [10](../checklists/10-cli-audit.md) |
| 11 | [Local MCP adapter](11-mcp.md) | [11](../checklists/11-mcp.md) |
| 12 | [PDF preview](12-preview.md) | [12](../checklists/12-preview.md) |
| 13 | [Diagnostics](13-diagnostics.md) | [13](../checklists/13-diagnostics.md) |
| 14 | [Installation and updates](14-installation.md) | [14](../checklists/14-installation.md) |
| 15 | [Private identities and PDF form filling](15-identity.md) | New user requirement |

**Known gates:** the Rust CLI is only a foundation; no Rust signing, Rust/eToken integration or independent PDF-reader proof exists yet. The live Python signature's revocation-enabled validation failed. TSA entitlement, XML/encryption formats, provider renewal integration and crate suitability must be established through the specified tests. Do not treat a complete design document as evidence of implemented functionality or recipient acceptance.
