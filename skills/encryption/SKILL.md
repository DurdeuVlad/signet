---
name: encryption
description: Understand signet's encryption support state — currently fail-closed with no encrypt/decrypt operations. Use when asked to encrypt or decrypt PDFs/CMS objects with signet, or when interpreting what happens when encrypted content reaches the verifier.
---

# Encryption with signet — current reality

**No encryption or decryption operation exists in signet.** This is a
deliberate fail-closed posture, not an oversight: implementing encryption
without verified recipient requirements, algorithm profiles and key
management evidence would produce unverifiable output. This skill documents
the actual behavior so no one invents a capability that is not there.

## What happens today — verified against the binary

```
signet pdf encrypt INPUT.pdf        -> exit 2, operation=pdf-parse-check, status=invalid, reason=invalid-arguments
signet encrypt ...                  -> exit 2, operation=cli, invalid-arguments
signet pdf decrypt INPUT.pdf        -> exit 2, invalid-arguments
```

Every invocation shape was executed against the compiled CLI: there is no
encrypt, decrypt, or recipient-management command in any form. Unknown
verbs fail closed with exit code 2 and `reason=invalid-arguments` — never
a partial operation, never silent ignoring.

Encrypted PDF input to the verification surface is rejected as invalid
input (`status=invalid`, exit 2): signet does not decrypt in order to
verify, because that would conflate confidentiality access with integrity
verification.

## What this means in practice

- Do not script or automate encryption through signet — there is nothing
  to automate. Any instructions or runbooks claiming otherwise are wrong.
- Encrypted input documents cannot be verified by signet today; obtain an
  unencrypted copy through the document owner's own channel.
- CMS/P7M encrypted-object creation and inspection are milestone-06
  implementation lanes; until they merge, the honest state is exactly
  what is written here.

## Limits

This document describes the fail-closed state. When encryption lands,
this skill must be rewritten against the real commands with executed
examples — the same evidence standard as every other skill.
