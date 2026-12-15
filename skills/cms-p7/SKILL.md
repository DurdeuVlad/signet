---
name: cms-p7
description: Inspect, verify and create CMS/P7S signatures in signet — detached and encapsulated forms, per-signer trust divergence, byte-exact content extraction, and the platform multi-signer encode limitation. Use when handling .p7m/.p7s files, co-existing with vendor CMS output, or planning CMS workflows.
---

# CMS/P7S operations — what exists and its exact boundaries

Signet's CMS machinery is library-level with acceptance-evidence
coverage. Operations are exact, fail-closed, and cross-proven against
independent openssl tooling. A CMS signature is cryptographic evidence
about content — never legal authority, never filing acceptance.

## Operations that exist (anti-drift gated to source)

1. **Inspection** — `cms_inspect::inspect` parses a CMS blob and reports
   its structural shape: signer count, encapsulation form, algorithm
   profile. Read-only; never touches keys or tokens.
2. **Verification** — `cms_verify::verify_detached` and the encapsulated
   counterpart verify per-signer. Diverging trust across signers is
   reported per signer — never collapsed into one boolean. Windows and
   openssl verification semantics are cross-proven in the evidence lanes.
3. **Creation, detached** — `cms_sign::SyntheticSigner::sign_detached`
   produces detached signatures through the Windows platform encoder.
   Output verifies byte-exact through independent openssl — the
   cross-tool proof is the acceptance gate, not self-verification.
   Encapsulated creation exists on the 04.04 lane (in flight through
   the PR queue); treat it as available only where `sign_encapsulated`
   is present in the tree, never assume.

## The platform multi-signer limitation — documented exactly

**Windows CryptMsgOpenToEncode cannot produce multi-signer CMS on this
platform**: array-at-open crashes the process; CMSG_CTRL_ADD_SIGNER
rejects in all orderings. Multi-signer documents are fully verifiable
(openssl-generated fixtures prove per-signer decode) but signet cannot
CREATE them through the platform encoder. Co-signing and countersigning
lanes inherit this constraint — their honest state is in the
interoperability matrix (docs/cms-interop-matrix.md).

## Extraction — merge-pending reality

Byte-exact encapsulated-content extraction exists on the 04.03 lane
(all-256-byte round-trip proven, openssl -binary cross-verified). At
the time this skill lands the extraction module is merging through the
PR queue — treat extraction as available only where cms_extract is
present in the tree, never assume.

## Boundaries that never relax

- Verification reports cryptographic truth only — trust chains and
  revocation are separate explicit surfaces, never implied.
- Inspection never executes content and never contacts networks.
- Synthetic fixtures only in tests — no real identity material in the
  repository, ever.
- P7S/P7M handling never conflates encapsulation form with validity.
