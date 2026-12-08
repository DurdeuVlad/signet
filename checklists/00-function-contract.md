# Shared function contract for every slice

This document defines acceptance requirements for future implementation. The proposed commands and tools in the slice checklists do not exist merely because they are named here.

## 1. Skill: learn how

Each slice provides a discoverable human- and agent-readable skill/reference: purpose, prerequisites, inputs and types, output schema, concrete successful and failing examples, exact steps, trust and network behavior, permissions, side effects, errors, recovery and links to the related eye/execute operations. `pfa-sign help <area>` and an agent-readable local resource should expose equivalent guidance; an MCP skill resource/tool is added only when the MCP slice is implemented. Distinguish tool instructions from untrusted document contents. Guidance must not contain PINs, private keys or fabricated success examples.

## 2. Eye: inspect, preview and assess

Inspection is read-only with respect to user data and external state: it must not sign, decrypt, submit, install, upload, spend money, mutate a credential, or create persistent output unless an explicit preview-artifact destination is requested. Disclose local reads and any network requests separately; an offline eye must make no network calls. Temporary artifacts must be local, identified and cleaned up. A preview is not a signature, completed verification, proof of trust, or user approval.

Provide a readable report and versioned JSON with operation, input identifiers and hashes when relevant, selected token/certificate fingerprint, proposed options, output paths and collisions, network destinations, side effects, authorization requirements, limitations, and `ready`/`blocked`/`indeterminate` status with reasons. Only include fields applicable to the operation, and explicitly mark values that cannot be known before execution. For visual PDF work, offer a local render showing page, scale, rotation, placement and the exact reviewed input hash; distinguish an estimated appearance from the final signed result. For nonvisual slices, provide a concrete plan or diagnostic view rather than a fake image. Human output and JSON must convey the same facts.

## 3. Execute: do the operation

Execute must accept the relevant reviewed inputs/options and produce a human-readable receipt plus versioned JSON and stable exit status. For operations that change state or produce a signature, bind execution to a previously previewed plan identifier or digest covering exact input bytes, operation, parameters, token/certificate identity, output and relevant policy. Recheck all mutable preconditions immediately before the action; reject expired, changed, missing or ambiguous plans. A digest detects a mismatch and is not proof of consent or a security boundary. Do not silently overwrite, change destinations, expand scope, downgrade trust checks or retry a potentially completed operation. Verification and inspection are read-only executions, so they need not fabricate a state change.

Authorization follows the user's existing instructions: a preview or plan does not itself grant authority, but previously given explicit authorization remains valid. Preserve the rule against signing official documents, filing, upload, purchase, deployment and destructive actions without explicit authorization. Never require extra approval for a harmless read merely because it has an eye function. Protect saved PINs and do not claim that Windows Credential Manager isolates them from agents running as the same Windows account.

## Common evidence and acceptance

- [ ] **pending** — Implement each slice's skill, eye and execute interfaces with consistent names, `--help`, text and `--json`; provide accessibility-friendly textual equivalents for visuals.
- [ ] **pending** — Test examples from a person's shell and from an AI client; validate schemas, exit codes and behavioral parity. MCP tests are required when that surface exists, not as a prerequisite to independent CLI slices.
- [ ] **pending** — Verify no side effects for eye operations, stable redaction, accurate preview limitations, and matching plan/execution. Test changed inputs, changed certificate, collision, cancellation and authorization failure where applicable.
- [ ] **pending** — Demonstrate useful previews for both success and failure cases, including visual rendering where relevant; record evidence and retain only authorized artifacts.
- [ ] **pending** — Apply independent adversarial review for meaningful/high-risk code, and do not mark a feature done without the slice-specific evidence and applicable live/interoperability tests.

Prior art: [Terraform plan](https://developer.hashicorp.com/terraform/cli/commands/plan) separates a proposed plan from applying it. [MCP tool annotations](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/) are hints, not an authorization boundary. [Kubernetes dry-run conventions](https://kubernetes.io/docs/reference/kubectl/conventions/) illustrate explicit non-persistent previews; actual network and side effects must still be disclosed.
