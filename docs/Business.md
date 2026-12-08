# Purpose

Official forms repeatedly ask for personal data and signatures. Signet aims to let a person manage identities privately, fill supported forms locally and sign with a hardware token, with humans and agents using the same capabilities.

The person creates identities and manages token credentials privately. An agent can discover permitted identity names and propose field mappings; inspection and preview disclose effects without signing or exposing values. A separately authorized operation fills a document or signs it. The person reviews outputs and decides whether to file them.

Success means a supported document can be filled and signed as requested, independently checked, and traced to the chosen input, identity, token and authorization. A visible stamp is not signature validation. An unknown trust, revocation or isolation result stays unknown. If an operation cannot be verified or authorized, it fails closed or returns an explicit uncertainty.

The intended beneficiary and decision-maker is the owner; the current repository is private and treated as a solo project. Support for third-party deployments, a commercial service, automatic filing, cloud storage and remote secret access are not assumed. Success is evaluated with the acceptance matrices in the [specifications](../rust-specs/README.md), using synthetic data and explicitly authorized hardware tests.

Private values must stay out of agent interfaces by design. A same-user agent with unrestricted filesystem or process access can still reach a filled PDF or user-scoped secrets. Stronger isolation is a release gate, not a current guarantee. No filing, signature or upload follows merely from a preview.
