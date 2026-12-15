---
name: xml
description: XML signature support status in signet — currently fail-closed with no XML signing or verification operation. Use when asked to sign or verify XML, when interpreting XML-related CLI rejections, or when deciding whether XML signature output is meaningful in this project.
---

# XML signatures in signet

**XML signing and verification are unsupported — intentionally.** The CLI is
fail-closed: no `xml` operation exists, because the recipient evidence review
(issue #37, `docs/xml-profile-evidence.md`) could not establish any recipient
workflow, algorithm profile, canonicalization method or vendor output fixture
for user-signed XML. Guessing compatibility would produce signatures no
recipient is known to accept — worse than no feature at all.

Do not equate this with a missing implementation detail: the absence is the
specification's intended behavior until profile evidence exists.

## What the CLI does today

Every XML-shaped invocation rejects uniformly, verified against the binary:

```
$ signet xml verify input.xml
schema_version=1.0
operation=cli
status=invalid
reason=invalid-arguments
message=Unsupported command line.
retryable=false
```

Exit code is **2** (invalid input) for `signet xml verify`, `signet xml sign`,
`signet xml` bare, and any other `xml` invocation — the exact output above was
captured from the real CLI. There is no XML verb, hidden or otherwise.

## Effects

None exist. Because no XML operation is implemented, there is no authorization
scope, no network access, no persistent write and no credential access
associated with XML. An XML file passed where a PDF is expected (e.g.
`signet verify input.xml`) is rejected as invalid input — formats are never
sniffed into a parsing mode by extension or decoy content.

## What to do instead

- PDF signing/verification is the supported surface — see `skills/pdf-verification`.
- If a workflow genuinely requires user-signed XML, the reopening conditions
  are documented in `docs/xml-profile-evidence.md`: a named recipient
  integration profile (canonicalization, transforms, reference rules, XAdES
  version/level), disposable vendor output fixtures, or written recipient
  acceptance rules. Without at least one of these, do not build or advocate
  XML signature output — it cannot be evidence of anything.

## Failure and recovery

| invocation | result | recovery |
| --- | --- | --- |
| any `xml` command | exit 2, `invalid-arguments` | use the PDF surface; nothing is broken |
| XML file given to `pdf verify-integrity` | exit 2, `pdf-unsupported` — bytes are structure-checked, never sniffed into XML parsing | convert or obtain the PDF form of the document |
| expectation of XAdES output | unsupported | see reopening conditions; never hand-roll XML signatures outside the tool either — unsigned profile guesses are not interoperable |

Safe XML *inspection* (structure-only, bounded parsing, no entity resolution)
is implemented in the merge queue but not yet released; this skill documents
only the released behavior above and will be extended when inspection lands.
