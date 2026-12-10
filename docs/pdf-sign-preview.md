# PDF signing placement preview

Status: implemented only as a non-executable, metadata-only inspection of a canonical plan. It does not implement PDF signing, visual rendering, font handling, certificate resolution, token access, trust evaluation or plan execution.

## Interface

`signet pdf-sign preview [--json] < PLAN` reads one canonical plan from standard input, using the same 16,384-byte limit and schema validation as `signet plan validate`. No input path is opened. Standard input, stdout and stderr are process streams; the command itself performs no application-level filesystem, token, credential or network access. Artifact output flags such as `--preview-out` and `--plan-out` are not implemented and are rejected as invalid arguments rather than written.

The plan operation must be `pdf-sign`. The command returns `input_sha256`, `output_identity` and `certificate_sha256` from the validated plan. These are unverified references: the source bytes are not reopened or rehashed, the destination is not resolved or tested, and the certificate fingerprint is not resolved to a certificate or token. `output_identity` is echoed because reporting the destination is the interface contract; the output renderer revalidates it as bounded display text and replaces malformed dynamic values with a static redaction placeholder. The free-form `input_identity`, unsupported parameter values and document contents are not echoed.

## Placement parameters

Plan schema `1.0` stores operation parameters as strings. This preview recognizes only these parameters and rejects unknown or missing values fail-closed:

- invisible mode: exactly `mode=invisible`; no placement parameters are allowed.
- visible mode: exactly `mode=visible`, `page`, `page_count`, `page_height`, `page_width` and `rect`.

`page` and `page_count` are 1-based decimal integers from 1 through 1024, and `page` must not exceed `page_count`. `page_width` and `page_height` are declared unrotated crop-box dimensions in PDF user-space units. `rect` is `x,y,width,height` in the coordinate convention from `rust-specs/02-pdf-appearance.md`: x/y start at the lower-left corner of the unrotated crop box, x increases rightward and y upward. Width and height must be strictly positive. The rectangle must satisfy `x + width <= page_width` and `y + height <= page_height`; equality at the far edge is valid.

Numbers use one or more ASCII digits before the decimal point, with an optional decimal point followed by one to six ASCII digits. Signs, exponent notation, leading/trailing whitespace, `NaN` and infinity are rejected. Each numeric token is limited to 32 UTF-8 bytes and the maximum magnitude is 1,000,000 user-space units. Validation converts accepted values to exact millionths before comparison. JSON and human output report `rect_millionths` as `[x,y,width,height]` integers using that scale. The output also states the coordinate orientation and that rotation transformation was not evaluated.

Invalid placement produces `status=invalid`, exit 2 and `error.code=invalid-signature-placement` with empty data. An operation other than `pdf-sign` produces `unsupported-plan-operation`; malformed canonical plans keep the existing plan error reasons.

## Honesty and unsupported gates

A successful result means only that the canonical plan and its self-declared placement metadata passed this bounded validation. `plan_executable=false` and `preview_not_signed=true` are always reported. The implementation does not inspect a real PDF page, so it cannot verify actual crop boxes, rotation, `/UserUnit`, page count, fonts, existing fields, permissions or whether a rectangle fits the real document. Those remain execution/rendering gates. Rotation, crop-box offsets and `/UserUnit` are not transformed. Because no visual appearance is rendered, font availability and clipping are not evaluated; missing-font behavior from source case P03 remains unsupported rather than claimed. No authorization, consent, cryptographic integrity, certificate trust or recipient acceptance is established.
