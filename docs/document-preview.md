# Document page geometry preview

Status: implemented for bounded metadata inspection only. Rendering, image artifacts, visual overlay fidelity, plan creation, signing, token access and network access are not implemented.

## Command

```text
signet document preview [--json] PATH --page N [--rect X,Y,W,H]
```

The command reads one local PDF through the bounded writer-excluding file boundary, parses it with the same structural limits as `pdf parse-check`, and reports the selected page geometry. It does not render page content, execute embedded actions, contact a network, access a token, write a preview artifact, sign, or create a plan.

Page numbers are one-based. `--rect` uses the Signet signing-plan convention `x,y,width,height` in crop-box-relative lower-left coordinates: x increases rightward, y increases upward, and width/height must be positive and inside the effective crop box. The report coordinate space is explicitly `unrotated-crop-box-lower-left-x-right-y-up`; rotation is reported but not transformed.

Successful data contains:

- source `sha256` computed over the same bounded bytes that were parsed;
- `page` and `page_count`;
- effective integer `crop_box_millionths` as `[left,bottom,right,top]` after intersecting the inherited crop box with the media box;
- `rotate_degrees_clockwise` normalized to `0`, `90`, `180` or `270`;
- `user_unit_millionths`, defaulting to `1000000` when `/UserUnit` is absent;
- optional validated `placement_rect_millionths` as `[x,y,width,height]`;
- `rendering=not-performed`, `plan_status=not-created`, `preview_not_signed=true`, and false token/network/persistent-write fields.

Human output is text-only and carries the same page, placement, warnings and plan status as JSON, so the placement is available without an image.

## Failures and limitations

Invalid pages, invalid rectangles, malformed/encrypted/unsupported PDFs, missing inherited geometry, non-90-degree rotations, invalid boxes, invalid `/UserUnit`, and parser resource-limit failures fail closed with typed errors. No partial artifact is written because this slice never writes artifacts.

Geometry values are reported as exact integer millionths only when the parsed page geometry and `/UserUnit` values are integer-valued user-space numbers. Non-integer values fail closed as unsupported because the current parser uses binary floating point and cannot prove exact decimal millionths. Dictionary `null` entries and references to missing objects are treated as absent according to PDF semantics, after which normal inheritance/defaulting applies. Page trees with cycles, duplicate nodes, invalid child types, inconsistent parents or count mismatches fail closed. Reported geometry is metadata for review and later validation, not proof of visual renderer output. Actual rendering, crop-box/rotation visual transformation, `/UserUnit` rendering behavior, fonts, Romanian text legibility, image dimensions, scale, overlay appearance and downstream plan binding remain unsupported gates for later preview issues. The source file can change after inspection; the hash is tamper evidence for comparison, not protection against a same-user process.
