# Windows local file boundary

Status: implementation evidence and limits for the `inspect-path` boundary introduced for issue #129.
Audience: maintainers reviewing or reusing the boundary in later inspection and hashing work.

## Contract

`open_read_only` accepts a Windows absolute drive-letter path to one ordinary local file and returns a read-only file handle. It does not read file contents. The CLI command `signet inspect-path PATH` exposes this as a diagnostic boundary and reports only the classification and reason, never file data.

The boundary fails closed rather than falling back to a race-prone path open. `success` means only that the tested open sequence produced a handle whose metadata is consistent with an ordinary non-reparse, non-device, non-offline local file. It is not a trust, integrity, privacy, or availability guarantee for the file contents.

The diagnostic CLI uses the versioned human and JSON envelope in [CLI results and exit codes](cli-results.md). For this boundary, malformed input exits 2, a blocked path exits 3, and unsupported host or filesystem behavior is reported as an operational `failed` outcome with exit 6. Successful inspection uses `status=success`, `access=read-only` and `contents_read=false`; success is only the boundary classification, not trust, integrity, privacy or availability of contents.

## Accepted input shape

Only paths with an ASCII drive-letter prefix such as `C:\dir\file.txt` are candidates. These inputs are rejected before opening:

- relative and drive-relative paths;
- UNC paths in either slash direction;
- `\\?\` and `\\.\` device or verbatim namespaces;
- parent traversal and non-normal path components after Rust path parsing; semantically redundant current-dir components may already have been normalized away;
- an empty final path or a path ending at the drive root;
- names containing control characters, path separators, or Win32-ambiguous characters;
- names ending in a space or dot, alternate-stream syntax, and reserved DOS device names.

Rejecting legal but ambiguous native filenames is deliberate conservative scope, not a claim that Windows cannot contain such names.

## Local-volume decision

The drive letter is resolved once with `QueryDosDeviceW`. The result must contain exactly one target matching `\Device\HarddiskVolume<N>`, where `<N>` is ASCII decimal. Zero, malformed, hostile Unicode, multiple, redirector, or otherwise ambiguous mappings are unavailable, unsupported, or blocked as appropriate. The implementation never writes a drive mapping. Tests run on the user’s host must not create, change, or remove drive mappings, even temporarily. A genuinely isolated disposable environment may use a controlled mapping without changing the user’s host.

A `\Device\HarddiskVolume<N>` name is a namespace decision, not proof of a physical disk. Virtual disks, storage filters, and OS-managed layered filesystems can still be underneath. The boundary opens the volume root through the global object-manager alias `\\?\GLOBAL\GLOBALROOT<target>\` rather than the user-controllable drive-letter link. On the test host this path opened successfully; because this root namespace composition is sparsely documented, failure is treated as `unsupported` rather than replaced by a path-based fallback.

After the volume root opens, `GetVolumeInformationByHandleW` must succeed and report `FILE_SUPPORTS_REPARSE_POINTS`; otherwise the boundary returns `unsupported`. This deliberately narrows the supported filesystem floor instead of assuming that every filesystem implements the same reparse and attribute behavior. The flag is still only a reported capability, not proof of correct filter behavior or a physical local backend.

## Reparse and race behavior

Each path component is opened relative to the already-open parent handle with `NtOpenFile`, `FILE_OPEN_REPARSE_POINT`, `FILE_OPEN_NO_RECALL`, and synchronous I/O. `OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE` is requested on the object attributes, and opened handles are then checked for reparse, device, offline, recall, and virtual attributes plus the expected file-versus-directory type. The open is type-neutral because the interaction of `FILE_OPEN_REPARSE_POINT` with `FILE_DIRECTORY_FILE` or `FILE_NON_DIRECTORY_FILE` is not documented clearly enough to rely on; object type is therefore enforced after each handle opens.

The design mirrors the principle used by Rust's Windows recursive directory removal and capability-style `openat` designs: resolve through object handles rather than repeatedly trusting a mutable path string. Rust's removal code retries without `OBJ_DONT_REPARSE` when that flag is unsupported; this boundary deliberately does not downgrade because silent traversal would violate the fail-closed contract. It does not copy those implementations because neither exposes the exact read-only file-boundary contract needed here.

`OBJ_DONT_REPARSE` is documented generically for object attributes, but Microsoft does not publish a complete user-mode compatibility contract for every filesystem and Windows version when used through `NtOpenFile` with a filesystem `RootDirectory` handle. It is therefore defense in depth, not the only check. `FILE_OPEN_REPARSE_POINT` and post-open attribute validation remain required. If the API rejects the parameter combination, the boundary reports `unsupported`; if it is silently ignored by an untested filesystem, that is a residual compatibility risk.

Two simpler alternatives were rejected. `CreateFile3` with `FILE_FLAG_DISALLOW_PATH_REDIRECTS` is documented only for Windows 11 24H2/Server 2025 and later, still starts from a mutable path rather than an anchored parent handle, and does not document protection against replacement of an ordinary ancestor during resolution. `cap-std` is the maintained capability-filesystem comparison point, but adopting it would add a larger dependency surface for a Windows path whose exact reparse, cloud-placeholder, no-recall, and volume-mapping policy is not the crate's exposed contract. The Rust standard library's Windows recursive removal implementation is the closer provenance for handle-relative `NtOpenFile` use, with the stricter no-downgrade difference described above.

## Writer exclusion for stable reads

The reusable hashing entry point is `file_hash::hash_path`; its low-level handle hashing function is private, and a compile-fail doctest proves that an arbitrary `File` cannot be supplied by an external caller. That path API internally uses `open_read_only_excluding_writers`, whose final file open uses `FILE_SHARE_READ` without `FILE_SHARE_WRITE`. Diagnostic `open_read_only` retains the prior read/write sharing behavior because it does not read contents. Microsoft's sharing contract is bidirectional: such an open fails if an existing handle has write access or the file has a writable file mapping, and subsequent opens requesting write access fail while this handle remains open. A successful open therefore establishes a documented user-mode exclusion boundary on a conforming local filesystem: ordinary `WriteFile`/resize writers cannot newly appear, existing writer handles are rejected before hashing, and active writable mappings are rejected even when their original file and mapping handles have been closed. Deterministic cross-process synthetic tests cover both an already-open writer handle and a writable view whose file and mapping handles are closed; each makes `file hash` fail with `sharing-violation`, and each hash succeeds after the child releases the resource. The tests also verify that a new write open fails while the read-only handle is held. This is a deliberate transient observable effect during hashing, but it creates no persistent object, file-content change, or output.

Byte-range locks were rejected because Microsoft explicitly documents that they are ignored through memory-mapped file views. Opportunistic locks were rejected because they are breakable cache-coherency requests rather than mandatory writer exclusion. Volume Shadow Copy was rejected because it is privileged, volume-wide snapshot machinery that invokes system providers rather than a bounded side-effect-free per-file open. Metadata equality and repeated-read comparison were rejected as proof because they only detect some mutations after the fact. The remaining initial/final metadata checks are defense in depth, not evidence of stability by themselves.

This is not a kernel, hardware, filesystem-filter, or raw-disk snapshot. A compromised kernel, malicious or nonconforming filesystem/filter, direct storage writer, or network/server implementation that does not honor Windows sharing semantics can still mutate the bytes. The local-volume test rejects redirector-shaped drive mappings, but physical locality and correct lower-stack behavior remain unproven. The writer exclusion therefore covers documented user-mode file and mapping access on the tested NTFS host; it is not a guarantee against privileged or out-of-filesystem modification.

## Cloud and filter limits

The calling thread temporarily uses `RtlSetThreadPlaceholderCompatibilityMode(PHCM_EXPOSE_PLACEHOLDERS)` so cloud-placeholder reparse, sparse, and offline characteristics remain visible even when Windows would otherwise disguise them for this application, then restores the prior mode. Microsoft notes that most applications see exposed placeholders by default, so this is deliberate defense in depth rather than proof that the process was previously disguised. The maintained Rust `cloud-filter` crate uses the same scoped expose-and-restore pattern when querying placeholder state. This API is documented for Windows 10 version 1709 and later; older Windows versions are outside the tested support floor.

`FILE_OPEN_NO_RECALL` is not a guarantee that no filesystem filter, cloud provider, antivirus, indexing service, or the kernel will perform network activity. In particular, opening or querying metadata can invoke OS-managed filters even when application code performs no read. Cloud placeholders are expected to fail closed as reparse objects when exposed, but real end-to-end behavior is untested: Microsoft documents `CfCreatePlaceholders` as requiring a path under a registered sync-root tree, and no disposable registered sync root was available for this test. No supported way to create a real cloud placeholder without such a root was found. The boundary also cannot stop activity independently performed by the operating system or other programs.

## Threat model exclusions

This is a path-resolution boundary, not a security boundary against a compromised operating system, malicious kernel or filesystem filter, elevated attacker, or another process running with equivalent user authority. It does not isolate file contents from privileged, kernel, filter, raw-disk, or otherwise out-of-filesystem mutation after a handle opens, does not prove that a harddisk volume is physically local, and does not provide confidentiality. It performs no credential, token, PIN, certificate, network-share authentication, upload, or signing operation.

Share mode intentionally omits delete sharing. Rename and replacement of path components can still race outside the opened object chain. Handle-relative resolution prevents a renamed parent path from silently substituting a different parent object after that parent has been opened, but this is empirical behavior for the tested platform, not a kernel atomicity proof for every schedule or filesystem.

## Test evidence and limits

Tests use only synthetic files under uniquely allocated directories named `signet-boundary-<pid>-<name>-<attempt>` in the Windows temporary directory. They do not touch user documents or personal folders outside the authorized temporary-fixture location. Because recursive deletion of computed Windows paths is prohibited in this workspace, test directories are intentionally left in place; no pre-existing collision path is overwritten or removed.

Verified host context for the current evidence:

- Microsoft Windows 11 Home, version `10.0.26300`, 64-bit, build `26300`; registry `DisplayVersion` is `26H2` and `UBR` is `10248` (the same registry still reports legacy ProductName text `Windows 10 Home`);
- `C:` reported as healthy NTFS by `Get-Volume`;
- `C:` and `E:` were fixed local disks (`Win32_LogicalDisk` DriveType 3) with no network provider, so no pre-existing mapped network drive was available for synthetic testing;
- the retained test suite creates, changes, and deletes no drive mappings.

Test coverage includes an ordinary synthetic NTFS file, CLI output without content disclosure, UNC-shaped and device-shaped input rejection, static junction rejection, injected volume-mapping classification including hostile Unicode and multiple mappings, fixture-collision preservation, rejection of a directory as the final file, a direct concurrent directory/junction substitution stress test, and a CLI process substitution test. The direct stress test is evidence for this build and host only: it requires at least one correct directory open, at least one reparse-point block, at least one completed substitution, no unclassified failure, and zero opens of the redirected wrong-length file. One passing run on this host reported `correct=10 reparse=20 missing=510 sharing=460 other=0 wrong=0 swaps=193`. The CLI test uses a redirected directory with no final file so a successful result cannot be the wrong file; one passing run reported `correct=14 reparse=16 missing=1 sharing=9 other=0 swaps=63`. Passing these tests is not a proof over all scheduler interleavings, Windows versions, or filesystems.

Real mapped-network-drive behavior remains untested. No pre-existing network-mapped drive was available for synthetic testing, and creating a controlled fixture would require creating, changing, and removing a drive-letter mapping, even if session-local and reversible; that would mutate the user’s host object-manager namespace. No genuinely disposable environment was available during this test: `WindowsSandbox.exe` is absent, Microsoft documents Windows Sandbox as unsupported on Windows Home, and the Docker daemon is unavailable. A properly isolated disposable VM or CI runner remains a possible avenue for future evidence. That scenario is therefore covered only by pure injected mapping-buffer tests and by the runtime requirement that exactly one harddisk-volume mapping exist. Junction targets in the substitution tests are local synthetic directories; because the expected defense blocks the reparse object before target traversal, this exercises the boundary decision but not the consequences of a network reparse target. Network traffic was not externally instrumented; no network target was created by the test suite. `pktmon filter list` failed with `Access is denied` on this non-elevated host, and connection-table observation without a permitted network fixture would not prove end-to-end mapped-drive behavior. These are evidence limitations, not successful end-to-end network proof.

## API references

Primary references consulted for this boundary include Microsoft documentation for `OBJECT_ATTRIBUTES`/`OBJ_DONT_REPARSE`, `NtOpenFile`, `FILE_OPEN_REPARSE_POINT`, `FILE_OPEN_NO_RECALL`, `RtlSetThreadPlaceholderCompatibilityMode`, `QueryDosDeviceW`, `DefineDosDeviceW`, `GetVolumeInformationByHandleW`, `CfRegisterSyncRoot`, `CfCreatePlaceholders`, file attribute constants, file-sharing mode behavior, byte-range locking, opportunistic locks, memory-mapped files, Volume Shadow Copy, and Cloud Files placeholder behavior, plus the `cloud-filter` placeholder-state implementation and the Rust standard library's Windows use of handle-relative opens and `OBJ_DONT_REPARSE` for recursive directory removal. Sparse or contradictory documentation is treated as a compatibility limitation rather than as proof of support.
