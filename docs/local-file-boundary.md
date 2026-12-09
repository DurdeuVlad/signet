# Windows local file boundary

Status: implementation evidence and limits for the `inspect-path` boundary introduced for issue #129.
Audience: maintainers reviewing or reusing the boundary in later inspection and hashing work.

## Contract

`open_read_only` accepts a Windows absolute drive-letter path to one ordinary local file and returns a read-only file handle. It does not read file contents. The CLI command `signet inspect-path PATH` exposes this as a diagnostic boundary and reports only the classification and reason, never file data.

The boundary fails closed rather than falling back to a race-prone path open. `supported` means only that the tested open sequence produced a handle whose metadata is consistent with an ordinary non-reparse, non-device, non-offline local file. It is not a trust, integrity, privacy, or availability guarantee for the file contents.

The diagnostic CLI emits key/value lines with `operation`, `status`, and either `access`/`contents-read` or `reason`. Exit codes are 0 for supported, 2 for invalid input, 3 for a blocked path, and 6 for unsupported host or filesystem behavior. This is a narrow human diagnostic surface, not yet the versioned JSON result envelope planned for the full system contract.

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

The drive letter is resolved once with `QueryDosDeviceW`. The result must contain exactly one target matching `\Device\HarddiskVolume<N>`, where `<N>` is ASCII decimal. Zero, malformed, hostile Unicode, multiple, redirector, or otherwise ambiguous mappings are unavailable, unsupported, or blocked as appropriate. The production implementation never writes a drive mapping. The opt-in live evidence test uses `DefineDosDeviceW` once to create an exact, session-local `\Device\LanmanRedirector` link on a dynamically probed unused letter with `DDD_RAW_TARGET_PATH | DDD_NO_BROADCAST_SYSTEM`; a guard removes only that exact target with `DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE`. This is not `net use`, does not contact or start a server, and does not write persistent user drive configuration. On Windows XP and later a non-LocalSystem caller's local MS-DOS device names are local to the logon session. The test is ignored by default because it temporarily changes that namespace. Drive-letter creation is not an atomic create-if-absent operation, so the probe-then-create sequence cannot exclude a same-session collision by another process; the exact post-create target check and exact-match removal limit but do not eliminate that race. A hard process kill can also leave the session-local link behind; manual exact removal is then required because the guard cannot cover termination.

A `\Device\HarddiskVolume<N>` name is a namespace decision, not proof of a physical disk. Virtual disks, storage filters, and OS-managed layered filesystems can still be underneath. The boundary opens the volume root through the global object-manager alias `\\?\GLOBAL\GLOBALROOT<target>\` rather than the user-controllable drive-letter link. On the test host this path opened successfully; because this root namespace composition is sparsely documented, failure is treated as `unsupported` rather than replaced by a path-based fallback.

After the volume root opens, `GetVolumeInformationByHandleW` must succeed and report `FILE_SUPPORTS_REPARSE_POINTS`; otherwise the boundary returns `unsupported`. This deliberately narrows the supported filesystem floor instead of assuming that every filesystem implements the same reparse and attribute behavior. The flag is still only a reported capability, not proof of correct filter behavior or a physical local backend.

## Reparse and race behavior

Each path component is opened relative to the already-open parent handle with `NtOpenFile`, `FILE_OPEN_REPARSE_POINT`, `FILE_OPEN_NO_RECALL`, and synchronous I/O. `OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE` is requested on the object attributes, and opened handles are then checked for reparse, device, offline, recall, and virtual attributes plus the expected file-versus-directory type. The open is type-neutral because the interaction of `FILE_OPEN_REPARSE_POINT` with `FILE_DIRECTORY_FILE` or `FILE_NON_DIRECTORY_FILE` is not documented clearly enough to rely on; object type is therefore enforced after each handle opens.

The design mirrors the principle used by Rust's Windows recursive directory removal and capability-style `openat` designs: resolve through object handles rather than repeatedly trusting a mutable path string. Rust's removal code retries without `OBJ_DONT_REPARSE` when that flag is unsupported; this boundary deliberately does not downgrade because silent traversal would violate the fail-closed contract. It does not copy those implementations because neither exposes the exact read-only file-boundary contract needed here.

`OBJ_DONT_REPARSE` is documented generically for object attributes, but Microsoft does not publish a complete user-mode compatibility contract for every filesystem and Windows version when used through `NtOpenFile` with a filesystem `RootDirectory` handle. It is therefore defense in depth, not the only check. `FILE_OPEN_REPARSE_POINT` and post-open attribute validation remain required. If the API rejects the parameter combination, the boundary reports `unsupported`; if it is silently ignored by an untested filesystem, that is a residual compatibility risk.

Two simpler alternatives were rejected. `CreateFile3` with `FILE_FLAG_DISALLOW_PATH_REDIRECTS` is documented only for Windows 11 24H2/Server 2025 and later, still starts from a mutable path rather than an anchored parent handle, and does not document protection against replacement of an ordinary ancestor during resolution. `cap-std` is the maintained capability-filesystem comparison point, but adopting it would add a larger dependency surface for a Windows path whose exact reparse, cloud-placeholder, no-recall, and volume-mapping policy is not the crate's exposed contract. The Rust standard library's Windows recursive removal implementation is the closer provenance for handle-relative `NtOpenFile` use, with the stricter no-downgrade difference described above.

## Cloud and filter limits

The calling thread temporarily uses `RtlSetThreadPlaceholderCompatibilityMode(PHCM_EXPOSE_PLACEHOLDERS)` so cloud-placeholder reparse, sparse, and offline characteristics remain visible even when Windows would otherwise disguise them for this application, then restores the prior mode. Microsoft notes that most applications see exposed placeholders by default, so this is deliberate defense in depth rather than proof that the process was previously disguised. The maintained Rust `cloud-filter` crate uses the same scoped expose-and-restore pattern when querying placeholder state. This API is documented for Windows 10 version 1709 and later; older Windows versions are outside the tested support floor.

`FILE_OPEN_NO_RECALL` is not a guarantee that no filesystem filter, cloud provider, antivirus, indexing service, or the kernel will perform network activity. In particular, opening or querying metadata can invoke OS-managed filters even when application code performs no read. Cloud placeholders are expected to fail closed as reparse objects when exposed, but real end-to-end behavior remains untested: Microsoft documents `CfCreatePlaceholders` as requiring a path under a registered sync-root tree, while `CfRegisterSyncRoot` performs provider registration that this workspace prohibits. No supported way to create a real cloud placeholder without such a root was found. The boundary also cannot stop activity independently performed by the operating system or other programs.

## Threat model exclusions

This is a path-resolution boundary, not a security boundary against a compromised operating system, malicious kernel or filesystem filter, elevated attacker, or another process running with equivalent user authority. It does not isolate file contents from mutation after a handle opens, does not prove that a harddisk volume is physically local, and does not provide confidentiality. It performs no credential, token, PIN, certificate, network-share authentication, upload, or signing operation.

Share mode intentionally omits delete sharing. Rename and replacement of path components can still race outside the opened object chain. Handle-relative resolution prevents a renamed parent path from silently substituting a different parent object after that parent has been opened, but this is empirical behavior for the tested platform, not a kernel atomicity proof for every schedule or filesystem.

## Test evidence and limits

Tests use only synthetic files under uniquely allocated directories named `signet-boundary-<pid>-<name>-<attempt>` in the Windows temporary directory. They do not touch user documents or personal folders outside the authorized temporary-fixture location. Because recursive deletion of computed Windows paths is prohibited in this workspace, test directories are intentionally left in place; no pre-existing collision path is overwritten or removed.

Verified host context for the current evidence:

- Microsoft Windows 11 Home, version 10.0.26300, build 26300, display version 26H2, UBR 10248 (`Get-CimInstance`/`Get-ComputerInfo`; the registry product name on this host still says Windows 10 Home);
- `C:` reported as healthy NTFS by `Get-Volume`;
- drive letters `Q:` through `Z:` were unused before the live test; the test selected `Z:`, and after exact removal `QueryDosDeviceW` again failed with `ERROR_FILE_NOT_FOUND` for every letter in that range.

Test coverage includes an ordinary synthetic NTFS file, CLI output without content disclosure, UNC-shaped and device-shaped input rejection, static junction rejection, injected volume-mapping classification including hostile Unicode and multiple mappings, fixture-collision preservation, rejection of a directory as the final file, an IPv4 TCP-table positive control using a loopback connection, a direct concurrent directory/junction substitution stress test, and a CLI process substitution test. The ignored live evidence test is run explicitly with `cargo test --locked --test cli session_local_redirector_drive_link_is_blocked_before_network_access -- --ignored --exact --nocapture`; CI runs the same command after the ordinary test suite. The direct stress test is evidence for this build and host only: it requires at least one correct directory open, at least one reparse-point block, at least one completed substitution, no unclassified failure, and zero opens of the redirected wrong-length file. One passing run on this host reported `correct=14 reparse=10 missing=500 sharing=476 other=0 wrong=0 swaps=195`. The CLI test uses a redirected directory with no final file so a successful result cannot be the wrong file; one passing run reported `correct=18 reparse=16 missing=2 sharing=4 other=0 swaps=51`. Passing these tests is not a proof over all scheduler interleavings, Windows versions, or filesystems.

Live object-manager evidence now covers one exact temporary session-local `\Device\LanmanRedirector\;Z:0\192.0.2.1\signet-fixture` drive link: `signet inspect-path Z:\signet-fixture-file.txt` exited 3 with `status=blocked` and `reason=non-local-volume`. During the child-process probe the test watched the IPv4 TCP connection table for any connection whose remote address was 192.0.2.1, regardless of remote port, and observed none; a separate user-mode loopback positive control proved that the table parser can observe a real TCP connection, although it did not prove that every kernel redirector connection is represented in that table. PowerShell `Get-NetTCPConnection` also returned no rows for 192.0.2.1 after the run. This is not a server-backed `net use` drive: no server existed, no SMB negotiation or authentication occurred, and persistent mappings, DFS/WebDAV/NFS redirectors, and credential behavior remain untested. The TCP table is external to the inspected child process but is not packet capture; it does not prove the absence of UDP, kernel-internal, filter-driver, or asynchronously later network activity. On this non-elevated host `pktmon filter list` failed with `Access is denied`, so packet-level tracing remains unsupported. Junction targets in the substitution tests are local synthetic directories; because the expected defense blocks the reparse object before target traversal, this exercises the boundary decision but not the consequences of a network reparse target. These are evidence limitations, not successful end-to-end network or cloud-provider proof.

## API references

Primary references consulted for this boundary include Microsoft documentation for `OBJECT_ATTRIBUTES`/`OBJ_DONT_REPARSE`, `NtOpenFile`, `FILE_OPEN_REPARSE_POINT`, `FILE_OPEN_NO_RECALL`, `RtlSetThreadPlaceholderCompatibilityMode`, `QueryDosDeviceW`, `DefineDosDeviceW`, local/global MS-DOS device namespaces, `GetTcpTable2`/`MIB_TCPROW2`, `CfRegisterSyncRoot`, `CfCreatePlaceholders`, `GetVolumeInformationByHandleW`, file attribute constants, and Cloud Files placeholder behavior, plus the `cloud-filter` placeholder-state implementation and the Rust standard library's Windows use of handle-relative opens and `OBJ_DONT_REPARSE` for recursive directory removal. Sparse or contradictory documentation is treated as a compatibility limitation rather than as proof of support.
