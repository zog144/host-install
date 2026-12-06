# Runtime verification during archive recovery

The selected recovery role verifies the entire approved runtime at every
existing role guard. Each verification reads and SHA-256 hashes every selected
file again. Process identity, namespace identity, grant expiry, current
authority, original application and signer custody, and the owner journals
retain their existing checks and operation boundaries.

## One bounded directory traversal per verification

`archive_ack_recovery_role._verify_runtime_files` visits sorted inventory paths
using directory descriptors. Siblings share the already-open ancestor chain
within that one verification. Each directory is opened without following
symlinks and checked against the existing root-ownership and write-permission
rules. Each file is opened relative to its held parent, read through a reusable
buffer, and compared with its approved digest. Its descriptor metadata before
and after reading must match its current named entry.

Before leaving each subtree, the verifier checks that the held directory still
has its protected identity and occupies the same name under its held parent.
It closes that directory before moving to a different subtree. Ancestor
directory size, timestamps and link count are not pinned: unrelated activity
above the runtime does not invalidate verification by changing those fields.

The temporary descriptor chain is bounded by path depth, rather than the number
of files or directories. Inventories with paths longer than the internal
32-component optimization bound use the original per-file verification. An
`EMFILE` or `ENFILE` during the traversal closes all temporary descriptors and
retries the complete inventory with the original verifier. The optimization
therefore does not require increasing an installation's descriptor limit.

Every descriptor is closed before the verification returns, including on
failure. The initial role guard then performs its existing inherited-descriptor
check. No directory handle, file hash or successful validation is retained for a
later guard or invocation. The runtime and grant schemas are unchanged.

The supervisor continues to admit the complete readonly runtime and exact
critical companion bytes before imports. The traversal is a sequence of
filesystem observations, not an atomic filesystem snapshot; it uses that same
existing runtime and trusted-Host execution model.

## Verification

`tests/test_archive_recovery_runtime.py` exercises actual file reads and hashes,
changed bytes and paths, symlink and permission refusals, descriptor cleanup,
bounded traversal and fallback. Its portable lane explicitly substitutes
ownership observations for a local fixture; the root lane uses actual protected
filesystem ownership. Neither alone establishes full service-manager recovery.

The existing recovery matrix also exercises owner, signer and application
interoperation. The complete `archive-recovery-integration.yml` fixture selects
an exact companion supervisor and exercises one original delivery followed by
two separately approved recovery invocations. Performance comparisons must use
the same inventory and retain all byte hashes and recovery assertions; report
local profiling separately from actual hosted or native recovery durations.
