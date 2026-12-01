# Resident B #44 B2 — two-wheel signed successor evidence reader

Source-only candidate stacked on historical PR25. The original resident_b_evidence_handoff.py remains byte-for-byte unchanged. New module resident_b_two_wheel_evidence.verify accepts the distinct v2 handoff schema and independently pinned four Ed25519 keys (selection, installed-byte observer, mount observer, installer). Every claim carries the same exact Host/installation/operation/generation/root manifest, slot and distinct root/STATE/APPLICATIONS PARTUUID and device identities, including STATE and APPLICATIONS filesystem UUIDs. Protected pins include the exact installer envelope digest, corrected distinct Boot A predecessor and original compiler receipt/Project/operation. Each signed installer receipt commits to the three other signed envelopes, four actual wheel archive hashes and 29 stage receipt commitments.

The reader consumes archive bytes and installed RECORD bytes for box-control, root-control, image-build and dbus-next. It checks exact source blob/mode and rights bytes for the two controllers, distinct RECORD ownership, archive RECORD hashes/sizes, installed RECORD hashes/sizes against archive members and the signed root-owned installed inventory, exact selected controller script and entrypoint, metadata dependencies, no aggregate/overlapping or unrecorded controller files. It reconciles the actual producer observation schema with its two RECORD inventories and ownership map. Separate signed stage observations bind original canonical package receipt bytes and dependency-edge receipt hashes to the 29-node reviewed graph; stage output-manifest digest is a signed reference, not independently parsed canonical Build Record evidence. The runtime claims bind the two interpreter paths, versions, SOABI, isolated sys.path, effective import origins, selected launcher digests and the measured ELF interpreter/SONAME/DT_NEEDED graph to the same installed inventory. Mount observation must preserve root read-only, distinct STATE/APPLICATIONS and inert unit. No result authorizes installation, generation, boot, service, rollback or submission.

The native observer must independently measure full inventory including alias/symlink and physical ownership, ELF loader closure and actual import origins, canonical package receipt provenance and immutable rootfs manifest relationship, Host launcher bytes and service-visible runtime, live kernel storage and STATE/APPLICATIONS, and authenticate protected pins and signer custody. This reader is a source reconciliation predicate, not that observer. It does not accept opaque receipt hashes as proof of native provenance. The exact producer source CI fixture is used for controller source bytes and observation; dependency wheels, ELF, storage, receipt bytes and signatures are synthetic. No actual native wheels or corrected Boot A generation available. The dependency recipes currently still use installer without --no-compile-bytecode; any unrecorded dependency namespace bytecode is rejected here, so producer must reconcile before native installation. New strict archive/member format and stage-claim envelope need cross-owner review against actual native outputs. Historical input reader remains available. Native HOLD.

## #44 follow-up — canonical stage binding v3 (2026-11-30)

Supersedes the draft v2 successor above, not the historical
resident_b_evidence_handoff.py v1. Exact image-build producer
3312bbbdd30f8302ee67d1a7065360b4dc05d253. The four reviewed source pins and
29-stage DAG remain distinct from any native acceptance.

Actual CI artifact 15412063174, run 46493042874, ZIP SHA256
5065b00c797fee9fa110ef6cbd9f01681151da4c1c69b791def91539e50ba4b7
was downloaded independently. The new runner-only audit exercises the
same wheel/RECORD verification predicate on the four original ZIP
archives, 227 raw installed RECORD members (62 box, 36 root, 99
image-build, 30 dbus-next), unmodified runner launchers, normalized
metadata and the exact ownership map. It verifies exact archive hashes,
source blobs/rights, original RECORD hashes/sizes, archive member bytes,
entry points and raw installed RECORD relationships. It does not rewrite
runner script or RECORD bytes. Archive evidence reconstructs a member
byte map; full actual installed mode/uid/gid evidence is absent, so modes
are source/expected fixture values, not physical observation. All four
known artifact archives are refused by the native wheel predicate; no
signed native handoff is built from this fixture. The short-retention
artifact CI lane is separate from durable synthetic regression jobs;
after expiry it must be explicitly repinned or retired, never silently
replaced with rebuilt/repacked bytes. No compiled artifacts committed.

The v3 signed selection and installer claim now carry a separate
independently pinned canonical bridge commitment. The selection also
carries original generation record/project/host pins and the corrected
Boot A and original compiler/operation admission pins. Each signed
package claim carries the identical bridge commitment and exact stage
observation (membership, receipt/output-inventory digests, recipe
fingerprint, package identity, canonical output/result references and
transitive dependency identities/bindings) in addition to the original
direct signed receipt DAG and actual wheel archive commitment. The
consumer additionally requires the original canonical manifest bytes
and all 29 original canonical package receipt bytes. It recomputes
generation ID from manifest inputs; matches manifest raw digest, record
and producer identities; verifies exact source targets and runtime vs
reachable-build-only membership; compares every canonical receipt and
output inventory, provenance uniqueness, identities and dependency
closure. It matches runtime receipts to manifest packages, regular usr
file digests and modes to the complete signed installed file map,
exclusive canonical stage ownership to each of the 227 wheel RECORD
paths, Host package outputs to their stage, and native OpenSSL/SQLite
dependency targets to their canonical stage. Composed Info index is
handled as producer contract specifies. No build-only stage is fabricated
as an installed package. The destination signed context remains the same
Host/installation/operation/generation/STATE/APPLICATIONS/slot across
all claims; producer Project/Host, original compiler Project/Host and
destination Host are different roles and never inferred equal.

Namespace checks now reject module siblings, ABI-extension shadows,
stdlib shadows, unrecorded selected package members, aggregate and
import-path hooks, uninspected import ZIPs and import ancestry symlinks.
Require ordered isolated sys.path, the canonical python3 alias, both
Python versions' _ssl/_sqlite3/_hashlib origins, Host cryptography's
_rust native extension, complete observed extension roots and resolved
ELF graph, shared selected OpenSSL linkage and canonical native library
ownership. The negative fixtures re-sign incorrect stage/record/recipe/
dependency/producer/compiler claims, add shadow paths and remove native
extension/file/root/edge evidence. The reader compares signed reports
and canonical bytes: it does not execute imports, parse actual ELF bytes
or authenticate physical mounts.

Native prerequisites are still HOLD. Protected caller must run the
exact independently reviewed producer bridge observe() against reopened
canonical Build Record, actual original recipe directory and independently
selected generation/manifest digest (not a submitted JSON shape), and
independently authenticate the original compiler signed receipt and
protected original operation evidence, plus corrected Boot A manifest/
archive/package receipts using native admission. The consumer pins
those readback commitments; it does not substitute for the producer's
canonical store verifier or prove an operation by its UUID. Native
original wheel archives must be retained at build time; actual native
ELF, symlink/physical ownership, installed Host launchers, service and
storage evidence must be acquired under independent custody. CI bridge/
manifest/receipt/ELF and signer inputs remain synthetic. No native build,
install, boot, rollback, service or submission authorized.

## #44 narrow setuptools startup policy and earlier runner refusal (v4)

The independently reviewed v3 draft is superseded by v4, not the historical
v1 reader. The producer's exact selected resident312-setuptools-final
stage remains 82.0.1 with source SHA256 7d872682c5d01cfde07da7bccc7b65469d3dca203318515ada1de5eda35efbf9.
Published reference wheel SHA256 a59e362652f08dcd477c78bb6e7bd9d80a7995bc73ce773050228a348ce2e5bb
is a CI/reference input, not native source provenance. Its 151-byte
distutils-precedence.pth, _distutils_hack/__init__.py and override.py
bytes are independently pinned in resident_b_setuptools_hook.py. The
sole exception is CP312 site-packages/distutils-precedence.pth, root
owned 0644, with exact reviewed bytes, both exact shim files, and
complete selected setuptools archive and installed RECORD reconciliation.
No other .pth, shadow module, extra shim, bytecode or alternate origin is
accepted. Require the canonical resident312-setuptools-final stage to own
all the selected wheel RECORD paths and no unrecorded site members.
The v4 installer separately commits the setuptools archive digest, and
the selected signed stage and installed observation commit the same
digest and installed RECORD hash; the four controller/dependency wheels
and their original observation remain distinct.

Require an independently observed controller startup probe from the
selected interpreter with -I -B, normal site processing, no
SETUPTOOLS_USE_DISTUTILS override, selected shim already loaded, exactly
one DistutilsMetaFinder ahead of the three standard finders, and
distutils resolving to the selected setuptools/_distutils origin.
This comparison does not execute the hook or prove physical startup:
the native protected observer must verify actual wheel/RECORD, complete
import ancestry, exact bytes and effective launch environment before
executing the selected probe. Do not infer safe service launch from
-I alone. No change to native launcher or service activation authority.

The producer's present setuptools installer command omits
--no-compile-bytecode. Proposed explicit joint policy: retain the
original source-built wheel and hook, add --no-compile-bytecode to the
selected setuptools install recipe (as for the two earlier dependencies).
Do not remove the hook, rewrite RECORD, substitute published PyPI wheel
for native source output, allow all .pth or trust stale compiled shim
bytecode. Image-build owns that recipe correction and re-review; until
then the existing producer may produce an inventory that the reader
properly refuses. The CI-only tool runs the exact producer build/test
commands on the SHA-pinned original source with runner interpreter;
install compares the original recipe and the explicitly proposed
no-compile variant, with adapted runner prefix. It probes an empty venv
using the actual selected installed bytes and normal fresh startup.
The 29-stage signed fixtures incorporate the actual source-built
setuptools archive, RECORD and measured runner startup; other native
stage, mount, ELF and signer evidence remains synthetic. Native
admission still requires actual original source-built wheel custody,
canonical Build Record, actual full runtime and independently observed
startup on the destination. Producer review and recipe adjustment
are outstanding.

Earlier four-wheel artifact 15412682978 (61de99b6), ZIP SHA256
1bc233e2c31ac6439c3b039977cceb746fef319dd3848bde2b05ca0e7e7aaebd,
also independently retrieved. All four known archive hashes are now
explicitly refused by the native predicate before RECORD/launcher
validation; the dedicated actual artifact job tests the original bytes
for each. Latest four and older original two denial unchanged.
The denial list is conservative, not a proof of provenance: deterministic
native builds might match runner bytes, in which case hold for reviewed
provenance-based handling, never silently promote CI outputs.
Both artifact jobs depend on original seven-day retained bytes, with
explicit repin/retirement required on expiry. No binaries committed.

## 2026-12-01 — corrected producer selection (v4)

The exact selected producer is now a31bcd0038357354fd9e593b48d20af3a61ff617.
Its corrected test checks the exact outer setuptools metadata and RECORD,
all vendored members, and the three pinned startup files. Its install
command explicitly disables bytecode compilation. The consumer no longer
substitutes test policy or installation options, nor expects the former
recipe to fail. CI adapts only interpreter path, install prefix and ABI
path; native configure remains unexecuted. The exact producer's _materialize_one rejects its inherited setuptools
license.py with ImageBuildError("unsupported license record"): missing
expression, scope, components, patches. The signed regression fixture
therefore uses a domain-separated synthetic digest over exact selected
recipe and license bytes, NOT Package.fingerprint. The separate
canonical-recipe-admission CI job invokes actual materialization without
substitutions and must pass before the actual canonical recipe join is
accepted. Image-build owns this correction; do not silently fill in
licensing fields or bypass validation. Other stage receipts and the
independent Build Record store are synthetic; the native caller must
run the selected producer bridge on actual protected records and recipe
snapshot.

The original corrected-producer runner ZIPs are selected by exact ID and
SHA256: four-wheel artifact 15491939314, CP312 setuptools 15492635615,
CP313 setuptools 15492725513. Each setuptools archive retains 439 RECORD
members including 180 vendored members, no bytecode, identical original
installed RECORD and measured startup observation. The runner-only audit
uses the actual v4 setuptools byte predicate, without constructing a
signed native handoff. Its reconstruction of file ownership/modes is a
byte-verification fixture, not measurement of native installation.
The original four-wheel predicate still requires all 227 owners and
original runner launcher bytes. All previously denied runner wheel hashes
remain denied. Known new runner and reference setuptools archives are
explicitly denied by the signed reader, separately from the shared
runner-only predicate. This digest check is conservative defense in depth,
NOT proof of native origin for any other archive. Native inputs still
require independently authenticated original source/build custody,
canonical generation and stage bridge, original compiler operation,
corrected Boot A and destination physical evidence; a matching runner
digest needs explicit provenance reconciliation, not bypass.

No change to v4 wire schema, historical v1 reader, activation flags, or
Fonts Milestone A dependencies. Short-lived artifact tests require the
original ZIPs until their reviewed retirement or repinning.

## 2026-12-01 — canonical license-schema correction

Selected producer 137f7103f21a8165369526310c3cb1ebed648b77. Ten license
records now materialize without changing unresolved rights status. The
consumer pins the complete independently supplied 29-stage source map
and CI regenerates it using the actual producer materializer on both
Python versions, comparing graph, membership, license disposition and
all fingerprints. Signed regression manifests now use only these real
fingerprints; the native reader refuses any different recipe map even
if re-signed. Other fixture stage outputs, records, keys, ELF and mount
claims remain synthetic. The existing retained a31bcd00 wheel artifacts
are deliberately reused for unchanged wheel build/test/install policy,
not evidence of new native identities. No new native or redistribution
approval, no Fonts dependency.
