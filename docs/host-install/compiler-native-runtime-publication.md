# Native PR86 root-owned runtime publication and real compilation entrypoints

**Scope:** The immutable accepted Host-install PR86 revision
8c1307c1c60f6a465d3fda58fc20c9e160c31c45 and push artifact
17376465832 stay selected and unchanged. No wheel rebuild, repin, RPM
edit, source protocol change, or native operation from this document.

Native evidence:
- https://github.com/zog144/host-install/pull/86#issuecomment-7924056000
- https://github.com/zog144/host-install/pull/86#issuecomment-7924064627
- https://github.com/zog144/host-deploy/pull/73#issuecomment-7924070033

## Cause and corrected installer rule

The native installer set **umask 077** for private root evidence and
incorrectly kept it during creation of the copied Python 3.12 venv and
offline 26-wheel installation. The first inaccessible component for
UID970 and UID24201 was the root-owned compiler-installation/prefixes
directory at 0700. The interpreter was 0755 but pyvenv.cfg was 0600;
subsequent producer imports reached further unreadable packages.

**Private authorization/STATE/report creation remains umask 077**,
root-owned 0600/0700. During software publication only, isolate the
root-controlled venv and trusted offline pip commands in a subshell with
**umask 022**, root ownership, and explicit non-writable software modes.
Restore 077 immediately afterward. Verify actual modes rather than
assuming umask controls every wheel member. In particular verify:
- Runtime-only ancestor search: 0711 or 0755 when explicitly selected,
  preserving protected sibling custody and disallowing all group/other
  write.
- Runtime, bin, lib, lib64 and site-package directories: root-owned,
  searchable by UID970 and UID24201; ordinary software directories 0755.
- pyvenv.cfg and installed Python modules: readable by both service
  identities (typically 0644); interpreter and native executable
  extensions executable where required (typically 0755).
- Root-only Host STATE, private identity directory, key, authorization,
  installation selector, recovery records and protected configuration
  remain restricted exactly as independently selected. No application
  state in the runtime software tree.

On a **future unused prefix only**, after validating the exact wheelhouse
and native base interpreter, the supported shape is:

~~~bash
set -euo pipefail
umask 077
# Private records and protected output are prepared separately.
(
  umask 022
  # These paths must be proved real, root-owned and free of aliases/mounts.
  install -d -o root -g root -m 0755 \
    /var/lib/zog/compiler-installation/prefixes \
    /var/lib/zog/compiler-installation/prefixes/pr86-17376465832
  PY=/var/lib/zog/compiler-installation/prefixes/pr86-17376465832/runtime
  /usr/bin/python3.12 -I -B -m venv --copies --without-pip "$PY"
  if [ -L "$PY/lib64" ]; then
    [ "$(readlink "$PY/lib64")" = lib ]
    unlink -- "$PY/lib64"
  fi
  /usr/bin/python3.12 -I -B -m pip --python "$PY/bin/python" \
    --isolated install --no-index --no-compile \
    /EXACT/VERIFIED/PR86/WHEELHOUSE/*.whl
)
umask 077
~~~

Do **not** run that installation block on the existing native PR86 prefix.
The root-owned installed wheel bytes, 26/8333 distribution records and
the actual 10,589-entry native closure must remain unchanged.

## Actual native PR86: preserve completed repairs

Work already performed owner-approved search/read mode corrections:
four initial software ancestors plus 263 selected import paths.
Both the UID970 identity and UID24201 installed verifier probes passed.
Exactly 225 measured file modes/ctimes changed and the fresh
10,589-entry candidate matched independently predicted metadata;
byte hashes, sizes, inodes and distribution report did not change.

The additional concrete **37 unreadable producer files** are enumerated
in the original native evidence linked above. Thirty-two fail at their
root-owned 0600 file; five under the developer directory first fail
on its root-owned 0700 directory. The owner-approved minimal *proposed*
correction is exactly file 0600 to 0604 for each selected file and
the developer directory 0700 to 0705, with no write grants. No blanket
chmod, recursive operations, ACL assumptions, or repair until owner
authorizes actual path list and prior metadata. Rollback uses recorded
individual path/inode and original numeric mode, with a new inventory.
All repaired software files stay root-owned immutable.

## Verify the actual producer, not merely the top-level package

Before identity initialization or protected compiler opening:

1. Test the same executable using UID/GID970/970 and supplementary
   groups 972,973, cwd /, isolated Python -I -B, no PYTHONPATH and
   minimal PATH/LANG. Import identity_worker,
   host_identify.initialization and native cryptography Rust bindings,
   then perform the existing read-only STATE inspection. No worker
   prepare or identity key action.
2. Test actual PR73 producer child UID/GID24201/24201 and **empty**
   supplementary groups, cwd /, clean env, -I -B. Import the real
   image_build.__main__, portable_adoption._receipt_chain,
   portable_cli, first_fonts, compiler_baseline, shared_compilation
   and direct dependencies. Read all 37 exact files under the genuine
   site-package roots, including the developer files. Check six
   independently expected import origins and capability declaration.
3. Check the real command-line parser at
   python -I -B -m zog.image_build using plan-shared --help and
   build --help with deliberately nonexistent Project/config paths.
   Successful help is **not** approval or proof of actual build
   execution. Actual plan/build requires the protected Project,
   original compiler, current-installation, controller/grant and
   source receipt already selected by their owners.
4. Independently compare exact prior and corrected runtime inventories,
   preserve both, and select the final corrected candidate *before*
   current-installation selection, collect/verify or a compiler grant.

The new supplemental acceptance workflow downloads and verifies the
**existing immutable** artifact 17376465832 by SHA256 and 29/29 member
digests, installs it on disposable Amazon Linux 2023 using the corrected
software-umask boundary, then executes true dropped-credential entrypoints.
It does not rebuild, select or repin the release.

## Separate NSS/source-authority HOLD

Accepted PR86 compiler_installation_evidence.account() currently refuses
NSS passwd/group source order other than files and files systemd. Native
Amazon Linux 2023 has passwd/group **sss files**; local selected 24201 is
unique at present and sss-only lookups reported no user, but SSSD is
enabled/inactive. Zero records *now* do not prove no future remote
identity collision. Do not change nsswitch.conf, disable SSSD as a side
effect of installing software, or treat one-time negative lookups as
permanent identity authority. Require a distinct independently accepted
NSS policy correction or durable owner-selected exclusion before PR86
current-installation selection. The runtime permission repair cannot
close this separate gate.

## Pre-exec identity recovery remains protected

Native first prepare subprocess returned parent-side exec EACCES. Exact
readback under the current runtime and STATE operations locks found the
original canonical authorization and one generic recovery hold;
identity directory entirely empty (including hidden names), no pending
identity directory, no durable consumption/binding or runtime projection.
This supports a clean pre-exec case, not blanket permission to erase a
hold. Only after the reviewed root administrative operation is expressly
authorized, archive the exact hold using same-dir rename-no-replace
under original locks and independent recheck, fsync/readback and perform
one retry of the unchanged authorized state-initialize. Retain prior
hold evidence, selected Host UUID and original STATE. New failure
requires another independently reconciled recovery; no automatic clear.

No new source recovery API, unauthorized native execution or new
identity key is introduced here.
