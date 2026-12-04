"""Owner-fenced upgrade from the retained active single-edge issuer helper.

Requires independently approved original anchor bytes, no service start.
Native operator must exclude all activation, mount and privileged writers
through completion. The original helper deployment record and backups are
never rewritten. A partially installed lineage helper refuses startup.
"""
import argparse
import json
from pathlib import Path
import subprocess

from . import issuer_guard_deploy as old
from . import issuer_guard_lineage as guard
from . import compiler_controller_versioned_install as installer

HELPER_SHA256="824f6a7d2cf0ac00421d618992b15ab68d66025003a796884674365cc2e03e62"
PREVIOUS_POLICIES=frozenset((
    "4a1bf57251f80763f0288fa512d059135225fc40c7254b98df0b907592f3c91c",
    old.POLICY_SHA256,
))
SCHEMA="zog-issuer-lineage-upgrade-v1"


def _bytes(obj):
    return (json.dumps(obj,sort_keys=True,separators=(",",":"))+"\n").encode()


def _retain(path,raw):
    if path.exists() or path.is_symlink():
        old.require(old._read(Path("/"),path,expected_mode=0o400)==raw,
                    "conflicting retained lineage upgrade evidence")
    else:
        old._exclusive(path,raw,0o400)


def _read(path,mode=None):
    return old._read(Path("/"),path,expected_mode=mode)


def upgrade(anchor_file,expected_sha256,*,runner=subprocess.run):
    """One-way reviewed successor; retry only the same approved anchor.

    Restoring the old helper while a successor remains selected is unsafe;
    compiler rollback uses the new helper and unchanged protected baseline.
    No helper downgrade is authorized here.
    """
    old.require(__debug__,"optimized Python not permitted")
    guard.digest(expected_sha256)
    anchor_raw=_read(Path(anchor_file),0o600)
    old.require(guard.sha(anchor_raw)==expected_sha256,"independently approved anchor digest differs")
    anchor=guard._json_strict(anchor_raw)
    helper=old._source_file("issuer_guard_lineage.py")
    original,previous,policy=old._source_tuple()
    old.require(guard.sha(helper)==HELPER_SHA256 and guard.sha(policy)==guard.POLICY_SHA,
                "lineage source or policy differs from reviewed bytes")
    root=Path("/")
    installer._require_root(root)
    with installer._lock(root):
        old._inactive(root,runner)
        directory=old.ROLLBACK
        baseline=_read(old.BASE/"baseline.json")
        guard.validate_anchor(anchor,baseline)
        deployment=_read(directory/"record.json",0o600)
        record=old._record(root)
        old.require(guard.sha(deployment)==anchor["deployment_record_sha256"]
                    and record["state"]=="active"
                    and record["baseline_sha256"]==guard.sha(baseline)
                    and record["replacement_sha256"]==old.SUCCESSOR_SHA256
                    and record["policy_sha256"] in PREVIOUS_POLICIES
                    and record.get("native_issuer_accepted") is False,
                    "original active helper deployment differs")
        old.require(_read(directory/"original-guard.py",0o400)==original
                    and _read(directory/"approved-successor.py",0o400)==previous,
                    "retained original helper evidence differs")
        previous_policy=_read(old._policy_backup(directory,record),0o400)
        old.require(guard.sha(previous_policy)==record["policy_sha256"],
                    "retained previous policy differs")
        # Verify the exact actual predecessor before any helper change.
        # Verify the actual original snapshot/backing identity here. The
        # original read-only mount checks run in the service mount namespace
        # at every startup; a stopped operator process may have a different view.
        # Live serving unit must be the pinned historical anchor, not R5/Fonts.
        actual=guard.snapshot()
        tip=guard.verify_lineage(actual,guard._json_strict(baseline),anchor)
        old.require(tip==anchor["release_id"],"upgrade requires actual historical serving predecessor")
        path=directory/"lineage-upgrade.json"
        intent=dict(schema=SCHEMA,state="staged",anchor=anchor,
                    anchor_sha256=expected_sha256,helper_sha256=HELPER_SHA256,
                    policy_sha256=guard.POLICY_SHA)
        active=dict(intent,state="active")
        live=old.BASE/"guard.py";policy_path=old.BASE/old.POLICY_FILE
        existing_helper=_read(live,0o444);existing_policy=_read(policy_path,0o444)
        if path.exists() or path.is_symlink():
            retained=guard._json_strict(_read(path,0o600))
            old.require(retained in (intent,active),"conflicting lineage upgrade")
            for name,raw in (("lineage-anchor.json",anchor_raw),
                             ("lineage-previous-record.json",deployment),
                             ("lineage-previous-helper.py",previous),
                             ("lineage-previous-policy.py",previous_policy),
                             ("lineage-approved-helper.py",helper),
                             ("lineage-approved-policy.py",policy)):
                old.require(_read(directory/name,0o400)==raw,"retained lineage evidence changed")
            if retained==active:
                old.require(existing_helper==helper and existing_policy==policy,
                            "active lineage upgrade files differ")
                return active
            old.require(existing_helper in (previous,helper)
                        and existing_policy in (previous_policy,policy)
                        and (existing_helper!=helper or existing_policy==policy),
                        "interrupted helper upgrade differs")
        else:
            old.require(existing_helper==previous and existing_policy==previous_policy,
                        "installed predecessor helper/policy differs")
            for name,raw in (("lineage-anchor.json",anchor_raw),
                             ("lineage-previous-record.json",deployment),
                             ("lineage-previous-helper.py",previous),
                             ("lineage-previous-policy.py",previous_policy),
                             ("lineage-approved-helper.py",helper),
                             ("lineage-approved-policy.py",policy)):
                _retain(directory/name,raw)
            old._exclusive(path,_bytes(intent),0o600)
        old._inactive(root,runner)
        if existing_policy!=policy:old._atomic(policy_path,policy,0o444)
        if existing_helper!=helper:old._atomic(live,helper,0o444)
        old.require(_read(live,0o444)==helper and _read(policy_path,0o444)==policy,
                    "installed lineage successor differs")
        old._inactive(root,runner)
        old.require(_read(old.BASE/"baseline.json")==baseline and
                    _read(directory/"record.json",0o600)==deployment,
                    "original baseline or deployment changed")
        old._atomic(path,_bytes(active),0o600)
        return active


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--anchor",required=True,type=Path)
    p.add_argument("--expected-anchor-sha256",required=True)
    args=p.parse_args(argv)
    print(json.dumps(upgrade(args.anchor,args.expected_anchor_sha256),sort_keys=True))


if __name__=="__main__":main()
