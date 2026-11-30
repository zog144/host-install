"""Explicit local retained-Host installation on root-directory STATE.

No registrar signature, mount, identity generation, migration or service start.
The protected selection and actual legacy key proof precede every mutation.
"""
from contextlib import ExitStack
import argparse
import copy
import hashlib
import json
import os
from pathlib import Path
import stat
import uuid

from . import retained_managed_identity as identity
from . import retained_migration_executor as migration
from . import retained_migration_live as native_migration
from .state_contract import (ACCOUNTS, CONFIG, PATHS, PROFILE, canonical, decode,
                             digest, fields, identifier, require, sha, validate)
from .state_inspect import (accounts_match, directory, load_configuration,
                            metadata, _mount, assess_root_directory, mounts, topology)
from .state_io import ensure_directory, lock, publish, raw, rename_new
from .state_provision import prepare_tree, prepared_layout

SELECTION = "/var/lib/zog-host-install/nonresident-selection"
INTENT = "installation-intent.json"
KIND = "zog-retained-nonresident-installation-v1"
NAMES = ("accounts.json", "installation.json", "bootstrap.json")


def check(ok, message):
    require(ok, "nonresident-installation", message)


def selection_checked(value):
    fields(value, "schema kind host_id fingerprint source_uid source_gid "
           "root_partuuid root_filesystem_uuid root_filesystem_type "
           "root_retention_verified registries control_authority")
    check(type(value["schema"]) is int and value["schema"] == 1 and
          value["kind"] == KIND, "unsupported selection")
    for k in ("host_id", "root_partuuid", "root_filesystem_uuid"):
        identifier(value[k])
    sha(value["fingerprint"])
    check(all(type(value[k]) is int and 0 < value[k] < 2**32-1
              for k in ("source_uid", "source_gid")), "invalid retained owner")
    check(value["root_filesystem_type"] in ("xfs", "ext4") and
          value["root_retention_verified"] is True, "retained root required")
    # Registry configuration may be selected in advance, but it is not a
    # station signature, grant, approval receipt or prerequisite for STATE.
    check(type(value["registries"]) is list and len(value["registries"]) <= 1,
          "select standalone or the one retained control registry")
    return value


def build_bundle(selection, *, installation_id, state_id, record_id, authorization_id):
    """Pure projection; the four UUIDs are allocated by the local transaction."""
    s = selection_checked(selection)
    marker = dict(schema=2, kind="zog-state-directory", backing_root="/",
                  installation_id=installation_id, state_volume_id=state_id,
                  partition_partuuid=s["root_partuuid"], filesystem_uuid=s["root_filesystem_uuid"],
                  account_profile=PROFILE)
    accounts = copy.deepcopy(ACCOUNTS)
    installation = dict(schema=2, kind="zog-host-installation", record_id=record_id,
        installation_id=installation_id, operation="migration", installation_mode="non-resident",
        installer_recorded=dict(account_profile=PROFILE, accounts_sha256=digest(accounts),
            marker_sha256=digest(marker), state_schemas=dict(identity=1,trust=1,control=1,controller=1),
            host_os=dict(management="externally-managed",boot="externally-managed",
                         root_filesystem="externally-managed")),
        security=dict(secure_boot="not-assessed", measured_boot="not-assessed",
                      remote_attestation="not-implemented"))
    bootstrap = dict(schema=1, kind="zog-host-bootstrap", profile="state-contract-v1",
        installation_id=installation_id, configuration_revision=1, mode="existing",
        required_features=[], state=dict(**PATHS, storage_backend="root-directory",
            filesystem_type="directory", partition_partuuid=s["root_partuuid"],
            filesystem_uuid=s["root_filesystem_uuid"], state_volume_id=state_id,
            marker_sha256=digest(marker)),
        initialization=dict(authorization_id=authorization_id,policy="explicit-install-transaction",
            expected_host_uuid=s["host_id"],expected_fingerprint=s["fingerprint"]),
        registries=copy.deepcopy(s["registries"]),control_authority=copy.deepcopy(s["control_authority"]),
        installation_record=dict(path=CONFIG+"/installation.json",sha256=digest(installation)))
    return validate(dict(bootstrap=bootstrap,installation=installation,accounts=accounts,marker=marker))


def _new_bundle(selection):
    return build_bundle(selection, **{k:str(uuid.uuid4()) for k in (
        "installation_id","state_id","record_id","authorization_id")})


def _check_bundle(selection,bundle):
    validate(bundle)
    b,i=bundle["bootstrap"],bundle["installation"]
    check(bundle == build_bundle(selection,installation_id=i["installation_id"],
        state_id=b["state"]["state_volume_id"],record_id=i["record_id"],
        authorization_id=b["initialization"]["authorization_id"]),
        "retained intent is not the exact selected local configuration")


def _state(root_fd):
    try:
        fd=os.open("state",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root_fd)
    except FileNotFoundError:
        return None
    try:
        metadata(fd,0,0,0o755)
        check(os.fstat(fd).st_dev==os.fstat(root_fd).st_dev,
              "STATE must be on selected root")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _preflight_config(fd,bundle,*,new):
    for name in NAMES:
        expected=canonical(bundle[name.removesuffix(".json")])
        before=raw(fd,name,mode=0o444,links=(1,2))
        pending=raw(fd,".pending."+name,mode=0o444,links=(1,2))
        if new:
            check(before is None and pending is None,
                  "existing configuration has no selected installation intent")
        else:
            check((before is None or before==expected) and
                  (pending is None or pending==expected or
                   (before is None and expected.startswith(pending))),
                  "conflicting retained configuration: "+name)
    for reg in bundle["bootstrap"]["registries"]:
        if reg["ca"] is not None:
            ca=os.open("ca",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            try:
                metadata(ca,0,0,0o755)
                data=raw(ca,reg["registry_id"]+".pem",mode=0o444)
                check(data is not None and hashlib.sha256(data).hexdigest()==reg["ca"]["sha256"],
                      "selected CA bytes missing or different")
            finally:
                os.close(ca)


def _allocate(fd,value,checkpoint):
    """Publish a complete immutable intent before any UUID is used elsewhere.

    A crash before rename leaves an unused private file, never an assigned
    installation; a crash after rename resumes the exact committed allocation.
    """
    name=".allocation-"+uuid.uuid4().hex
    handle=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600,dir_fd=fd)
    try:
        os.fchmod(handle,0o600)
        data=canonical(value)
        check(len(data)<=65536,"oversized installation intent")
        view=memoryview(data)
        while view:
            n=os.write(handle,view)
            check(n>0,"short intent write")
            view=view[n:]
        os.fsync(handle)
    finally:
        os.close(handle)
    checkpoint("before-intent-publication")
    rename_new(fd,name,INTENT)
    os.fsync(fd)
    checkpoint("intent-durable")


class _Context:
    def __init__(self,root_fd,state_fd,bundle,verify):
        self.root_fd,self.fd,self.bundle,self.verify=root_fd,state_fd,bundle,verify

    def recheck(self):
        self.verify(self.bundle)
        named=_state(self.root_fd)
        check(named is not None,"STATE disappeared")
        try:
            a,b=os.fstat(named),os.fstat(self.fd)
            check((a.st_dev,a.st_ino)==(b.st_dev,b.st_ino) and
                  not os.fstatvfs(self.fd).f_flag & os.ST_RDONLY,
                  "STATE changed or became read-only")
        finally:
            os.close(named)


def execute(root_fd, config_fd, selection_fd, selected, *,
            verify_backing, verify_fenced, verify_identity, checkpoint=lambda _:None):
    """Internal descriptor-anchored transaction; callbacks are trusted native checks.

    No CLI option can replace those callbacks. The fixture uses separate
    disposable directories and synthetic topology, never native authority.
    """
    check(os.geteuid()==0 and os.getegid()==0,"root installer required")
    selected=selection_checked(selected)
    metadata(config_fd,0,0,0o755)
    metadata(selection_fd,0,0,0o700)
    check(os.fstat(root_fd).st_dev==os.fstat(config_fd).st_dev==os.fstat(selection_fd).st_dev,
          "configuration and intent must share the retained root")
    with lock(selection_fd,"local-install.lock"):
        verify_fenced()
        witness=verify_identity(selected)
        check(type(witness) is dict and
              (witness.get("uid"),witness.get("gid"))==(selected["source_uid"],selected["source_gid"]),
              "legacy identity witness differs")
        existing=raw(selection_fd,INTENT)
        if existing is None:
            bundle=_new_bundle(selected)
            verify_backing(bundle)
            _preflight_config(config_fd,bundle,new=True)
            state=_state(root_fd)
            if state is not None:
                try:
                    check(not os.listdir(state),
                          "unowned STATE contents/marker: retain for explicit reconciliation")
                finally:
                    os.close(state)
            value=dict(schema=1,kind=KIND,selection_sha256=digest(selected),
                       source_witness=witness,bundle=bundle)
            _allocate(selection_fd,value,checkpoint)
        else:
            value=decode(existing)
            fields(value,"schema kind selection_sha256 source_witness bundle")
            check(canonical(value)==existing and type(value["schema"]) is int
                  and value["schema"]==1 and value["kind"]==KIND
                  and value["selection_sha256"]==digest(selected)
                  and value["source_witness"]==witness,
                  "selection or original identity changed since allocation")
            bundle=value["bundle"]
            _check_bundle(selected,bundle)
            # A lost reply at the publication boundary must not allocate again.
            os.fsync(selection_fd)
        verify_backing(bundle)
        _preflight_config(config_fd,bundle,new=False)
        verify_fenced()
        check(verify_identity(selected)==witness,"legacy identity changed before STATE preparation")
        try:
            os.mkdir("state",0o755,dir_fd=root_fd)
            os.fsync(root_fd)
        except FileExistsError:
            pass
        state=_state(root_fd)
        check(state is not None,"STATE unavailable")
        try:
            def recheck(b):
                verify_backing(b)
                verify_fenced()
            context=_Context(root_fd,state,bundle,recheck)
            context.recheck()
            # This is the same restricted migration stage as PR55, backed
            # here by the protected local intent and the freshly proven key.
            prepare_tree(context,bundle["bootstrap"]["state"]["state_volume_id"],
                         checkpoint=checkpoint,_verified_migration_stage=True)
            prepared_layout(context)
            check(verify_identity(selected)==witness,"legacy identity changed")
            _preflight_config(config_fd,bundle,new=False)
            for name in NAMES:  # bootstrap last; exact resume only
                context.recheck()
                publish(config_fd,name,canonical(bundle[name.removesuffix(".json")]),0o444,
                        checkpoint=checkpoint,resume_prefix=True)
            context.recheck()
            prepared_layout(context)
            for name in NAMES:
                check(raw(config_fd,name,mode=0o444)==canonical(bundle[name.removesuffix(".json")]),
                      "configuration readback differs")
            check(verify_identity(selected)==witness,"legacy identity changed after publication")
        finally:
            os.close(state)
        return dict(status="local-state-prepared-retained-identity-not-migrated",
                    installation_id=bundle["installation"]["installation_id"],
                    state_volume_id=bundle["marker"]["state_volume_id"],
                    bundle_sha256=digest(bundle),host_id=selected["host_id"],
                    fingerprint=selected["fingerprint"],identity_created=False,
                    identity_migrated=False,service_started=False,control_authorized=False)


def native(selection_sha256):
    """Fixed native paths; explicit independent maintenance prerequisites."""
    sha(selection_sha256)
    check(os.geteuid()==0 and os.getegid()==0,"root installer required")
    with ExitStack() as stack:
        def track(fd):
            stack.callback(os.close,fd)
            return fd
        selection_fd=track(native_migration.protected_directory(SELECTION,0o700))
        selected_raw=raw(selection_fd,"selection.json")
        check(selected_raw is not None,"protected selection missing")
        selected=selection_checked(decode(selected_raw))
        check(canonical(selected)==selected_raw and digest(selected)==selection_sha256,
              "selection differs from independently observed Host/root")
        old=(selected["source_uid"],selected["source_gid"])
        owners={old,migration.FINAL}
        def fence():
            native_migration.manager_fence()
            native_migration.no_identity_processes(owners)
            accounts_match()
        fence()
        root_fd=track(native_migration.protected_directory("/"))
        source_parent=track(native_migration.protected_directory("/var/lib"))
        source=track(os.open("host-discover",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,
                             dir_fd=source_parent))
        info=os.fstat(source)
        check((info.st_uid,info.st_gid) in ((0,0),old,migration.FINAL)
              and not info.st_mode & 0o022,"unsafe original identity parent")
        legacy=track(os.open("identity",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=source))
        def same_named(parent,name,fd):
            actual=os.stat(name,dir_fd=parent,follow_symlinks=False)
            opened=os.fstat(fd)
            check((actual.st_dev,actual.st_ino)==(opened.st_dev,opened.st_ino),
                  "selected pathname changed")
        def prove(s):
            same_named(source_parent,"host-discover",source)
            same_named(source,"identity",legacy)
            expected=identity.observe_identity(legacy,*old,s["host_id"],s["fingerprint"])
            def action():
                _,w=identity._load_service_key(legacy,s["host_id"],s["fingerprint"])
                return w
            observed=migration._worker(*old,(legacy,),action)
            check(observed==expected,"original key witness differs")
            same_named(source,"identity",legacy)
            return observed
        def backing(bundle):
            check(_mount(bundle)["type"]==selected["root_filesystem_type"],"root filesystem type differs")
        # Validate root topology before even creating configuration parents.
        assess_root_directory(mounts(Path("/proc/self/mountinfo").read_text()),topology(),
            {"partition_partuuid":selected["root_partuuid"],"filesystem_uuid":selected["root_filesystem_uuid"]},
            f"{os.major(os.fstat(root_fd).st_dev)}:{os.minor(os.fstat(root_fd).st_dev)}")
        prove(selected)
        etc=track(native_migration.protected_directory("/etc"))
        zog=track(ensure_directory(etc,"zog",0,0,0o755))
        config=track(ensure_directory(zog,"host-install",0,0,0o755))
        def checked_backing(bundle):
            same_named(etc,"zog",zog)
            same_named(zog,"host-install",config)
            named=directory(SELECTION)
            try:
                check((os.fstat(named).st_dev,os.fstat(named).st_ino)==
                      (os.fstat(selection_fd).st_dev,os.fstat(selection_fd).st_ino),
                      "selection custody replaced")
            finally:
                os.close(named)
            check(raw(selection_fd,"selection.json")==selected_raw,"selection bytes changed")
            backing(bundle)
        result=execute(root_fd,config,selection_fd,selected,verify_backing=checked_backing,
                       verify_fenced=fence,verify_identity=prove)
        check(digest(load_configuration())==result["bundle_sha256"],"canonical live readback differs")
        return result


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--apply",action="store_true",required=True)
    p.add_argument("--selection-sha256",required=True)
    args=p.parse_args(argv)
    os.umask(0o022)
    os.environ["PATH"]="/usr/bin:/bin"
    print(json.dumps(native(args.selection_sha256),sort_keys=True))
    return 0
