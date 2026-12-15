"""Fixed Host-deploy PR71 current installation verifier. No grant or mutation."""
import argparse
import json
import os
from pathlib import Path
import re
import sys
import fcntl
from . import compiler_installation_evidence as e

ROOT=Path("/etc/zog/compiler-adoption")
EXECUTABLE=Path("/usr/libexec/zog/compiler-installation-verify-current")
SELECTION=ROOT/"installation-selection.json"


def wrapper_bytes(interpreter):
    p=e.path(interpreter)
    e.need(re.fullmatch(r"/[A-Za-z0-9_./+-]+",str(p)) and len(os.fsencode(p))<110,
           "unsupported verifier interpreter shebang")
    return ("#!"+str(p)+" -IB\nfrom zog.host_install.compiler_current_verifier import main\nraise SystemExit(main())\n").encode()


def stage_wrapper(interpreter, output):
    """Create candidate wrapper in protected new staging path, never select it."""
    e.need(os.geteuid()==os.getegid()==0,"root required")
    e.read(interpreter,content=False)
    out=e.path(output);fd=e.directory(out.parent,True);os.close(fd)
    raw=wrapper_bytes(interpreter)
    e.write_new(out.parent,out.name,raw,0o555);e.sync(out.parent)
    return {"path":str(out),"sha256":e.sha(raw)}


def held_lease():
    p=ROOT/"authority.lock"
    st=p.lstat();e.trusted(st)
    inherited=False
    for name in os.listdir("/proc/self/fd"):
        try:info=os.fstat(int(name))
        except OSError:continue
        inherited |= (info.st_dev,info.st_ino)==(st.st_dev,st.st_ino)
    e.need(inherited,"missing inherited authority lease")
    fd=os.open(p,os.O_RDWR|os.O_NOFOLLOW)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:return
        raise e.Hold("authority lease is not held")
    finally:os.close(fd)


def inspect(decision_path, expected, selector_path, operation):
    from zog.host_deploy import compiler_adoption_authority as a
    e.need(os.geteuid()==os.getegid()==0 and sys.flags.isolated and sys.dont_write_bytecode,
           "isolated root verifier required")
    e.need(e.path(selector_path)==ROOT/"current.json","foreign current selector")
    raw,_=e.bound(dict(path=decision_path,sha256=expected))
    decision=e.decode(raw)
    aid=e.hexdigest(decision["approval_id"])
    e.need(e.path(decision_path)==ROOT/(aid+".decision.json"),"foreign decision path")
    auth=a.Authority()
    held_lease()
    journal=auth.journal()
    e.need(journal and journal["decision"]==decision and journal["decision_sha256"]==expected,
           "current owner decision differs")
    phase="pending" if operation in ("adopt","promote") else "current"
    e.need(journal["phase"] in (("pending","promoting") if phase=="pending" else ("current",)),
           "authority phase differs")
    selector=auth.verify_selector(journal,phase)
    auth.compatible_identity(decision)
    selected=dict(path=str(SELECTION),sha256=decision["installation_selection_sha256"])
    s=e.load_selection(selected)
    e.need(e.compatible(s["runtime"]["sources"]) and s["owner_selection"]==decision["owner_selection"]
           and [s["host_id"],s["project_id"]]==decision["destination_scope"]
           and s["installation_id"]==decision["installation"]["identity"]
           and s["runtime"]["interpreter"]==decision["interpreter"]["path"]==sys.executable,
           "selected installed route differs")
    e.bound(decision["interpreter"])
    e.need(e.bound(dict(path=str(EXECUTABLE),sha256=decision["verifier_sha256"]))[0]==wrapper_bytes(sys.executable),
           "fixed verifier wrapper differs")
    e.need(s["fence"]["path"]==decision["fence_reference"],"independent fence reference differs")
    for key,name in (("provenance","provenance_config"),("controller","controller_config")):
        e.need(e.decode(e.bound(s["configs"][key])[0])==decision[name],"selected configuration content differs")
    # Preserve the entire PR76 audit at each authority invocation, never
    # per package. A cheaper stamp-only shortcut is NOT authority.
    status=e.verify(selected,decision["installation"])
    e.need(status["service"]=="active-manager-observed" and status["shared_mode"]=="enabled"
           and status["client_capability"]=="client-capable"
           and status["live_shared"]==dict(mode="enabled-dispatch-observed",grant_authorized=False)
           and status["authenticated_controller_peer"]=="transport-only"
           and status["journal_broker"]=="active-manager-observed" and status["peer_pidfd_supported"] is True,
           "native enabled manager/journal/transport evidence required")
    e.need(e.load_selection(selected)==s and auth.verify_selector(journal,phase)==selector
           and e.bound(dict(path=decision_path,sha256=expected))[0]==raw,
           "current decision changed during verification")
    held_lease()
    return dict(schema=1,kind="zog-compiler-installation-current-v1",
        decision_sha256=expected,selector_sha256=a.identity(selector),approval_id=aid,
        installation_id=decision["installation"]["identity"],boot_id=e.boot(),operation=operation,
        fence_reference=decision["fence_reference"],result="verified-current")


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--decision",required=True);p.add_argument("--expected-decision-sha256",required=True)
    p.add_argument("--selector",required=True)
    p.add_argument("--operation",required=True,choices=("adopt","promote","plan-shared","build","resume","opening"))
    args=p.parse_args(argv)
    try:print(json.dumps(inspect(args.decision,args.expected_decision_sha256,args.selector,args.operation),sort_keys=True))
    except Exception as exc:
        safe={"foreign current selector","foreign decision path","missing inherited authority lease",
              "authority lease is not held","selected file digest differs","external observation fence missing or expired",
              "native enabled manager/journal/transport evidence required","selected installed route differs",
              "selected configuration content differs","independent fence reference differs"}
        reason=str(exc) if type(exc) is e.Hold and str(exc) in safe else "actual selected installation or authority is not current"
        print("HOLD: "+reason,file=sys.stderr)
        return 2
    return 0


if __name__=="__main__":raise SystemExit(main())
