# Copyright (c) 2026 Alex Black. All rights reserved. Private acceptance installation.
import hashlib,json,os,stat,subprocess,sys
from pathlib import Path
BASE=Path('/opt/zog/host-install-issuer-persistence-20261023')
P=Path('/home/certbot-build-owner/certbot-seed')
G=P/'state/image-build/generations/45a81ec3ea473bfa397e546b5c0ec1ae306bf00cb864eaa9a86d94c13c623f2e'
DATA=P/'state/mounts/persistent/db9837a20bf89c5ea01fc8d2fc67cb74/certificate-data'
VIEW=P/'state/image-build/application-software/views/2cf48c9818adf3891b0ee2a348b335b3cf4ffe758cbda88f116866c3adc0e40f'
ART=P/'state/image-build/application-software/artifacts/6975d95a45bb0a9ae6aa7220c4ba41e4f5701c92f47130d0f73aa90ad1496b6d'
RO=[G,VIEW,ART,Path('/opt/zog/certbot-seed-oct21'),P/'companions']
def h(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def snapshot():
 uuid=subprocess.check_output(['findmnt','-n','-T',str(DATA),'-o','UUID'],text=True).strip()
 assert uuid=='bb1da0c1-2cbf-492f-911c-93fd0083b4a4',uuid
 st=DATA.lstat();assert stat.S_ISDIR(st.st_mode) and (st.st_uid,st.st_gid,stat.S_IMODE(st.st_mode))==(1000020,1000020,0o700)
 r=json.loads((P/'state/application-storage/certify-manage.json').read_text())
 assert r['state']=='ready' and not r['cleanup_pending'] and r['storage_id']=='db9837a20bf89c5ea01fc8d2fc67cb74'
 assert r['generation']==G.name and r['definition']['execution_binding']['grant_id']=='d06162e50a899467bb4c58e276ff45c0'
 assert r['definition']['software_binding']['binding_digest']=='sha256:1a331af3fe4cfb7df5c7b1b88155ae786344a44001f22d0c750c9a25261fa697'
 assert h(G/'manifest.json')=='a58645f5d53b3810aae6641b0f2eac4df1c97265151e8b63770e6700e1ec9f58'
 assert h(Path('/etc/zog/certify-policy/policy.json'))=='ce16e100b417526087fc6a1a588effbf3fd4a04dadfd598e49940c75212f7799'
 files=[P/'state/application-storage/certify-manage.json',P/'state/runtime/references.json',P/'application/certify-manage/application.py',G/'manifest.json',VIEW/'manifest.json',ART/'manifest.json',Path('/etc/zog/certify-policy/policy.json'),Path('/etc/zog/execution-identities.json'),Path('/etc/zog/host-bindings.json'),Path('/etc/systemd/system/zog-certbot-seed-root.service'),Path('/usr/local/sbin/zog-certbot-seed-mounts')]
 for p in Path('/opt/zog/certbot-seed-oct21').rglob('*.py'):
  if '.git' not in p.parts:files.append(p)
 hashes={str(p):h(p) for p in sorted(set(files))}
 content={str(p.relative_to(DATA)):h(p) for p in sorted(DATA.rglob('*')) if p.is_file() and not p.is_symlink()}
 return dict(filesystem_uuid=uuid,storage_inode=st.st_ino,storage_owner=[st.st_uid,st.st_gid],storage_mode=oct(stat.S_IMODE(st.st_mode)),hashes=hashes,storage_hashes=content)
def verify_mounts():
 out={}
 for p in RO:
  options=subprocess.check_output(['findmnt','-n','-T',str(p),'-o','OPTIONS'],text=True).strip();assert os.statvfs(p).f_flag & os.ST_RDONLY,(str(p),options);out[str(p)]={'mount_options':options,'kernel_statvfs_read_only':True}
 options=subprocess.check_output(['findmnt','-n','-T',str(DATA),'-o','OPTIONS'],text=True).strip();assert not (os.statvfs(DATA).f_flag & os.ST_RDONLY),options
 return out


# Approved replacement digest policy. This adds exactly one permissible change
# to the originally captured snapshot: the *live main unit* SHA-256. The
# issuer storage, mount, generation, grant, policy and all other hashes above
# retain their original assertions and unchanged baseline bytes.
UNIT=Path('/etc/systemd/system/zog-certbot-seed-root.service')
ROLLBACK=Path('/opt/zog/compiler-runtime/rollback')
VERSIONS=Path('/opt/zog/compiler-runtime/versions')
ISSUER='issuer-persistence.conf'
SERVICE=UNIT.name
LIVE_ISSUER=UNIT.parent/(SERVICE+'.d')/ISSUER


def _live_issuer_evidence():
 # Read the *installed* drop-in, not just staged/rollback copies. _protected
 # rejects symlinks, hardlinks, nonroot owners and writable ancestors/files.
 body=_protected(LIVE_ISSUER)
 before=LIVE_ISSUER.lstat()
 assert stat.S_ISREG(before.st_mode) and before.st_nlink==1,'live issuer drop-in is not a regular single-link file'
 assert before.st_uid==before.st_gid==0,'live issuer drop-in owner differs'
 assert not(before.st_mode & 0o022),'live issuer drop-in is group/world writable'
 after=LIVE_ISSUER.lstat()
 assert (before.st_dev,before.st_ino,before.st_size,before.st_mode,before.st_uid,before.st_gid)==(after.st_dev,after.st_ino,after.st_size,after.st_mode,after.st_uid,after.st_gid),'live issuer drop-in metadata changed during read'
 assert len(body)==before.st_size,'live issuer drop-in size differs'
 return body,dict(name=ISSUER,sha256=hashlib.sha256(body).hexdigest(),
                  size=before.st_size,mode=stat.S_IMODE(before.st_mode),
                  uid=before.st_uid,gid=before.st_gid)


def _protected(path):
 path=Path(path)
 assert path.is_absolute() and '..' not in path.parts,'unsafe issuer evidence path'
 for parent in [*reversed(path.parents),path]:
  info=parent.lstat()
  assert not stat.S_ISLNK(info.st_mode) and info.st_uid==info.st_gid==0 and not(info.st_mode & 0o022),'unsafe issuer evidence ownership/mode'
 info=path.lstat()
 assert stat.S_ISREG(info.st_mode) and info.st_nlink==1,'unsafe issuer evidence file'
 raw=path.read_bytes()
 assert len(raw)==info.st_size,'issuer evidence size changed'
 return raw


def _json_strict(data):
 def no_duplicates(pairs):
  value={}
  for key,item in pairs:
   assert key not in value,'duplicate issuer evidence property'
   value[key]=item
  return value
 return json.loads(data,object_pairs_hook=no_duplicates)


# This successor deliberately keeps the original snapshot and mount checks.
# Only the authorization of a replacement main unit changes.
UPGRADE=ROLLBACK.parent/'issuer-helper-rollback-20261123'
POLICY=BASE/'compiler_issuer_persistence_binding.py'
POLICY_SHA='54e3b4d0ad8015fd125055384623313f6b7910b5b62636933a400b15b0587f4e'
PROFILES=('zog-r5-recovery-controller-selection-v1','zog-native-fonts-controller-selection-v1')
STAGE_PROFILES=('r5','fonts')
MANIFESTS=('0ea4c813d3477f7e1c2a624ab1b0e5ae520f75227218a44cce0ebb9cff3b4093','0a41438614f246b085fa1938c04f2914d6a60441d1f2d6355c279c0dec3c76c4')
TX_SCHEMA='zog-compiler-controller-versioned-installer-v1'
ANCHOR_SCHEMA='zog-issuer-lineage-anchor-v1'


def sha(raw):
 return hashlib.sha256(raw).hexdigest()


def digest(value):
 assert type(value) is str and len(value)==64 and all(c in '0123456789abcdef' for c in value),'invalid lineage digest'
 return value


def release_id(value):
 assert type(value) is str and len(value) in (32,64) and all(c in '0123456789abcdef' for c in value),'invalid lineage release'
 return value


def _transactions(*,allow_interrupted=None):
 assert ROLLBACK.is_dir() and not ROLLBACK.is_symlink(),'unsafe compiler rollback root'
 for directory in sorted(ROLLBACK.iterdir()):
  if len(directory.name) not in (32,64) or any(c not in '0123456789abcdef' for c in directory.name):continue
  assert directory.is_dir() and not directory.is_symlink(),'unsafe compiler transaction directory'
  path=directory/'selection-transaction.json'
  if not path.exists() and not path.is_symlink():continue
  raw=_protected(path);tx=_json_strict(raw)
  assert type(tx) is dict and tx.get('release_id')==directory.name and tx.get('schema')==TX_SCHEMA and tx.get('service')==SERVICE,'foreign compiler transaction'
  allowed=('selected','restored','aborted')+ (('arming','pending','restoring') if directory.name==allow_interrupted else ())
  assert tx.get('state') in allowed,'interrupted or unknown compiler transaction'
  yield directory,tx,raw


def _fragment(path,expected):
 raw=_protected(path);info=path.lstat()
 assert {k:expected[k] for k in ('sha256','size','mode','uid','gid')}==dict(sha256=sha(raw),size=len(raw),mode=stat.S_IMODE(info.st_mode),uid=info.st_uid,gid=info.st_gid),'compiler fragment differs'
 return raw


def _dropins(directory,expected):
 assert type(expected) is list and directory.is_dir() and not directory.is_symlink(),'missing compiler drop-ins'
 names=[item['name'] for item in expected]
 assert len(names)==len(set(names)) and all(type(n) is str and '/' not in n and n.endswith('.conf') for n in names),'invalid compiler drop-ins'
 assert set(p.name for p in directory.iterdir())==set(names),'compiler drop-in set differs'
 for item in expected:_fragment(directory/item['name'],item)


def _effective_equal(a,b):
 assert type(a) is dict and type(b) is dict and set(a)==set(b),'compiler effective property set differs'
 return all(sorted(a[k].split())==sorted(b[k].split()) if k in ('Requires','After') else a[k]==b[k] for k in a)


def _edge(directory,tx,raw,anchor,live,live_meta):
 # Execute the exact reviewed policy source, never an ambient import or
 # cached bytecode. The operator installation is independently measured.
 policy_path=Path(__file__).resolve().with_name('compiler_issuer_persistence_binding.py') if __package__ else POLICY
 policy_raw=_protected(policy_path)
 assert sha(policy_raw)==POLICY_SHA,'issuer binding policy bytes differ'
 policy={'__name__':'reviewed_issuer_binding'}
 exec(compile(policy_raw,str(policy_path),'exec'),policy)
 verify_selected_replacement_digest=policy['verify_selected_replacement_digest']
 permit=directory/'startup-permit'
 assert not permit.exists() and not permit.is_symlink(),'unexpected compiler startup permit'
 approved=_protected(directory/'approved-selection.json')
 selection=_json_strict(approved)
 receipt_raw=_protected(directory/'preservation.json')
 receipt=_json_strict(receipt_raw)
 rid=directory.name;staged=VERSIONS/rid/'systemd'/SERVICE
 service=selection['service'];comp=selection['composition'];rollback=selection['rollback']
 assert selection['release_id']==rid and service['name']==SERVICE and service['active_unit']==str(UNIT) and service['staged_unit']==str(staged),'foreign selection path'
 assert comp['original_fragment']['path']==str(UNIT) and comp['selected_fragment']['path']==str(staged),'foreign fragment path'
 assert receipt['release_id']==rid and receipt['service']==SERVICE and receipt['original_runtime']==rollback['original_runtime'],'foreign preservation receipt'
 assert _effective_equal(receipt['original_loaded_properties'],comp['original_effective']),'preserved effective composition differs'
 old=_fragment(directory/SERVICE,comp['original_fragment'])
 new=_fragment(staged,comp['selected_fragment'])
 _dropins(directory/(SERVICE+'.d'),comp['original_dropins'])
 _dropins(staged.parent/(SERVICE+'.d'),comp['selected_dropins'])
 assert sha(old)==tx['old_unit_sha256'] and sha(new)==tx['new_unit_sha256'],'compiler edge unit digest differs'
 assert sha(approved)==tx['selection_sha256'],'approved selection digest differs'
 # Every edge is checked against its own retained replacement unit and the
 # unchanged actual live issuer drop-in. Only the final tip may be live.
 evidence=verify_selected_replacement_digest(selection,tx['selection_sha256'],approved,receipt,tx,new,
      _protected(directory/(SERVICE+'.d')/ISSUER),_protected(staged.parent/(SERVICE+'.d')/ISSUER),live,live_meta)
 assert evidence['selected_transaction_verified'] and evidence['live_issuer_dropin_verified'],'issuer edge denied'
 if rid==anchor['release_id']:
  assert sha(raw)==anchor['transaction_sha256'] and sha(approved)==anchor['selection_sha256'] and sha(receipt_raw)==anchor['preservation_sha256'],'anchor evidence changed'
  assert selection.get('schema')=='zog-first-fonts-versioned-controller-selection-v1','anchor must be historical selected release'
 else:
  assert selection.get('schema') in PROFILES,'unexpected successor profile'
  index=PROFILES.index(selection['schema'])
  review=tx['release_review']
  stage_raw=_protected(VERSIONS/rid/'offline-stage.json');stage=_json_strict(stage_raw)
  assert sha(receipt_raw)==rollback['preservation_sha256'] and review==dict(profile=STAGE_PROFILES[index],stage_receipt_sha256=sha(stage_raw),installed_tree_sha256=selection['installed_tree_sha256'],preservation_sha256=sha(receipt_raw),predecessor_runtime=rollback['original_runtime']),'successor stage/predecessor binding differs'
  assert stage['schema']=='zog-compiler-offline-reviewed-stage-v1' and stage['release_id']==rid and stage['profile']==STAGE_PROFILES[index] and stage['manifest_sha256']==selection['wheelhouse_manifest_sha256']==MANIFESTS[index] and stage['sources']==selection['sources'] and stage['unit_sha256']==sha(new) and stage['dropins']==comp['selected_dropins'] and stage['execution_authorized'] is False,'foreign reviewed stage'
  assert rollback['saved_unit']==str(directory/SERVICE) and rollback['saved_runtime_root']==str(directory/'previous-runtime'),'foreign saved predecessor path'
 import shlex
 starts=comp['selected_effective']['ExecStart']
 assert len(starts)==1 and starts[0]['path']==service['exec_start'] and shlex.split(starts[0]['argv'])[0]==service['exec_start'] and Path(service['exec_start']).is_relative_to(VERSIONS/rid),'selected executable outside release'
 return selection,receipt,new


def validate_anchor(anchor,baseline_raw):
 assert type(anchor) is dict and set(anchor)==set('schema release_id baseline_sha256 deployment_record_sha256 transaction_sha256 selection_sha256 preservation_sha256 serving_unit_sha256'.split()),'invalid lineage anchor'
 assert anchor['schema']==ANCHOR_SCHEMA,'invalid lineage anchor schema'
 release_id(anchor['release_id'])
 for k,v in anchor.items():
  if k not in ('schema','release_id'):digest(v)
 assert sha(baseline_raw)==anchor['baseline_sha256'],'issuer baseline changed'


def verify_lineage(actual,expected,anchor):
 key=str(UNIT)
 assert type(actual) is dict and type(expected) is dict and set(actual)==set(expected),'issuer baseline schema changed'
 assert type(actual.get('hashes')) is dict and type(expected.get('hashes')) is dict and set(actual['hashes'])==set(expected['hashes']) and key in expected['hashes'],'issuer baseline file set changed'
 for name in actual:
  if name!='hashes':assert actual[name]==expected[name],'issuer baseline storage or metadata differs'
 for name,value in actual['hashes'].items():
  if name!=key:assert value==expected['hashes'][name],'issuer protected file changed: '+name
 return verify_compiler_lineage(actual['hashes'][key],expected['hashes'][key],anchor)


def predecessor_link(anchor,release,tx,raw):
 return dict(anchor_release_id=anchor['release_id'],anchor_transaction_sha256=anchor['transaction_sha256'],
             predecessor_release_id=release,predecessor_transaction_sha256=sha(raw),
             predecessor_selection_sha256=tx['selection_sha256'])


def verify_compiler_lineage(live_sha,baseline_sha,anchor,*,verify_manager=True):
 records=[(directory,tx,raw) for directory,tx,raw in _transactions() if tx['state']=='selected']
 transactions={directory.name:(tx,raw) for directory,tx,raw in records}
 live,live_meta=_live_issuer_evidence()
 edges={directory.name:_edge(directory,tx,raw,anchor,live,live_meta) for directory,tx,raw in records}
 rid=anchor['release_id']
 assert rid in edges,'missing selected historical anchor'
 chosen,receipt,new=edges.pop(rid)
 assert receipt['unit_sha256']==baseline_sha and sha(new)==anchor['serving_unit_sha256'],'historical anchor not rooted in original baseline'
 # Never resolve a fork by timestamps, matching the live hash, or deleting
 # superseded transactions. Consume exactly one connected chain.
 for index,profile in enumerate(PROFILES):
  if not edges:break
  matches=[(name,edge) for name,edge in edges.items() if edge[0]['rollback']['original_runtime']==str(VERSIONS/rid)]
  assert len(matches)==1,'ambiguous or disconnected compiler lineage'
  name,(nxt,prior,next_unit)=matches[0]
  assert nxt['schema']==profile,'unexpected compiler lineage profile order'
  predecessor_tx,predecessor_raw=transactions[rid]
  assert transactions[name][0].get('issuer_lineage_predecessor')==predecessor_link(anchor,rid,predecessor_tx,predecessor_raw),'explicit predecessor transaction binding differs'
  old=chosen['composition'];current=nxt['composition']
  assert prior['unit_sha256']==sha(new) and current['original_dropins']==old['selected_dropins'] and _effective_equal(current['original_effective'],old['selected_effective']),'compiler predecessor composition differs'
  assert {k:v for k,v in current['original_fragment'].items() if k!='path'}=={k:v for k,v in old['selected_fragment'].items() if k!='path'},'compiler predecessor fragment metadata differs'
  del edges[name];rid=name;chosen=nxt;new=next_unit
 assert not edges,'unexpected or ambiguous selected history'
 assert sha(new)==live_sha and _fragment(UNIT,chosen['composition']['selected_fragment'])==new,'live unit is not unique lineage tip'
 _dropins(UNIT.parent/(SERVICE+'.d'),chosen['composition']['selected_dropins'])
 if verify_manager:_verify_loaded(chosen['composition'])
 return rid


# Stable command parser copied from host-deploy PR69 09bd7c93
# fonts_systemd_command_identity.py; exact stable/volatile separation.
import re
import shlex

EXEC_KEYS = ("ExecStart", "ExecStartPre")
PROCESS_KEYS = frozenset({
    "pid", "start_time", "stop_time", "code", "status",
    "start_timestamp", "stop_timestamp",
})
COMMAND_KEYS = frozenset({"path", "argv[]", "ignore_errors", "flags"})
_RECORD = re.compile(r"\{\s*([^{}]*?)\s*\}")


class CommandIdentityHold(ValueError):
    """Invalid or changed configured systemd executable/argv/flags."""


def _command_require(ok, reason):
    if not ok:
        raise CommandIdentityHold(reason)


def parse_property(name, raw):
    """Parse manager records to stable command arrays and volatile evidence.

    Preserve the systemd-serialized argv[] verbatim as the selected argv
    representation; never collapse it into a shell string derived from the
    process command line. Observed timing/PID/exit fields are returned
    separately, never used as immutable selection keys.
    """
    _command_require(name in EXEC_KEYS and type(raw) is str
            and len(raw) <= 65536 and "\n" not in raw and "\r" not in raw,
            "invalid systemd command property")
    if not raw.strip():
        _command_require(name == "ExecStartPre", "missing effective ExecStart")
        return [], []
    stable, evidence = [], []
    end = 0
    for match in _RECORD.finditer(raw):
        _command_require(not raw[end:match.start()].strip(),
                "ambiguous " + name + " systemd command separator")
        end = match.end()
        body = match.group(1).strip()
        if body.endswith(" ;"):
            body = body[:-2].rstrip()
        fields = {}
        for entry in body.split(" ; "):
            key, sep, value = entry.partition("=")
            _command_require(bool(sep) and bool(value) and key not in fields
                    and key in COMMAND_KEYS | PROCESS_KEYS,
                    "unknown or incomplete " + name + " command field")
            fields[key] = value
        _command_require({"path", "argv[]", "ignore_errors"}.issubset(fields),
                "incomplete " + name + " executable/argv/flags")
        path, argv = fields["path"], fields["argv[]"]
        _command_require(path.startswith("/") and path.strip() == path
                and not any(ch in path for ch in " \t\n\r")
                and 0 < len(path) <= 1024 and 0 < len(argv) <= 8192
                and fields["ignore_errors"] in ("yes", "no"),
                "invalid " + name + " executable/argv/flags")
        stable.append({"path": path, "argv": argv,
                       "flags": {"ignore_errors": fields["ignore_errors"],
                                 "flags": fields.get("flags", "")}})
        evidence.append({key: fields[key] for key in sorted(PROCESS_KEYS & fields.keys())})
    _command_require(bool(stable) and not raw[end:].strip(),
            "ambiguous " + name + " command records")
    validate_commands(name, stable)
    return stable, evidence


def validate_commands(name, commands):
    _command_require(name in EXEC_KEYS and type(commands) is list
            and (len(commands) == 1 if name == "ExecStart"
                 else len(commands) <= 64),
            "invalid reviewed " + name + " command count")
    for command in commands:
        _command_require(type(command) is dict
                and set(command) == {"path", "argv", "flags"},
                "invalid reviewed " + name + " command fields")
        _command_require(type(command["path"]) is str
                and command["path"].startswith("/")
                and 0 < len(command["path"]) <= 1024
                and type(command["argv"]) is str
                and 0 < len(command["argv"]) <= 8192,
                "invalid reviewed " + name + " executable/argv")
        flags = command["flags"]
        _command_require(type(flags) is dict
                and set(flags) == {"ignore_errors", "flags"}
                and flags["ignore_errors"] in ("yes", "no")
                and type(flags["flags"]) is str
                and len(flags["flags"]) <= 128,
                "invalid reviewed " + name + " execution flags")


def normalize_effective(raw, keys):
    """Return immutable effective selection and separate process evidence."""
    _command_require(type(raw) is dict and set(raw) == set(keys),
            "incomplete manager-effective properties")
    stable, evidence = {}, {}
    for name in keys:
        if name in EXEC_KEYS:
            stable[name], evidence[name] = parse_property(name, raw[name])
        else:
            value = raw[name]
            _command_require(type(value) is str and len(value) < 8192
                    and "\n" not in value and "\r" not in value,
                    "invalid manager-effective " + name)
            stable[name] = value
    return stable, evidence



def _verify_loaded(comp):
 keys=('ExecStart','ExecStartPre','ReadOnlyPaths','Requires','After')
 fields=(*keys,'FragmentPath','DropInPaths','LoadState')
 out=subprocess.check_output(['/usr/bin/systemctl','show','--no-pager','--property='+','.join(fields),SERVICE],text=True)
 values={}
 for line in out.splitlines():
  key,sep,value=line.partition('=')
  assert sep and key not in values,'ambiguous loaded compiler properties'
  values[key]=value
 assert set(values)==set(fields) and values['LoadState']=='loaded' and values['FragmentPath']==str(UNIT),'loaded compiler fragment differs'
 assert set(values['DropInPaths'].split())=={str(UNIT)+'.d/'+x['name'] for x in comp['selected_dropins']},'loaded compiler drop-ins differ'
 stable,_=normalize_effective({k:values[k] for k in keys},keys)
 assert _effective_equal(stable,comp['selected_effective']),'loaded compiler effective composition differs'


def approved_anchor(baseline_raw):
 raw=_protected(UPGRADE/'lineage-upgrade.json');record=_json_strict(raw)
 assert record['schema']=='zog-issuer-lineage-upgrade-v1' and record['state']=='active','issuer lineage upgrade incomplete'
 assert record['helper_sha256']==sha(_protected(BASE/'guard.py')) and record['policy_sha256']==POLICY_SHA==sha(_protected(POLICY)),'installed lineage helper/policy differs'
 anchor=record['anchor'];validate_anchor(anchor,baseline_raw)
 assert record['anchor_sha256']==sha(_protected(UPGRADE/'lineage-anchor.json')) and anchor==_json_strict(_protected(UPGRADE/'lineage-anchor.json')),'approved anchor changed'
 assert anchor['deployment_record_sha256']==sha(_protected(UPGRADE/'record.json')),'original deployment record changed'
 return anchor


def selected_predecessor(selection):
 """Installer-only preflight; independent verifier already checked manager."""
 if not __debug__:raise RuntimeError("optimized lineage verification not permitted")
 baseline_raw=_protected(BASE/'baseline.json')
 anchor=approved_anchor(baseline_raw)
 baseline=_json_strict(baseline_raw)
 tip=verify_compiler_lineage(sha(_protected(UNIT)),baseline['hashes'][str(UNIT)],anchor,verify_manager=False)
 records={directory.name:(tx,raw) for directory,tx,raw in _transactions() if tx['state']=='selected'}
 assert len(records) in (1,2) and selection['schema']==PROFILES[len(records)-1],'compiler selection is not the next approved profile'
 assert selection['rollback']['original_runtime']==str(VERSIONS/tip),'selection predecessor is not current lineage tip'
 return predecessor_link(anchor,tip,*records[tip])


def verify_rollback_target(release,tx):
 """Do not allow rollback of an ancestor or removal of the pinned anchor."""
 if not __debug__:raise RuntimeError("optimized lineage verification not permitted")
 baseline_raw=_protected(BASE/'baseline.json')
 anchor=approved_anchor(baseline_raw)
 assert release!=anchor['release_id'],'historical lineage anchor cannot be restored by this upgrade'
 records={directory.name:(item,raw) for directory,item,raw in _transactions(allow_interrupted=release)
          if item['state']=='selected' or directory.name==release}
 assert anchor['release_id'] in records and sha(records[anchor['release_id']][1])==anchor['transaction_sha256'],'historical anchor transaction changed'
 assert release in records and records[release][0]==tx,'rollback transaction changed'
 link=tx.get('issuer_lineage_predecessor')
 assert type(link) is dict and link['predecessor_release_id'] in records,'rollback predecessor not selected'
 prior=link['predecessor_release_id']
 assert link==predecessor_link(anchor,prior,*records[prior]),'rollback predecessor transaction changed'
 # With at most the historical anchor, R5 and Fonts, the active predecessor
 # chain has no unrelated or descendant selected record during rollback.
 permitted={anchor['release_id'],prior,release}
 assert set(records)==permitted,'rollback target is not the current lineage tip'
 if prior!=anchor['release_id']:
  assert records[prior][0].get('issuer_lineage_predecessor')==predecessor_link(anchor,anchor['release_id'],*records[anchor['release_id']]),'rollback ancestor binding changed'


def main():
 if not __debug__:raise RuntimeError('issuer guard refuses optimized Python with assertions disabled')
 assert os.geteuid()==0
 assert len(sys.argv)==2 and sys.argv[1]=='verify','issuer baseline recapture disabled'
 actual=snapshot()
 baseline_raw=_protected(BASE/'baseline.json')
 expected=_json_strict(baseline_raw)
 anchor=approved_anchor(baseline_raw)
 tip=verify_lineage(actual,expected,anchor)
 mounts=verify_mounts()
 print(json.dumps(dict(status='issuer-persistence-guard-passed',unit_identity='reviewed-lineage',release_id=tip,boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),files_verified=len(actual['hashes']),storage_files_verified=len(actual['storage_hashes']),filesystem_uuid=actual['filesystem_uuid'],storage_inode=actual['storage_inode'],read_only_mounts=mounts)))


if __name__=='__main__':main()
