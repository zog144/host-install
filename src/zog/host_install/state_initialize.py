"""Root-owned identity authorization/consumption; private key work runs as UID 970."""
from contextlib import contextmanager
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from .state_contract import PROFILE, StateError, canonical, decode, digest, fields, header, require, sha
from .state_inspect import directory, inspect_live, metadata
from .state_io import ensure_directory, lock, publish, raw
from .state_provision import prepared_layout


def authorization(bundle):
    b = bundle['bootstrap']
    return dict(schema=1, kind='zog-identity-initialization',
                authorization_id=b['initialization']['authorization_id'], installation_id=b['installation_id'],
                state_volume_id=b['state']['state_volume_id'], identity_directory=b['state']['identity_directory'],
                account_profile=PROFILE, expected_fingerprint=None)


def receipt_valid(receipt, auth):
    header(receipt, 'zog-identity-receipt', 'authorization_sha256 authorization_id installation_id state_volume_id fingerprint')
    # host-identify's format includes a final newline; host-install record
    # digests deliberately retain their already-published no-newline convention.
    expected = hashlib.sha256(canonical(auth) + b'\n').hexdigest()
    require(receipt['authorization_sha256'] == expected and
            all(receipt[k] == auth[k] for k in ('authorization_id', 'installation_id', 'state_volume_id')),
            'receipt-mismatch', 'receipt is not for this authorization')
    sha(receipt['fingerprint'])
    return receipt


@contextmanager
def operations(c):
    installer = os.open('host-install', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=c.fd)
    try:
        metadata(installer, 0, 0, 0o755)
        fd = os.open('operations', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=installer)
        try:
            metadata(fd, 0, 0, 0o700)
            require(os.fstat(fd).st_dev == os.fstat(c.fd).st_dev, 'nested-mount', 'operations')
            yield fd
        finally: os.close(fd)
    finally: os.close(installer)


def held(fd):
    names = set(os.listdir(fd))
    require(not names & {'recovery-hold.json', '.pending.recovery-hold.json'}, 'recovery-required', 'protected recovery hold exists')


def hold(fd, reason):
    value = canonical(dict(schema=1, kind='zog-identity-recovery-hold', reason=reason))
    # Never overwrite the first diagnostic or clear a hold implicitly.
    if raw(fd, 'recovery-hold.json') is None:
        publish(fd, 'recovery-hold.json', value)


def transaction(c):
    return dict(schema=1, kind='zog-host-identity-operation', authorization=authorization(c.bundle))


def authorize(c, requested_id, checkpoint=lambda _: None):
    """Explicit installer/operator action, never called automatically at boot."""
    b = c.bundle['bootstrap']
    require(b['mode'] == 'fresh' and b['initialization']['expected_fingerprint'] is None and
            requested_id == b['initialization']['authorization_id'], 'initialization-not-authorized', 'explicit matching fresh transaction required')
    c.recheck()
    prepared_layout(c)
    with operations(c) as fd, lock(fd):
        held(fd)
        value = canonical(transaction(c))
        existing = raw(fd, 'identity-authorization.json', links=(1, 2))
        if existing is not None:
            require(existing == value, 'authorization-conflict', 'another identity transaction exists')
        else:
            require(raw(fd, 'identity-consumed.json', links=(1, 2)) is None, 'recovery-required', 'consumption without authorization')
            home = os.open('host-discover', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=c.fd)
            try:
                try: identity = os.open('identity', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=home)
                except FileNotFoundError: identity = None
                if identity is not None:
                    try: require(not os.listdir(identity), 'identity-already-present', 'refusing adoption or regeneration')
                    finally: os.close(identity)
            finally: os.close(home)
        c.recheck()
        publish(fd, 'identity-authorization.json', value, checkpoint=checkpoint)
        completion = consumed(fd, authorization(c.bundle))
        c.recheck()
    return dict(status='identity-transaction-authorized' if completion is None else 'identity-consumption-record-present', authorization_id=requested_id, control_authorized=False)


def consumed(fd, auth):
    value = raw(fd, 'identity-consumed.json', links=(1, 2))
    if value is None: return None
    record = decode(value)
    header(record, 'zog-host-identity-consumption', 'receipt')
    receipt_valid(record['receipt'], auth)
    return record


def coordinate(c, worker, checkpoint=lambda _: None, *, service_ids=(970, 970)):
    """Trusted helper; worker must probe/recheck and execute as the service UID.

No consumed transaction ever calls prepare, even if its key has disappeared.
The worker returns public metadata only; this process never handles key bytes.
"""
    c.recheck()
    prepared_layout(c)
    b = c.bundle['bootstrap']
    require(b['mode'] in ('fresh', 'existing'), 'recovery-required', 'migration/recovery mode cannot initialize')
    with operations(c) as fd, lock(fd):
        held(fd)
        expected = transaction(c)
        auth = expected['authorization']
        existing = raw(fd, 'identity-authorization.json', links=(1, 2))
        require(existing == canonical(expected), 'initialization-not-authorized', 'root-owned matching transaction required')
        publish(fd, 'identity-authorization.json', existing, checkpoint=checkpoint)
        completion = consumed(fd, auth)
        if completion is None:
            require(b['mode'] == 'fresh' and b['initialization']['expected_fingerprint'] is None,
                    'initialization-not-authorized', 'only explicit fresh transactions can prepare')
        try:
            c.recheck()
            if completion is None:
                home = os.open('host-discover', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=c.fd)
                try:
                    identity = ensure_directory(home, 'identity', *service_ids, 0o700, checkpoint)
                    os.close(identity)
                finally: os.close(home)
                result = worker('prepare', auth, None)
                receipt_valid(result, auth)
                checkpoint('identity-prepared')
                completion = dict(schema=1, kind='zog-host-identity-consumption', receipt=result)
            else:
                # Validate loaded identity before re-establishing a consumption barrier.
                result = worker('load-existing', auth, completion['receipt'])
                require(result == completion['receipt'], 'receipt-mismatch', 'loaded identity receipt mismatch')
            wanted = b['initialization']['expected_fingerprint']
            require(wanted is None or completion['receipt']['fingerprint'] == wanted, 'identity-mismatch', 'expected fingerprint mismatch')
            c.recheck()
            publish(fd, 'identity-consumed.json', canonical(completion), checkpoint=checkpoint)
            checkpoint('identity-consumed')
            # The independently consumed receipt must successfully load the same key.
            result = worker('load-existing', auth, completion['receipt'])
            require(result == completion['receipt'], 'receipt-mismatch', 'post-consumption load mismatch')
            c.recheck()
        except (OSError, StateError, subprocess.SubprocessError, ValueError):
            try: hold(fd, 'initialization-or-storage-failure')
            except (OSError, StateError): pass  # Original failure still propagates.
            raise
        return dict(status='identity-consumed-and-verified', receipt=completion['receipt'],
                    control_authorized=False, transport_enabled=False)


def fresh_identity_binding(bundle, host_uuid, fingerprint, consumed_record, created_boot_id):
    """Original immutable UUID binding, anchored to first consumption.

    Construction is only for the original fresh installation. A subsequent
    accepted upgrade/reinstall must validate the original record against the
    consumed transaction and stable STATE/initialization fields, not build a
    replacement using the successor bootstrap digest.
    """
    from .state_contract import identifier
    identifier(host_uuid)
    sha(fingerprint)
    identifier(created_boot_id)
    require(type(consumed_record) is dict and
            set(consumed_record) == {'schema', 'kind', 'receipt'} and
            consumed_record['schema'] == 1 and
            consumed_record['kind'] == 'zog-host-identity-consumption',
            'identity-binding', 'original consumed receipt shape differs')
    require(bundle['bootstrap']['mode'] == 'fresh'
            and bundle['installation']['operation'] == 'fresh'
            and bundle['bootstrap']['initialization']['expected_host_uuid'] is None
            and bundle['bootstrap']['initialization']['expected_fingerprint'] is None,
            'identity-binding', 'original fresh unbound Host required')
    auth = authorization(bundle)
    receipt_valid(consumed_record['receipt'], auth)
    require(consumed_record['receipt']['fingerprint'] == fingerprint,
            'identity-binding', 'selected fingerprint differs from consumed key')
    return dict(schema=1, kind='zog-fresh-host-identity-binding',
                installation_id=bundle['installation']['installation_id'],
                state_volume_id=bundle['bootstrap']['state']['state_volume_id'],
                host_uuid=host_uuid, fingerprint=fingerprint,
                authorization_id=auth['authorization_id'],
                bootstrap_sha256=digest(bundle['bootstrap']),
                marker_sha256=digest(bundle['marker']),
                consumption_sha256=digest(consumed_record),
                created_boot_id=created_boot_id)


def validate_fresh_identity_binding(bundle, binding, consumed_record, host_uuid,
                                    fingerprint):
    """Validate an original immutable binding against a selected successor.

    The original full bootstrap hash cannot equal an authorized successor's
    new revision/installation-record hash. All durable binding fields remain
    immutable; the authorized transition keeps original authorization ID,
    installation ID, STATE association and key. A successor must independently
    authenticate its current bundle, not reconstruct an original bootstrap.
    """
    from .state_contract import identifier
    identifier(host_uuid)
    sha(fingerprint)
    fields(binding, 'schema kind installation_id state_volume_id host_uuid fingerprint authorization_id bootstrap_sha256 marker_sha256 consumption_sha256 created_boot_id')
    require(type(binding['schema']) is int and binding['schema'] == 1 and
            binding['kind'] == 'zog-fresh-host-identity-binding',
            'identity-binding', 'wrong binding record schema')
    sha(binding['bootstrap_sha256'])
    sha(binding['marker_sha256'])
    identifier(binding['created_boot_id'])
    auth = authorization(bundle)
    require(type(consumed_record) is dict and
            set(consumed_record) == {'schema', 'kind', 'receipt'} and
            consumed_record['schema'] == 1 and
            consumed_record['kind'] == 'zog-host-identity-consumption',
            'identity-binding', 'original consumed receipt shape differs')
    receipt_valid(consumed_record['receipt'], auth)
    require(binding['installation_id'] == bundle['installation']['installation_id']
            == auth['installation_id']
            and binding['state_volume_id'] == bundle['bootstrap']['state']['state_volume_id']
            == auth['state_volume_id']
            and binding['authorization_id'] == auth['authorization_id']
            and binding['host_uuid'] == host_uuid
            and binding['fingerprint'] == fingerprint == consumed_record['receipt']['fingerprint']
            and binding['consumption_sha256'] == digest(consumed_record)
            and binding['marker_sha256'] == digest(bundle['marker']),
            'identity-binding', 'original Host/STATE/key binding differs')
    init = bundle['bootstrap']['initialization']
    require(init['expected_host_uuid'] is None and
            init['expected_fingerprint'] is None,
            'identity-binding', 'original independent Host binding superseded')
    current = bundle['installation']
    if current['operation'] == 'fresh':
        require(bundle['bootstrap']['mode'] == 'fresh' and
                binding['bootstrap_sha256'] == digest(bundle['bootstrap']),
                'identity-binding', 'original bootstrap changed')
    else:
        require(current['operation'] in ('upgrade', 'reinstall')
                and bundle['bootstrap']['mode'] in ('fresh', 'existing')
                and type(bundle['bootstrap']['configuration_revision']) is int
                and bundle['bootstrap']['configuration_revision'] > 0,
                'identity-binding', 'unreviewed successor identity transition')
        # Current configuration is trusted only after canonical installation,
        # state and independently selected current-installation verification.
        # The original digest remains frozen; a successor may not replace it
        # with its new bootstrap hash.
    return binding


def bind_fresh_identity(c, host_uuid, fingerprint, worker, boot_id,
                        checkpoint=lambda _: None, *, projected_receipt):
    """One explicit post-consumption binding; never prepares or replaces a key."""
    c.recheck()
    prepared_layout(c)
    with operations(c) as fd, lock(fd):
        held(fd)
        auth = authorization(c.bundle)
        require(raw(fd, 'identity-authorization.json', links=(1, 2)) == canonical(transaction(c)),
                'identity-binding', 'original authorization missing')
        completion = consumed(fd, auth)
        require(completion is not None, 'identity-binding', 'original consumption missing')
        # This comparison must precede any irreversible UUID publication and
        # occur under the SAME durable operations lock as the original receipt.
        require(projected_receipt is not None,
                'identity-binding', 'same-boot projection receipt is mandatory')
        receipt_valid(projected_receipt, auth)
        require(canonical(projected_receipt) == canonical(completion['receipt']),
                'identity-binding', 'same-boot projection receipt differs from consumption')
        require(worker('load-existing', auth, completion['receipt']) == completion['receipt'],
                'identity-mismatch', 'original private key no longer matches receipt')
        value = fresh_identity_binding(c.bundle, host_uuid, fingerprint, completion, boot_id)
        existing = raw(fd, 'identity-binding.json', mode=0o444, links=(1, 2))
        require(existing is None or existing == canonical(value),
                'identity-binding', 'conflicting Host UUID binding')
        c.recheck()
        publish(fd, 'identity-binding.json', canonical(value), 0o444, checkpoint=checkpoint)
        require(raw(fd, 'identity-binding.json', mode=0o444, links=(1,)) == canonical(value),
                'identity-binding', 'incomplete binding publication')
        require(consumed(fd, auth) == completion,
                'identity-binding', 'original consumption changed')
        c.recheck()
    return dict(status='fresh-identity-bound', installation_id=value['installation_id'],
                host_uuid=value['host_uuid'], fingerprint=value['fingerprint'],
                control_authorized=False, transport_enabled=False)


def bind_fresh_identity_live(host_uuid, fingerprint):
    """Run only after same-boot initialization and independent UUID selection."""
    require(os.geteuid() == 0, 'root-required', 'identity binding requires root')
    from .state_inspect import directory, metadata
    run = directory('/run')
    fd = None
    try:
        metadata(run, 0, 0, 0o755)
        fd = os.open('host-install', os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW, dir_fd=run)
        metadata(fd, 0, 0, 0o755)
        with lock(fd):
            projection = raw(fd, 'identity-consumed.json', mode=0o444, links=(1,2))
            require(projection is not None, 'identity-binding', 'same-boot projection absent')
            p = decode(projection)
            fields(p, 'schema kind boot_id bootstrap_sha256 marker_sha256 receipt control_authorized transport_enabled')
            boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
            require(p['schema'] == 1 and p['kind'] == 'zog-host-identity-projection'
                    and p['boot_id'] == boot_id and p['receipt']['fingerprint'] == fingerprint
                    and p['control_authorized'] is False and p['transport_enabled'] is False,
                    'identity-binding', 'projection differs')
            with inspect_live() as c:
                require(p['bootstrap_sha256'] == digest(c.bundle['bootstrap'])
                        and p['marker_sha256'] == digest(c.bundle['marker']),
                        'identity-binding', 'projection not bound to installed STATE')
                receipt_valid(p['receipt'], authorization(c.bundle))
                result = bind_fresh_identity(c,host_uuid,fingerprint,worker_process,boot_id,
                                             projected_receipt=p['receipt'])
                require(raw(fd, 'identity-consumed.json', mode=0o444, links=(1,2)) == projection,
                        'identity-binding', 'projection changed during binding')
                c.recheck()
                return result
    finally:
        if fd is not None: os.close(fd)
        os.close(run)


def worker_process(action, auth, receipt):
    """Use subprocess's credential setup, not a shell or root key loading."""
    request = dict(action=action, authorization=auth, receipt=receipt)
    result = subprocess.run([sys.executable, '-I', '-B', '-m', 'zog.host_install.identity_worker'], input=canonical(request),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=60,
                            user=970, group=970, extra_groups=[972, 973], close_fds=True,
                            cwd='/', env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    require(result.returncode == 0, 'identity-worker-failed', 'service-account worker failed; recovery required')
    return decode(result.stdout)


def authorize_live(requested_id):
    require(os.geteuid() == 0, 'root-required', 'installer authorization requires root')
    with inspect_live() as c: return authorize(c, requested_id)


def clear_projection(fd):
    names = ('identity-consumed.json', '.pending.identity-consumed.json')
    found = []
    for name in names:
        if raw(fd, name, mode=0o444, links=(1, 2)) is not None: found.append(name)
    for name in found:
        stat = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.st_nlink == 2:
            require(len(found) == 2 and os.stat(found[0], dir_fd=fd, follow_symlinks=False).st_ino ==
                    os.stat(found[1], dir_fd=fd, follow_symlinks=False).st_ino,
                    'projection-conflict', 'unrecognized runtime hardlink')
    for name in found: os.unlink(name, dir_fd=fd)
    os.fsync(fd)


def publish_projection(fd, bundle, result, boot_id):
    from .state_contract import identifier
    identifier(boot_id)
    value = dict(schema=1, kind='zog-host-identity-projection', boot_id=boot_id,
                 bootstrap_sha256=digest(bundle['bootstrap']), marker_sha256=digest(bundle['marker']),
                 receipt=result['receipt'], control_authorized=False, transport_enabled=False)
    receipt_valid(value['receipt'], authorization(bundle))
    publish(fd, 'identity-consumed.json', canonical(value), 0o444)
    return value


def initialize_live():
    require(os.geteuid() == 0, 'root-required', 'installer coordinator requires root')
    run = directory('/run')
    fd = None
    try:
        metadata(run, 0, 0, 0o755)
        fd = ensure_directory(run, 'host-install', 0, 0, 0o755)
        with lock(fd):
            # No stale same-boot projection survives a failed new coordinator run.
            clear_projection(fd)
            with inspect_live() as c:
                result = coordinate(c, worker_process)
                publish_projection(fd, c.bundle, result, Path('/proc/sys/kernel/random/boot_id').read_text().strip())
                c.recheck()
            return result
    except BaseException:
        if fd is not None:
            try: clear_projection(fd)
            except (OSError, StateError): pass
        raise
    finally:
        if fd is not None: os.close(fd)
        os.close(run)
