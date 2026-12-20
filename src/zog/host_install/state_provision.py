"""Offline record overlays and explicit, verified live STATE preparation."""
import hashlib
import os
from pathlib import Path
from .state_contract import (CONFIG, StateError, canonical, digest, host_slots,
                             installation_mode, require, validate)
from .state_inspect import VerifiedState, _mount, accounts_match, directory, load_configuration, metadata
from .state_io import ensure_directory, lock, publish, raw


def transition(bundle, previous):
    validate(bundle)
    b = bundle['bootstrap']
    operation = bundle['installation']['operation']
    require(operation in ('fresh', 'upgrade', 'reinstall'), 'transition-not-supported', 'migration/recovery need a dedicated operation')
    if previous is None:
        require(operation == 'fresh' and b['mode'] == 'fresh' and b['initialization']['expected_fingerprint'] is None,
                'previous-records-required', 'only fresh publication may omit previous records')
        return
    validate(previous)
    require(operation in ('upgrade', 'reinstall'), 'transition-not-supported', 'fresh cannot replace an installation')
    old = previous['bootstrap']
    for field in ('installation_id', 'state', 'initialization', 'registries', 'control_authority'):
        require(canonical(b[field]) == canonical(old[field]), 'transition-conflict', field)
    require(b['mode'] in ('existing', old['mode']) and b['configuration_revision'] > old['configuration_revision'],
            'transition-conflict', 'mode/revision')
    require(bundle['installation']['record_id'] != previous['installation']['record_id'], 'transition-conflict', 'record ID must change')
    old_install = previous['installation']
    new_install = bundle['installation']
    old_mode, new_mode = installation_mode(old_install), installation_mode(new_install)
    require(old_mode == new_mode, 'transition-conflict',
            'installation mode changes require an explicit migration operation')
    if new_mode == 'resident':
        selected = new_install['installer_recorded']['expected_slot']
        if 'host_slots' in old_install['installer_recorded']:
            require('host_slots' in new_install['installer_recorded'],
                    'transition-conflict', 'known slot provenance cannot be dropped')
        if old_install['installer_recorded']['expected_slot'] != selected:
            require('host_slots' in new_install['installer_recorded'],
                    'transition-conflict', 'slot switch must preserve both slot identities')
        old_slots, new_slots = host_slots(old_install), host_slots(new_install)
        for slot in ('HOST-A', 'HOST-B'):
            if slot != selected:
                require(canonical(new_slots[slot]) == canonical(old_slots[slot]),
                        'transition-conflict', 'inactive host slot provenance changed')
    else:
        require(canonical(new_install['installer_recorded']['host_os']) ==
                canonical(old_install['installer_recorded']['host_os']),
                'transition-conflict', 'external host ownership changed')


def stage_overlay(bundle, output, previous=None, ca_bytes=None, checkpoint=lambda _: None):
    """Create an offline overlay, never select a slot or modify a live /etc."""
    require(os.geteuid() == 0, 'root-required', 'offline ownership publication requires root')
    transition(bundle, previous)
    ca_bytes = ca_bytes or {}
    expected = {r['registry_id']: r['ca'] for r in bundle['bootstrap']['registries'] if r['ca'] is not None}
    require(set(ca_bytes) == set(expected), 'ca-set', 'provide exactly the referenced CA certificates')
    for name, value in ca_bytes.items():
        require(type(value) is bytes and len(value) <= 65536 and hashlib.sha256(value).hexdigest() == expected[name]['sha256'], 'ca-digest', name)
    output = Path(output).absolute()
    require(output.name not in ('', '.', '..'), 'unsafe-path', 'new overlay directory required')
    parent = directory(str(output.parent))
    root = None
    try:
        # Existing unrelated directories are never adopted as an overlay.
        try:
            os.mkdir(output.name, 0o700, dir_fd=parent); os.fsync(parent)
        except FileExistsError:
            check = os.open(output.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                metadata(check, 0, 0, 0o700)
                names = set(os.listdir(check))
                require(names <= {'.host-install.lock', 'overlay-intent.json', '.pending.overlay-intent.json', 'etc', '.pending-dir.etc'} and
                        ('overlay-intent.json' in names or '.pending.overlay-intent.json' in names or not names or names == {'.host-install.lock'}),
                        'overlay-conflict', 'unrelated output directory')
            finally: os.close(check)
        root = os.open(output.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        metadata(root, 0, 0, 0o700)
        with lock(root):
            intent = dict(schema=1, kind='zog-offline-overlay', bundle_sha256=digest(bundle),
                          previous_sha256=digest(previous) if previous is not None else None)
            publish(root, 'overlay-intent.json', canonical(intent), 0o444, checkpoint=checkpoint)
            opened = []
            fd = root
            try:
                for part in ('etc', 'zog', 'host-install'):
                    fd = ensure_directory(fd, part, 0, 0, 0o755, checkpoint); opened.append(fd)
                for name in ('accounts', 'installation'):
                    publish(fd, name + '.json', canonical(bundle[name]), 0o444, checkpoint=checkpoint)
                if ca_bytes:
                    ca = ensure_directory(fd, 'ca', 0, 0, 0o755, checkpoint)
                    try:
                        for name, value in ca_bytes.items(): publish(ca, name + '.pem', value, 0o444, checkpoint=checkpoint)
                    finally: os.close(ca)
                # Bootstrap's presence commits this coherent record set.
                publish(fd, 'bootstrap.json', canonical(bundle['bootstrap']), 0o444, checkpoint=checkpoint)
                os.fsync(root); os.fsync(parent)
            finally:
                for child in reversed(opened): os.close(child)
        return dict(status='offline-overlay-published', output=str(output), bundle_sha256=digest(bundle),
                    slot_selected=False, identity_created=False)
    finally:
        if root is not None: os.close(root)
        os.close(parent)


def open_volume():
    """Verified device/namespace context, before requiring a volume marker/tree."""
    require(os.geteuid() == 0, 'root-required', 'STATE provisioning requires root')
    bundle = load_configuration()
    accounts_match()
    mount = _mount(bundle)
    fd = directory('/state')
    context = VerifiedState(bundle, fd, mount)
    try:
        metadata(fd, 0, 0, 0o755)
        dev = os.fstat(fd).st_dev
        require(f'{os.major(dev)}:{os.minor(dev)}' == mount['device'], 'mount-changed', 'descriptor device mismatch')
        context.recheck()
        return context
    except BaseException:
        context.close()
        raise


def layout_record(bundle, kind):
    return canonical(dict(schema=1, kind=kind, marker_sha256=digest(bundle['marker'])))


def prepared_layout(c):
    require(raw(c.fd, '.zog-prepared.json', mode=0o444) == layout_record(c.bundle, 'zog-state-prepared'),
            'layout-not-prepared', 'durably completed STATE layout required')


def prepare_tree(c, initialize_volume=None, checkpoint=lambda _: None, *, service_ids=(970, 970, 971, 971)):
    """Internal trusted-context helper; service_ids override is only for fixtures."""
    b = c.bundle['bootstrap']
    c.recheck()
    marker = raw(c.fd, '.zog-state.json', mode=0o444, links=(1, 2))
    if marker is None:
        require(initialize_volume == b['state']['state_volume_id'] and b['mode'] == 'fresh',
                'volume-initialization-required', 'explicit volume ID required on a fresh unmarked filesystem')
        names = set(os.listdir(c.fd))
        require(names <= {'lost+found', '.host-install.lock', '.pending..zog-state.json',
                          '.zog-preparation.json', '.pending..zog-preparation.json'},
                'nonempty-unmarked-volume', 'refusing to adopt existing data')
        if 'lost+found' in names:
            lost = os.open('lost+found', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=c.fd)
            try:
                metadata(lost, 0, 0, 0o700)
                require(not os.listdir(lost) and os.fstat(lost).st_dev == os.fstat(c.fd).st_dev,
                        'nonempty-unmarked-volume', 'lost+found')
            finally: os.close(lost)
    else:
        require(marker == canonical(c.bundle['marker']), 'marker-mismatch', 'foreign or noncanonical marker')
        require(raw(c.fd, '.zog-preparation.json', mode=0o444, links=(1, 2)) ==
                layout_record(c.bundle, 'zog-state-preparation'), 'layout-not-authorized', 'missing preparation intent')
    with lock(c.fd):
        c.recheck()
        publish(c.fd, '.zog-preparation.json', layout_record(c.bundle, 'zog-state-preparation'), 0o444, checkpoint=checkpoint)
        publish(c.fd, '.zog-state.json', canonical(c.bundle['marker']), 0o444, checkpoint=checkpoint)
        done = raw(c.fd, '.zog-prepared.json', mode=0o444, links=(1, 2))
        if done is not None:
            require(done == layout_record(c.bundle, 'zog-state-prepared'), 'layout-conflict', 'completion mismatch')
        def component(parent, name, uid, gid, mode):
            if done is None: return ensure_directory(parent, name, uid, gid, mode, checkpoint)
            # A completed layout is verified, never reconstructed. Missing trust
            # or journal directories must not become new empty state on reboot.
            child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                metadata(child, uid, gid, mode)
                require(os.fstat(child).st_dev == os.fstat(c.fd).st_dev, 'nested-mount', name)
                return child
            except BaseException:
                os.close(child)
                raise
        installer = component(c.fd, 'host-install', 0, 0, 0o755)
        try:
            operations = component(installer, 'operations', 0, 0, 0o700)
            try:
                if done is None:
                    require(not set(os.listdir(operations)) & {'identity-authorization.json', 'identity-consumed.json'},
                            'layout-conflict', 'identity operation exists before layout completion')
            finally: os.close(operations)
            records = component(installer, 'installations', 0, 0, 0o755)
            try: publish(records, c.bundle['installation']['record_id'] + '.json', canonical(c.bundle['installation']), 0o444, checkpoint=checkpoint)
            finally: os.close(records)
        finally: os.close(installer)
        uid, gid, box_uid, box_gid = service_ids
        home = component(c.fd, 'host-discover', uid, gid, 0o700)
        try:
            for name in ('trust', 'control', 'registries', 'health'):
                child = component(home, name, uid, gid, 0o700); os.close(child)
        finally: os.close(home)
        box = component(c.fd, 'box-control', box_uid, box_gid, 0o700); os.close(box)
        c.recheck()
        publish(c.fd, '.zog-prepared.json', layout_record(c.bundle, 'zog-state-prepared'), 0o444, checkpoint=checkpoint)
        c.recheck()
    return dict(status='state-prepared', identity_created=False, control_authorized=False)


def prepare_live(initialize_volume=None):
    with open_volume() as c:
        require(c.bundle['marker']['kind'] == 'zog-state-volume',
                'state-backend', 'mounted STATE requires state-prepare')
        return prepare_tree(c, initialize_volume)


def ensure_directory_mountpoint(root_fd):
    """Create only the empty /state directory entry, anchored at verified root."""
    require(os.geteuid() == 0, 'root-required', 'directory STATE setup requires root')
    try:
        os.mkdir('state', 0o755, dir_fd=root_fd)
        os.fsync(root_fd)
    except FileExistsError:
        pass
    fd = os.open('state', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                 dir_fd=root_fd)
    try:
        metadata(fd, 0, 0, 0o755)
        require(os.fstat(fd).st_dev == os.fstat(root_fd).st_dev,
                'nested-mount', '/state')
        os.fsync(fd)
    finally:
        os.close(fd)


def prepare_directory_live(initialize_state_id):
    """Explicit root-only directory STATE preparation; no mount/device creation.

    Existing generic layout publication is reused only after the canonical
    configuration and root-block backing are verified. A preexisting unmarked
    populated directory remains an unrecoverable hold, not an adoption path.
    """
    # Verify selected root storage before creating even the mountpoint.
    # This explicit install command is the only path allowed to create /state.
    bundle = load_configuration()
    require(bundle['marker']['kind'] == 'zog-state-directory',
            'state-backend', 'root-directory backend must be selected explicitly')
    require(initialize_state_id == bundle['bootstrap']['state']['state_volume_id'],
            'state-identity', 'exact configured STATE ID required')
    accounts_match()
    backing = _mount(bundle)
    require(backing.get('backend') == 'root-directory',
            'wrong-directory-backing', 'root filesystem identity was not verified')
    root_fd = directory('/')
    try:
        ensure_directory_mountpoint(root_fd)
    finally:
        os.close(root_fd)
    with open_volume() as c:
        require(c.bundle['marker']['kind'] == 'zog-state-directory',
                'state-backend', 'root-directory backend must be selected explicitly')
        return dict(prepare_tree(c, initialize_state_id),
                    backend='root-directory', filesystem_independent=False)


def apply_root_directory_overlay_live(bundle, overlay, *, ca_bytes=None):
    """Explicit non-destructive live publication for a selected root-directory Host.

    Reuses the dedicated-STATE installer's account and configuration writer.
    This does not authorize identity initialization, service launch, a mount,
    an executable selector or a controller grant. It cannot replace existing
    conflicting live records and never adopts unrelated /state contents.
    """
    require(os.geteuid() == 0, 'root-required', 'live overlay apply requires root')
    validate(bundle)
    require(bundle['marker']['kind'] == 'zog-state-directory' and
            bundle['installation']['operation'] == 'fresh' and
            bundle['bootstrap']['mode'] == 'fresh',
            'live-overlay', 'only explicitly selected fresh root-directory STATE')
    from .state_inspect import _mount
    from .state_device import ensure_accounts, publish_configuration, _host_transaction_lock
    ca_bytes = ca_bytes or {}
    expected_ca = {r['registry_id']: r['ca'] for r in bundle['bootstrap']['registries']
                   if r['ca'] is not None}
    require(set(ca_bytes) == set(expected_ca), 'live-overlay', 'CA selection differs')
    for name, data in ca_bytes.items():
        require(type(data) is bytes and len(data) <= 65536 and
                hashlib.sha256(data).hexdigest() == expected_ca[name]['sha256'],
                'live-overlay', 'CA bytes differ')

    # The original offline overlay must already be committed with its exact
    # canonical input. It is never assumed to have updated /etc.
    overlay = Path(overlay)
    require(overlay.is_absolute() and overlay.name not in ('', '.', '..')
            and overlay.resolve(strict=True) == overlay and not overlay.is_symlink(),
            'live-overlay', 'canonical protected offline overlay required')
    # No source bytes can be selected through a writable ancestor; a staged
    # directory under /tmp or an owner-writable path is not installation
    # authority even when its leaf files have root-only ownership.
    for ancestor in (Path('/'), *reversed(overlay.parents)):
        ancestor_fd = directory(str(ancestor))
        try:
            st = os.fstat(ancestor_fd)
            require(st.st_uid == st.st_gid == 0 and not st.st_mode & 0o022,
                    'live-overlay', 'writable or foreign overlay parent')
        finally: os.close(ancestor_fd)
    parent = directory(str(overlay.parent))
    try:
        output = os.open(overlay.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        try:
            metadata(output, 0, 0, 0o700)
            from .state_io import raw
            intent = raw(output, 'overlay-intent.json', mode=0o444)
            require(intent == canonical(dict(schema=1, kind='zog-offline-overlay',
                                              bundle_sha256=digest(bundle),
                                              previous_sha256=None)),
                    'live-overlay', 'overlay intent differs')
            for rel, body in (('accounts.json', canonical(bundle['accounts'])),
                              ('installation.json', canonical(bundle['installation'])),
                              ('bootstrap.json', canonical(bundle['bootstrap']))):
                inner = directory(str(overlay/'etc/zog/host-install'))
                try:
                    metadata(inner, 0, 0, 0o755)
                    require(raw(inner, rel, mode=0o444) == body,
                            'live-overlay', 'offline overlay record differs: '+rel)
                finally: os.close(inner)
            if ca_bytes:
                ca_dir = directory(str(overlay/'etc/zog/host-install/ca'))
                try:
                    metadata(ca_dir, 0, 0, 0o755)
                    for name, data in ca_bytes.items():
                        require(raw(ca_dir, name+'.pem', mode=0o444) == data,
                                'live-overlay', 'offline CA bytes differ: '+name)
                finally: os.close(ca_dir)
        finally: os.close(output)
    finally: os.close(parent)

    # Validate root UUID/PARTUUID, writable backing, and no independently
    # mounted /state before modifying local accounts or configuration.
    require(_mount(bundle)['backend'] == 'root-directory',
            'live-overlay', 'selected root filesystem differs')
    with _host_transaction_lock():
        # Recheck under the same existing root-held writer fence. The
        # accounts/config files use existing fail-closed idempotent publishers.
        require(_mount(bundle)['backend'] == 'root-directory',
                'live-overlay', 'root backing changed')
        require(not Path('/state').is_symlink(),
                'live-overlay', 'redirected Host STATE')
        if Path('/state').exists():
            state_fd = directory('/state')
            try:
                metadata(state_fd, 0, 0, 0o755)
                require(not os.listdir(state_fd),
                        'live-overlay', 'preexisting Host STATE needs separately reviewed recovery')
            finally: os.close(state_fd)
        ensure_accounts()
        publish_configuration(bundle, ca_bytes)
        actual = load_configuration()
        require(canonical(actual) == canonical(bundle),
                'live-overlay', 'installed configuration differs')
        return dict(status='fresh-root-directory-overlay-installed',
                    installation_id=bundle['installation']['installation_id'],
                    state_volume_id=bundle['bootstrap']['state']['state_volume_id'],
                    identity_created=False, control_authorized=False,
                    service_started=False, selector_published=False)
