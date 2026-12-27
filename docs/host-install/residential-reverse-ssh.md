# Residential Host reverse SSH provisioning

## Scope and authority

First residential Qotom Host, with an existing Linux installation, existing
authorized command login, OpenSSH and systemd. This is an administrator-run
installation procedure, not a disk installation, compiler aggregate update,
automatic enrollment, or native acceptance. No new daemon, user, sudo rule,
cloud Host, residential inbound port mapping or Android UPnP is needed.

The target and controller contract is independently accepted
[host-deploy PR77 exact c849b609978cf816bc8877ca6e4f43fa7c74b595](https://github.com/zog144/host-deploy/pull/77#issuecomment-8122409887);
use its [immutable operating contract](https://github.com/zog144/host-deploy/blob/c849b609978cf816bc8877ca6e4f43fa7c74b595/docs/registry-operator-pass2.md).
The operator and target runtime must be from an independently accepted
compatible source selection; for the operating Host-registry, select the
independently accepted integrated PR77/PR78 successor when available and
authorized, not a downgrade that loses historical retirement handling.
[PR78 acceptance](https://github.com/zog144/host-deploy/pull/78#issuecomment-8131038903)
does not clear its native restart HOLD. This procedure neither reconciles
historical records nor authorizes starting that consumer. Do not change
the installed compiler aggregate or the AWS compiler Host.

All commands below are for a separately authorized native execution, with
the registry sole-operator fence and a trusted local Qotom console or
existing administrative access retained. Stop rather than choose substitute
accounts, identities, ports or permissions. Keep actual registration,
keys, fingerprints, account names, addresses, and command evidence in the
private operator record; never in this public repository.

## 1. Freeze the private provisioning record

| Item | Required selection / evidence |
| --- | --- |
| Target command login | Existing actual nonroot account; passwd home, UID and primary GID; no new compilation user |
| Target machine | Actual unique 32-character lowercase hexadecimal /etc/machine-id, nonzero; distinct from any clone |
| Target SSH server | Actual local IPv4 loopback reachable sshd port (normally 22), exact Ed25519 host public key |
| Workspace | New canonical 32-lowercase-hex workspace ID, issued once by the registry operator; check all published and reserved SSH/SSM custody |
| Target runtime | Exact accepted standalone host-deploy wheel, source receipt, SHA-256, verified offline dependency closure, absolute installed Python >=3.11 |
| Target command state | Canonical private persistent directory owned by that login, mode 0700 (not tmpfs or an ephemeral image layer) |
| Registry operator | Existing authorized gateway OS operator and existing private persistent gateway state directory |
| Registry tunnel server | Existing reachable registry SSH DNS name/IP, existing ingress port, independently verified Ed25519 host public key |
| Registry reverse login | Existing suitable registry account authorized for restricted remote forwarding; may be the existing operator if compatible with its other duties |
| Reverse listen port | Proposed first Qotom allocation: 22001 on 127.0.0.1 only; not reserved until registry checks and owner approval |
| Command credential | Registry operator's dedicated noninteractive command private key and matching target authorized public key |
| Tunnel credential | Separate noninteractive outbound private key on the Qotom and matching restricted public key on registry |

The workspace ID is neither host-identify identity nor machine-id. Generate
it once (for example, Python's uuid.uuid4().hex) and retain it; do not issue
another on retry. Likewise, do not regenerate the machine-id or SSH host
key on reconnect. If cloned/duplicate identity is discovered, stop and
resolve before first registration using authorized OS provisioning; do
not rotate an already registered identity.

The registry operator must check the requested port against all retained
registrations, other allocated or reserved services/ports, and the current
listener inventory (including IPv4 and IPv6). Readiness of a port today
is not a durable reservation. Record the unique allocation privately and
authorize only that port for the new outbound key. Never claim an existing
listener or change an existing registration. The existing registry SSH
ingress must be reachable outbound from LTE; only that ingress, not 22001,
is permitted through the registry firewall/security group. Never configure
a public listener for the forwarded target.

## 2. Prepare the target command runtime

On the Qotom, inspect the actual existing account via getent passwd, id,
and the actual home path and numeric ownership. Confirm the state path is
canonical, not a symlink, on persistent storage that is mounted and
available at boot (findmnt -T on the state path/parent). Confirm existing
OpenSSH server, SFTP subsystem, /bin/bash, /usr/bin/systemctl,
/usr/bin/systemd-run and /usr/bin/loginctl. Do not change the account's
shell, groups or privilege grants to make a probe pass.

Use the local trusted path to read the existing /etc/machine-id and
actual Ed25519 public key configured for sshd (normally
/etc/ssh/ssh_host_ed25519_key.pub); check the configured key and fingerprint
with sshd -T and ssh-keygen -lf. Send the complete public key type and base64
without comment privately over the trusted path. Do not trust a key
learned by connecting through the new tunnel. Retain the target host
private key only on the target. The registry SSH host public key used in
step 4 is different.

Obtain an exact host-deploy wheel and dependency closure from the owning
program, with source receipt and cryptographic hashes. Use the same
independently accepted compatible selection on the target and registry,
verify the receipts before installing, and retain the predecessor
runtime. The component package version alone is not a source pin.
A fresh isolated, administrator-owned virtual environment is sufficient;
for example, on the existing Qotom OS, after wheelhouse verification:

```sh
# Values from the approved private record; paths illustrative only.
# RUNTIME is a fresh canonical directory, e.g. /opt/zog/host-deploy-ssh/<exact-commit>.
# WHEELHOUSE and HASH_REQUIREMENTS refer to the reviewed offline closure.
python3 -m venv "$RUNTIME"
"$RUNTIME/bin/python" -m pip install --no-index --find-links "$WHEELHOUSE" \
    --require-hashes -r "$HASH_REQUIREMENTS"
"$RUNTIME/bin/python" -I -B -c 'import zog.host_deploy.ssh_target'
```

Run these as authorized administrator; the runtime and ancestors must be
protected against modification by the command login, but traversable and
readable by that login. Verify actual interpreter and installed file
hashes against the accepted wheel/RECORD; repeat the isolated import as
the selected login. No editable checkout, user-site fallback, ambient
PYTHONPATH, arbitrary pip upgrade or unsigned replacement. Record the
absolute interpreter path (no spaces, shell expansions or traversal)
for registration. The target worker is invoked by the controller with
that interpreter and launches its transient command unit with the same
interpreter; there is no target server daemon to install.

Create the new private state directory, for example
/home/ACTUAL_LOGIN/.local/state/host-deploy-ssh, using the actual canonical
persistent home or other explicitly selected durable path. For a fresh
directory only, with verified safe parent directories:

```sh
install -d -m 0700 -o "$TARGET_UID" -g "$TARGET_GID" "$TARGET_STATE"
```

If state already exists, inspect and preserve it; do not replace it,
reinitialize its lock or records, or silently repair ownership.
Prepare exactly this target JSON (replace every illustrative value):

```json
{
  "schema": 1,
  "workspace_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "target_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "login": "REPLACE_TARGET_LOGIN",
  "uid": 1000,
  "gid": 1000,
  "state_directory": "/home/REPLACE_TARGET_LOGIN/.local/state/host-deploy-ssh"
}
```

Publish it at /etc/zog/host-deploy-ssh.json as a canonical regular root-owned
file, 0644, with root-owned non-group/other-writable ancestors. Stage a
temporary file in the same protected directory, verify the exact JSON,
then publish atomically without replacing an existing different file.
Identical retained configuration is the only acceptable retry; a different
record or existing ledger requires custody review. Directory and runtime
must be available independently of caller sessions.

For the existing nonroot selected login, enable persistent user manager
only with owner authorization:

```sh
loginctl enable-linger "$TARGET_LOGIN"
loginctl show-user "$TARGET_UID" --property=Linger --value
systemctl status "user@${TARGET_UID}.service" --no-pager
# In an authorized session as TARGET_LOGIN (not root):
XDG_RUNTIME_DIR="/run/user/$TARGET_UID" \
DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$TARGET_UID/bus" \
systemctl --user show-environment >/dev/null
```

Require Linger=yes and the operational manager/bus for that exact UID.
If necessary use the existing OS logind/PAM procedure to start the
manager; do not create a new account or grant privileges. The target
worker checks machine-id, login, effective UID/GID, private state and
manager readiness on probe. This is distinct from the system service
that maintains the reverse connection.

## 3. Authorize the independent command-login key

The existing registry operator generates or selects an explicitly
authorized dedicated command key (for unattended BatchMode use), e.g.
Ed25519 in a fresh private path below the existing gateway state keys
directory. For a new key only, as the existing operator, with umask 077:

```sh
ssh-keygen -t ed25519 -N '' -f "$COMMAND_IDENTITY_FILE"
```

The canonical private key must be regular, mode 0600, operator-owned;
parents must be protected. Do not copy the private key to the Qotom.
Provide only the public key to its trusted administrator. Prefer this
key-specific target authorized_keys line, using the effective existing
AuthorizedKeysFile and exact public key:

```text
restrict,from="127.0.0.1" ssh-ed25519 REPLACE_COMMAND_PUBLIC_KEY_BASE64
```

The reverse client connects to the target's IPv4 loopback sshd, hence the
source constraint. Restrict disables forwarding, PTY, agent, X11 and
user rc, but permits the actual Python command and SFTP; do not force
an incompatible single command or internal-sftp for this key. This is an
authorized command-login credential, not a sandbox against that login's
existing OS capabilities. Preserve any other authorized keys. Inspect
the actual authorized-key source(s), file ownership/modes and effective
sshd policy (including Match blocks, authentication methods and SFTP).
Avoid duplicate unrestricted entries for this key. Validate sshd -t
before any necessary authorized reload; retain independent admin access
and do not broaden existing password, root or privilege policy. Confirm
the actual sshd listens on the selected local IPv4 port. No inbound
residential firewall opening is needed; preserve other existing approved
local administrative access.

## 4. Authorize only the outbound reverse connection

Use the existing registry ingress SSH service and existing suitable
registry account. Obtain its actual Ed25519 SSH server public key by a
trusted registry administrative path. In a fresh Qotom private staging
location generate a different Ed25519 key using ssh-keygen -t ed25519
-N '' -f <fresh-key-path> as the selected existing target login. Securely
install only this private key at
/etc/zog/reverse-ssh/outbound_ed25519, owned by that login, 0600, with
root-controlled canonical directory /etc/zog/reverse-ssh (0755 or tighter
with appropriate traverse permission); remove the transient private
staging copy after verification. Publish the matching public key only
to the registry's existing appropriate key authorization source.

For the authorized proposed port 22001 the registry key line is:

```text
restrict,port-forwarding,permitlisten="127.0.0.1:22001",command="/bin/false" ssh-ed25519 REPLACE_TUNNEL_PUBLIC_KEY_BASE64
```

Replace the port with the approved allocation and verify the forced
failure command exists. This key permits no useful session command,
shell, SFTP, PTY, X11, agent forward or user rc. Restrict plus
port-forwarding and permitlisten alone do NOT prohibit client-side
forwarding; enforce the following effective existing sshd settings as
well. Example scope using the existing registry reverse login (replace
the account and allocated port; the Match scope and include placement
must be reviewed against the entire configuration):

```text
Match User REPLACE_REGISTRY_TUNNEL_LOGIN
    AllowTcpForwarding remote
    AllowStreamLocalForwarding no
    PermitOpen none
    PermitListen 127.0.0.1:22001
    GatewayPorts no
    PermitTunnel no
    ClientAliveInterval 15
    ClientAliveCountMax 3
Match all
```

This supplements the per-key restriction, not a replacement for it.
For further Hosts sharing the account, maintain the explicitly approved
PermitListen allowlist and one exact permitlisten entry per key. The
account-wide policy affects its other keys/sessions: use it only if it
is compatible with all existing approved uses, or equivalent narrower
effective policy already supported by the existing sshd. In particular
do not disable the current registry administrative access or replace its
authorized keys. If the suitable account/policy cannot be confirmed,
stop for owner review; no new account, second sshd, proxy daemon, or
broader forwarding permission is a fallback.

Verify policy with sshd -t and sshd -T -C for both tunnel and ordinary
existing administrative connections, including applicable Match
conditions (LTE client addresses can change). Require remote-only TCP,
no stream-local or tun forwarding, loopback-only assigned listen port,
no account-level ForceCommand that overrides the tunnel key's denial of sessions, and no
unrestricted duplicate authorization. Review the effective policy of
ordinary admin connections before authorized reload of existing sshd;
keep the current administrative session open. Back up previous config
and keys privately. The server's listen restrictions constrain the
registry side; the target's root-protected SSH client configuration
selects the actual forwarding destination. They do not cryptographically
prove the destination; the separate target host pin, machine-id and
login checks provide that binding when host-deploy connects.

The existing account must accept this key noninteractively; never relax
a required MFA or password/key policy. Both key halves are different
from the command-login key. The outbound key does not confer a registry
shell or target command login. It is accessible to the existing selected
target principal; this arrangement does not add an isolation boundary
between that principal's commands and its tunnel credential.

## 5. Install the systemd-supervised outbound connection

Use [the system service template](../../examples/systemd/host-deploy-reverse-ssh.service.in)
and [the client configuration template](../../examples/ssh/host-deploy-reverse-ssh.conf.in)
from the reviewed host-install source. They are source examples, not
automatically installed or enabled by host-install. Render the tokens
from the approved record:

| Token | Value |
| --- | --- |
| TARGET_UID / TARGET_GID | Actual existing command login's numeric UID/GID |
| REGISTRY_ADDRESS / REGISTRY_SSH_PORT | Actual registry SSH ingress, not reverse listener |
| REGISTRY_TUNNEL_LOGIN | Existing approved reverse login |
| REVERSE_PORT | Uniquely reserved registry loopback port |
| TARGET_SSH_PORT | Actual target loopback sshd port |

Render only validated host/address, account, numeric IDs and port tokens;
reject unresolved tokens, whitespace/newlines, shell metacharacters and
out-of-range ports. Install root-owned 0644 files at
/etc/systemd/system/host-deploy-reverse-ssh.service and
/etc/zog/reverse-ssh/ssh_config. Install root-owned 0644 known_hosts
at /etc/zog/reverse-ssh/known_hosts with exactly the trusted registry
SSH server pin (not the target host key):

```text
zog-host-registry-tunnel ssh-ed25519 REPLACE_REGISTRY_SERVER_PUBLIC_KEY_BASE64
```

Protect the full configuration ancestry. Back up conflicting existing
files and stop for custody review rather than overwrite them. Confirm
file ownership, permission, and the target private key fingerprint.
Check the rendered service and SSH configuration without connecting:

```sh
systemd-analyze verify /etc/systemd/system/host-deploy-reverse-ssh.service
# As the selected target login:
ssh -G -F /etc/zog/reverse-ssh/ssh_config host-registry-tunnel
```

Verify effective user, independently pinned server, exact single
127.0.0.1:REVERSE_PORT to 127.0.0.1:TARGET_SSH_PORT forward,
no agent/proxy/multiplexing/ambient identity use and no interactive
fallback. With owner authorization, after the registry key and port
policy are ready:

```sh
systemctl daemon-reload
systemctl enable --now host-deploy-reverse-ssh.service
systemctl status host-deploy-reverse-ssh.service --no-pager
journalctl -u host-deploy-reverse-ssh.service --no-pager -n 40
```

The system manager runs the SSH client as the existing target login;
the separate persistent user manager runs finite host-deploy commands.
SSH is foreground (-n -N -T), strict pinned and single-forward only,
with ExitOnForwardFailure, 10-second connect timeout and 15-second
keepalive / three unanswered replies. Restart=always with a fixed
20-second delay (no finite start limit) reconnects after clean closure,
failure, LTE loss or boot without a login session. Registry keepalives
help release orphaned listeners after an outage. No command execution
is retried by the tunnel service. Repeated bind/auth/key errors are
diagnostics, not a reason to choose another port, pin or credential.
A healthy systemd unit alone does not prove a functioning forward.

On the registry check ss -ltnp for the allocated port and require the
exact IPv4 127.0.0.1 listener, never 0.0.0.0, :: or a public IP;
confirm the target sshd is reachable through the forwarded socket with
the independently pinned command login. ExitOnForwardFailure checks
listener creation, not the final target SSH service. No public probe
or router/hotspot inbound configuration is necessary.

## 6. Deliver exact registration to host-deploy

The private registration JSON for the first Qotom has **exactly** the
PR77 keys below; this is a template, not a real registration:

```json
{
  "transport": "ssh",
  "workspace_id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "target_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  "endpoint": "127.0.0.1",
  "port": 22001,
  "login": "REPLACE_TARGET_LOGIN",
  "identity_file": "/var/lib/host-deploy-gateway/keys/REPLACE_COMMAND_KEY",
  "host_key": "ssh-ed25519 REPLACE_TARGET_SERVER_PUBLIC_KEY_BASE64",
  "python": "/opt/zog/host-deploy-ssh/REPLACE_SOURCE_COMMIT/bin/python"
}
```

The workspace_id, target_id and login must equal target JSON exactly.
The target_id is actual machine-id. The port must equal the target client
RemoteForward and registry key permitlisten allocation. identity_file
is the existing registry operator's command private key, NOT the outbound
tunnel key. host_key is the pinned target sshd public key, NOT the registry
server key. python is the installed absolute target interpreter. Store
the actual JSON privately as an operator-owned 0600 file; use no shell
expansion in its values.

Once registry runtime selection is independently accepted and separately
authorized, use the existing operator CLI under the sole-operator fence
(not the gateway consumer restart). With the actual verified permanent
gateway state (normally /var/lib/host-deploy-gateway) and private file:

```sh
host-deploy-gateway --state-directory "$STATE" registry-register-ssh "$PRIVATE_REGISTRATION"
host-deploy-gateway --state-directory "$STATE" registry-workspaces
host-deploy-gateway --state-directory "$STATE" registry-status "$WORKSPACE_ID"
# Separate owner authorization for command selection:
host-deploy-gateway --state-directory "$STATE" registry-enable "$WORKSPACE_ID"
```

Registration and enable probe the exact target; the registration is
immutable, equality retry is idempotent and duplicate custody is refused.
Do not use listing absence as proof of an unreserved workspace ID.
If interrupted, inspect exact state and retry only identical registration
under the fence. Do not replace a different registration, widen the key
pin, choose another ID to bypass conflicts, start the consumer, or alter
any SSM custody. Pass 1 portable AWS checkpoints do not export these SSH
records or credential files.

## 7. Native evidence and recovery gates (Work only)

After explicit separate approval, test on the selected noncompiler Qotom
before any compiler migration. Retain private evidence:

- Exact source receipt, wheel/dependency hashes, installed-byte checks,
  existing identities, effective sshd settings, single listener and
  account/manager readiness. Verify that a wrong target key or machine-id
  fails; no ambient fallback. Negative probes must be nonexecuting and
  must never change live registration to exercise a wrong key.
- Outbound key accepts only the assigned loopback remote TCP listen
  port. Explicitly test refusal of a second/unapproved port, nonloopback
  listening, local TCP and stream-local forwarding, session commands,
  SFTP and PTY. For local forwarding, the local client may create its own socket before the server denies a forwarded channel: verify the channel is denied, not merely the client process status. Test actual listener inventory; do not request a real
  external listener. Use an authorized disposable fixture or harmless
  refused requests with no existing port interference. Preserve ordinary
  registry administrator access.
- Two authorized clients using the same permanent registry state: inspect
  selection, submit a harmless finite marker command with a single
  approved fresh request ID, observe its terminal result and confirm
  exact duplicate identity and refusal of changed script with same ID.
  Observe via registry-command-status and registry-command-observe;
  never use submit to recover an uncertain acknowledgement. Use the
  exact commands and limits in PR77's operating contract. After the
  owner approves a harmless new execution, for example (REQUEST_ID is a
  new retained canonical 32-lowercase-hex ID):

  ```sh
  printf '%s\n' 'printf "%s\n" residential-ssh-test' |
      host-deploy-gateway --state-directory "$STATE" registry-command-submit \
          "$WORKSPACE_ID" "$REQUEST_ID" --seconds 120
  host-deploy-gateway --state-directory "$STATE" registry-command-status "$WORKSPACE_ID" "$REQUEST_ID"
  host-deploy-gateway --state-directory "$STATE" registry-command-observe "$WORKSPACE_ID" "$REQUEST_ID"
  ```

  Require a matching terminal Success, expected output and command ID.
  Reuse precisely the original intent only for the approved duplicate
  regression after terminal observation; never replay an uncertain job.
- Disconnect LTE during an approved harmless finite command; verify
  listener recovery on the same port, that the command was not replayed,
  correct terminal/uncertain status and matching command identity.
  Confirm stored terminal records survive reconnect and a separately
  authorized reboot; nonterminal old-boot work is Interrupted or Unknown,
  not automatically resumed. Recheck Linger=yes and the same user
  manager, runtime, target host key and state after reboot.
- Test single-file SFTP staging with fresh private paths and compare
  bytes, size and SHA-256 both ways. No promotion or compiler migration.
- Back up complete registry state and credential files and the target
  command-state directory under the respective approved writer fences;
  preserve target and registry identity. No simultaneous restored writers.
  If either ledger/identity is missing or differs, hold and reconcile
  externally. Absence of target evidence does not prove nonexecution.

Rollback of this new connectivity, when authorized: stop/disable the
new reverse service, confirm the loopback listener disappears, withdraw
only the corresponding outbound public-key authorization and restore
the reviewed registry policy without disturbing other users, ports
or keys. Do not delete either ledger, registration, command-login
identity, target machine-id or host key. Retain the exact wheel and
private receipts for reconciliation. Stop does not terminate an independently
running target command. Key rotation, registration replacement and
retirement are separate reviewed custody operations. Do not revert the
gateway to a binary unaware of previously published retirement tombstones.

This document provides source-level provisioning only. Native port allocation,
key authorization, installation, service activation, registration, command
selection, LTE interruption, reboot and compiler migration remain unperformed.
