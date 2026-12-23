"""Regression for native systemd 252 systemctl show empty-array rendering."""
import pytest

from zog.host_install import compiler_systemd_command_identity as identity


KEYS = (
    "FragmentPath", "DropInPaths", "ExecStart", "ExecStartPre", "User", "Group",
    "SupplementaryGroups", "WorkingDirectory", "EnvironmentFiles", "Environment",
    "ExecStartPost", "ExecStop", "ExecStopPost", "ProtectSystem", "ReadWritePaths",
    "PrivateMounts", "PrivateNetwork", "NoNewPrivileges", "CapabilityBoundingSet",
    "MemoryMax", "TasksMax", "UnitFileState", "LoadState", "ActiveState", "SubState",
    "MainPID", "ControlPID", "InvocationID", "Job", "NeedDaemonReload", "ControlGroup",
)

# Exact relevant shape returned by the replacement Amazon Linux 2023 Host.
NATIVE = """ExecStart={ path=/var/lib/zog/compiler-installation/prefixes/pr87-17553165168/runtime/bin/python ; argv[]=/var/lib/zog/compiler-installation/prefixes/pr87-17553165168/runtime/bin/python -I -B -m zog.root_control.daemon ; ignore_errors=no ; start_time=[Tue 2026-12-22 18:45:55 UTC] ; stop_time=[n/a] ; pid=431852 ; code=(null) ; status=0/0 }
MemoryMax=infinity
TasksMax=2255
Environment=ROOT_CONTROL_SOCKET=/run/zog/root-control.sock ROOT_CONTROL_SOCKET_GID=24201 ROOT_CONTROL_JOURNAL_BARRIER=1
WorkingDirectory=/
CapabilityBoundingSet=cap_chown cap_dac_override
User=root
Group=root
SupplementaryGroups=
ReadWritePaths=
PrivateNetwork=no
PrivateMounts=no
ProtectSystem=no
NoNewPrivileges=no
LoadState=loaded
FragmentPath=/etc/systemd/system/zog-root-control.service
DropInPaths=
UnitFileState=static
ActiveState=active
SubState=running
MainPID=431852
ControlPID=0
InvocationID=0123456789abcdef0123456789abcdef
Job=
NeedDaemonReload=no
ControlGroup=/system.slice/zog-root-control.service
"""


def test_native_systemd_252_omitted_empty_arrays_are_normalized_only_by_allowlist():
    raw = identity.parse_show_output(NATIVE, KEYS)
    assert set(raw) == set(KEYS)
    for name in identity.EMPTY_ARRAY_PROPERTIES:
        assert raw[name] == ""
    assert raw["ExecStart"].startswith("{ path=/var/lib/")
    assert raw["MemoryMax"] == "infinity"
    assert raw["TasksMax"] == "2255"


def test_native_empty_execstartpre_flows_through_command_normalizer():
    raw = identity.parse_show_output(NATIVE, KEYS)
    command_keys = ("ExecStart", "ExecStartPre")
    stable, evidence = identity.normalize_effective(
        {key: raw[key] for key in command_keys}, command_keys)
    assert len(stable["ExecStart"]) == 1
    assert stable["ExecStartPre"] == []
    assert evidence["ExecStartPre"] == []


def test_missing_scalar_property_still_refuses():
    with pytest.raises(identity.CommandIdentityHold, match="incomplete manager evidence"):
        identity.parse_show_output("User=root\n", ("User", "Group", "LoadState", "EnvironmentFiles",
            "ExecStartPre", "ExecStartPost", "ExecStop", "ExecStopPost"))


@pytest.mark.parametrize("output", [
    "User=root\nUnexpected=value\n",
    "User=root\nUser=root\n",
    "User root\n",
])
def test_unknown_duplicate_or_malformed_property_still_refuses(output):
    with pytest.raises(identity.CommandIdentityHold):
        identity.parse_show_output(output, ("User", "EnvironmentFiles", "ExecStartPre",
            "ExecStartPost", "ExecStop", "ExecStopPost"))


def test_nonempty_hook_is_not_erased_or_misclassified_as_empty():
    output = "User=root\nExecStop={ path=/usr/bin/true ; argv[]=/usr/bin/true ; ignore_errors=no }\n"
    raw = identity.parse_show_output(output, ("User", "EnvironmentFiles", "ExecStartPre",
        "ExecStartPost", "ExecStop", "ExecStopPost"))
    assert raw["ExecStop"].startswith("{ path=/usr/bin/true")
