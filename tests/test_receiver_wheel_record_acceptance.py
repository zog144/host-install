"""Disposable real root-control wheel + installed-file RECORD acceptance.

This does not run HTTPS, open a credential, install on an enrolled Host,
create a station operation, or approve a native receiver.
"""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
import tempfile

import pytest

from zog.host_install import issuer_cross_host_adoption as adoption


@pytest.mark.skipif(os.geteuid() != 0, reason="actual root-owned wheel test")
def test_corrected_receiver_real_wheel_records_and_tamper_hold():
    checkout = Path(os.environ["ROOT_CONTROL_CROSS_HOST_SOURCE"]).resolve()
    assert checkout.is_dir() and (checkout / "pyproject.toml").is_file()
    assert adoption.ROOT_BRIDGE_COMMIT == (
        "7cea07336aacee09449597ac208ba5207ed2e51f")
    assert adoption.ROOT_BRIDGE_BLOB == (
        "d68af4e4b1f182f1c2eef6fc2dce785f8a0d7e98")
    for relative, expected in (
        ("issuer_https_receiver.py", adoption.ROOT_BRIDGE_BLOB),
        ("issuer_receipt_common.py", adoption.ROOT_RECEIPT_COMMON_BLOB),
    ):
        raw = (checkout / "src/zog/root_control" / relative).read_bytes()
        assert adoption.owner._git_blob(raw) == expected
    with tempfile.TemporaryDirectory(prefix="zog-receiver-wheel-", dir="/root") as t:
        scratch = Path(t)
        wheels = scratch / "wheels"
        wheels.mkdir()
        subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps",
                        "--wheel-dir", str(wheels), str(checkout)],
                       check=True, capture_output=True, text=True, timeout=180)
        candidates = sorted(wheels.glob("root_control-*.whl"))
        assert len(candidates) == 1
        selected = scratch / "installed"
        selected.mkdir()
        subprocess.run([sys.executable, "-m", "pip", "install", "--no-deps",
                        "--target", str(selected), str(candidates[0])],
                       check=True, capture_output=True, text=True, timeout=180)
        # Isolate imports to the newly installed wheel, not root-control's
        # separately pinned certificate-controller lineage or PYTHONPATH.
        check = r"""
import hashlib
import importlib
import importlib.metadata
from pathlib import Path
import sys
from zog.host_install import issuer_cross_host_adoption as adoption
from zog.host_install.state_contract import StateError

target = Path(sys.argv[1])
sys.path.insert(0, str(target))
importlib.invalidate_caches()
receiver = importlib.import_module("zog.root_control.issuer_https_receiver")
assert receiver.LIVE_NETWORK_ACTIVATION is False
assert callable(receiver.recover_acknowledgement)

for module, pin in (
    ("zog.root_control.issuer_https_receiver", adoption.ROOT_BRIDGE_BLOB),
    ("zog.root_control.issuer_receipt_common", adoption.ROOT_RECEIPT_COMMON_BLOB),
):
    verified = adoption._attest_module(module, "root-control", pin)
    path = target / ("zog/" + module.split("zog.", 1)[1].replace(".", "/") + ".py")
    assert verified["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    print("ZOG_REAL_INSTALLED_RECEIVER_RECORD", module, verified["sha256"],
          verified["wheel_record_sha256"], flush=True)

path = target / "zog/root_control/issuer_https_receiver.py"
original = path.read_bytes()
path.write_bytes(original + b"\n# changed installed receiver\n")
try:
    adoption._attest_module(
        "zog.root_control.issuer_https_receiver",
        "root-control", adoption.ROOT_BRIDGE_BLOB)
except StateError:
    pass
else:
    raise AssertionError("modified installed receiver incorrectly authenticated")
path.write_bytes(original)

dist = importlib.metadata.distribution("root-control")
entries = [x for x in dist.files if str(x).endswith(".dist-info/RECORD")]
assert len(entries) == 1
record = Path(dist.locate_file(entries[0]))
assert record.read_bytes()
record.write_bytes(record.read_bytes().replace(
    b"zog/root_control/issuer_https_receiver.py,sha256=",
    b"zog/root_control/issuer_https_receiver.py,sha256=BAD"))
try:
    adoption._attest_module(
        "zog.root_control.issuer_https_receiver",
        "root-control", adoption.ROOT_BRIDGE_BLOB)
except StateError:
    pass
else:
    raise AssertionError("modified installed wheel RECORD incorrectly authenticated")
print("ZOG_REAL_INSTALLED_RECEIVER_TAMPER_HOLD", flush=True)
"""
        result = subprocess.run(
            [sys.executable, "-I", "-B", "-c", check, str(selected)],
            check=False, capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, (
            "isolated real receiver wheel attestation failed:\\n"
            + result.stdout + "\\n" + result.stderr)
        assert "ZOG_REAL_INSTALLED_RECEIVER_RECORD" in result.stdout
        assert "ZOG_REAL_INSTALLED_RECEIVER_TAMPER_HOLD" in result.stdout
        print(result.stdout, end="")
