"""Root-directory live overlay boundary: no silent /etc application or key creation."""
import copy
import os
from pathlib import Path
import tempfile
from unittest.mock import patch

import pytest

from zog.host_install.state_contract import StateError, canonical
from zog.host_install.state_provision import (
    apply_root_directory_overlay_live, stage_overlay,
)
from zog.host_install.state_inspect import directory, metadata

def fixture_bundle():
    from zog.host_install.state_contract import digest
    from zog.host_install.state_provision import stage_overlay
    import json
    bundle = json.loads((Path(__file__).resolve().parents[1] /
        "examples/state-directory-v1/bundle.json").read_text())
    return bundle

@pytest.mark.skipif(os.geteuid() != 0, reason="real root-owned paths required")
def test_fresh_root_directory_live_overlay_checked_before_any_publication():
    from zog.host_install.state_contract import validate
    # Select a validated disposable root-directory fixture, never a live Host.
    import json
    cases=Path(__file__).resolve().parents[1]/"examples"
    chosen=None
    for candidate in cases.rglob("bundle.json"):
        try:
            value=json.loads(candidate.read_text())
            if (validate(value)["marker"]["kind"]=="zog-state-directory"
                    and value["bootstrap"]["mode"]=="fresh"):
                chosen=value
                break
        except (ValueError, KeyError, StateError, OSError):
            pass
    if chosen is None:
        pytest.skip("no fresh root-directory fixture present")
    with tempfile.TemporaryDirectory(dir="/var/lib") as temp:
        output=Path(temp)/"overlay"
        stage_overlay(chosen, output)
        # A refused foreign root backing must never call account/config writers.
        with patch("zog.host_install.state_inspect._mount", side_effect=StateError("wrong-backing","fixture")), \
             patch("zog.host_install.state_device.ensure_accounts") as accounts, \
             patch("zog.host_install.state_device.publish_configuration") as publish:
            with pytest.raises(StateError):
                apply_root_directory_overlay_live(chosen,output)
            accounts.assert_not_called()
            publish.assert_not_called()
        # Tampered offline intent is detected before protected writers.
        (output/"overlay-intent.json").chmod(0o600)
        with patch("zog.host_install.state_device.ensure_accounts") as accounts:
            with pytest.raises(StateError):
                apply_root_directory_overlay_live(chosen,output)
            accounts.assert_not_called()
        assert not (output/"etc/zog/host-install/identity.json").exists()
