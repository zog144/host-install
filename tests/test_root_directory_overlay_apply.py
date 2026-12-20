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

@pytest.mark.skipif(os.geteuid() != 0, reason="real root-owned paths required")
def test_fresh_root_directory_live_overlay_checked_before_any_publication():
    from test_state_directory_runtime import directory_bundle
    chosen = directory_bundle()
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
