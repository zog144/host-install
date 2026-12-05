"""Hosted-CI bootstrap for one actual selected archive recovery invocation.

Only the trusted fixture owner publishes the selection. This process waits
before selected imports and invokes the real supervisor without replacing
any admission, custody, process, signer or application callback.
"""
import importlib.util
import json
import os
from pathlib import Path
import sys
import time

ROOT = Path("/var/lib/zog-archive-recovery-integration-runtime")
spec = importlib.util.spec_from_file_location(
    "selected_archive_supervisor", ROOT / "archive_recovery_supervisor.py")
supervisor = importlib.util.module_from_spec(spec)
spec.loader.exec_module(supervisor)


def main():
    supervisor.need(len(sys.argv) == 1 and sys.flags.isolated and
                    sys.flags.no_site and sys.dont_write_bytecode,
                    "unexpected integration bootstrap")
    # Naming a fixed, inventoried module does not import Django or Zog.
    os.environ["DJANGO_SETTINGS_MODULE"] = "integration_settings"
    deadline = time.monotonic() + 25
    while not supervisor.APPROVAL_DIGEST.exists():
        supervisor.need(time.monotonic() < deadline,
                        "independent invocation selection not published")
        time.sleep(.025)
    selected, digest = supervisor.load_selection()
    result = supervisor.recover_selected(selected, digest)
    # The returned terminal report contains IDs/digests/status only.
    report = dict(schema="zog-archive-two-process-result-v1", pid=os.getpid(),
                  invocation_id=os.environ["INVOCATION_ID"],
                  selection_sha256=digest, result=result)
    print("ZOG_ARCHIVE_RECOVERY_RESULT " +
          json.dumps(report, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Never print selection values, signed delivery contents or key bytes.
        print("ZOG_ARCHIVE_RECOVERY_HOLD", type(error).__name__, str(error), flush=True)
        raise SystemExit(1)
