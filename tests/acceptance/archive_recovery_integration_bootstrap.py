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


def exception_frames(error):
    """Bounded failure locations, including deliberately hidden context.

    The application observer reduces guard failures to a generic HOLD. Keep
    enough locations to distinguish a deadline from a publication mismatch,
    without rendering exception values, source lines, frame locals or any
    selection/credential contents.
    """
    chain = []
    seen = set()
    while error is not None and id(error) not in seen and len(chain) < 8:
        seen.add(id(error))
        frames = []
        trace = error.__traceback__
        total = 0
        while trace is not None and total < 128:
            frames.append(dict(file=Path(trace.tb_frame.f_code.co_filename).name,
                               line=trace.tb_lineno,
                               function=trace.tb_frame.f_code.co_name))
            if len(frames) > 12:
                frames.pop(0)
            total += 1
            trace = trace.tb_next
        chain.append(dict(type=type(error).__name__, frames=frames,
                          frames_truncated=total > 12 or trace is not None))
        error = error.__cause__ if error.__cause__ is not None else error.__context__
    return dict(exceptions=chain, chain_truncated=error is not None)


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
    # This helper is a selected, inventoried CI fixture only. No production
    # service or supervisor entrypoint uses this optional instrumentation.
    probe_spec = importlib.util.spec_from_file_location(
        "fixture_interruption_probe", ROOT / "interruption_probe.py")
    probe = importlib.util.module_from_spec(probe_spec)
    probe_spec.loader.exec_module(probe)
    probe.install(supervisor, ROOT, selected, digest)
    result = supervisor.recover_selected(selected, digest)
    # The returned terminal report contains IDs/digests/status only.
    report = dict(schema="zog-archive-two-process-result-v1", pid=os.getpid(),
                  invocation_id=os.environ["INVOCATION_ID"],
                  selection_sha256=digest, result=result)
    print("ZOG_ARCHIVE_RECOVERY_RESULT " +
          json.dumps(report, sort_keys=True, separators=(",", ":")), flush=True)


if __name__ == "__main__":
    started = (time.monotonic(), time.process_time())
    try:
        main()
    except Exception as error:
        # Never print selection values, signed delivery contents or key bytes.
        print("ZOG_ARCHIVE_RECOVERY_HOLD", type(error).__name__, str(error), flush=True)
        diagnostic = dict(schema="zog-archive-recovery-failure-locations-v1",
                          elapsed_seconds=round(time.monotonic() - started[0], 3),
                          cpu_seconds=round(time.process_time() - started[1], 3),
                          **exception_frames(error))
        print("ZOG_ARCHIVE_RECOVERY_FAILURE_LOCATIONS " +
              json.dumps(diagnostic, sort_keys=True, separators=(",", ":")), flush=True)
        raise SystemExit(1)
