"""Real Amazon Linux 2023 Python 3.12 staging acceptance (disposable only).

Run inside amazonlinux:2023. This performs actual venv creation, pip wheel
build/install and imports from the three exact source checkouts. It never
inspects or changes a Host systemd service.
"""
import os
import base64
import csv
import io
import hashlib
import json
import tarfile
from pathlib import Path
import subprocess
import tempfile

from zog.host_install import compiler_controller_versioned_install as installer

root_control = Path("/work/companions/root-control")
box_control = Path("/work/companions/box-control")
image_build = Path("/work/companions/image-build")
checkouts = {
    "root-control": root_control,
    "box-control": box_control,
    "image-build": image_build,
}
for path in [Path("/work"), *checkouts.values(), Path("/work/companions/host-deploy")]:
    subprocess.run(["git", "config", "--global", "--add",
                    "safe.directory", str(path)], check=True)
installer.verify_sources(checkouts)

from zog.host_deploy.fonts_versioned_runtime import SELECTED_SOURCES
assert SELECTED_SOURCES == {
    role: {"revision": pin[0], "source_tree_sha256": pin[1]}
    for role, pin in installer.SOURCES.items()
}, "host-deploy and host-install select differing controller source tuples"
verifier_revision = subprocess.check_output(
    ["git", "-C", "/work/companions/host-deploy", "rev-parse", "HEAD"],
    text=True).strip()
# Bind each candidate to the exact completed selection and to its own
# installer revision and Actions attempt. Never reuse a staged path for
# a rebuilt archive with different runtime bytes.
selection = json.loads(Path("/work/tests/acceptance/compiler_successor_selection.json").read_text())
assert selection["status"] == "selected", "task 21 verifier not supplied"
revisions = {role: pin[0] for role, pin in installer.SOURCES.items()}
assert revisions == {
    "root-control": selection["root_control_revision"],
    "box-control": selection["box_control_revision"],
    "image-build": selection["image_build_revision"],
}
assert selection["source_inventory_sha256"] == {
    role: pin[1] for role, pin in installer.SOURCES.items()
}
assert verifier_revision == selection["host_deploy_verifier_revision"]
installer_revision = subprocess.check_output(
    ["git", "-C", "/work", "rev-parse", "HEAD"], text=True).strip()
assert installer_revision == os.environ["SELECTED_INSTALLER_SHA"], "checked-out installer identity differs"
run_id = os.environ["GITHUB_RUN_ID"]
run_attempt = os.environ["GITHUB_RUN_ATTEMPT"]
assert len(installer_revision) == 40 and run_id.isdecimal() and run_attempt.isdecimal()
candidate_identity = {
    "sources": revisions, "host_deploy_verifier_revision": verifier_revision,
    "installer_revision": installer_revision, "run_id": run_id,
    "run_attempt": run_attempt,
}
release = hashlib.sha256(json.dumps(
    candidate_identity, sort_keys=True, separators=(",", ":")).encode("ascii")
).hexdigest()[:32]
assert release != "0d3aa81c09f4ea132886f0f538678bf9"
service = "zog-certbot-seed-root.service"
unit = (f"[Service]\nExecStart=/opt/zog/compiler-runtime/versions/"
        f"{release}/bin/root-control\n").encode()
with tempfile.TemporaryDirectory(prefix="compiler-al2023-") as tmp:
    root = Path(tmp)
    # Synthetic candidate service composition ONLY. The real issuer
    # mount, UUID and grant bytes must come from native readback.
    synthetic_dropins = root / "candidate-dropins"
    synthetic_dropins.mkdir(mode=0o700)
    successor = {
        "70-fonts-combined-runtime.conf": (
            b"[Service]\nExecStart=\nExecStart=/opt/zog/compiler-runtime/"
            + b"versions/" + release.encode() + b"/bin/root-control\n"),
        "gateway-mounts.conf":
            b"[Unit]\nRequires=state.mount\nAfter=state.mount\n",
        "issuer-persistence.conf": (
            b"[Service]\nExecStartPre=/usr/bin/test -d /state\n"
            b"ReadOnlyPaths=/state\n"),
    }
    for name, body in successor.items():
        (synthetic_dropins / name).write_bytes(body)
    result = installer.stage(
        release, checkouts, python="/usr/bin/python3.12",
        service=service, executable="root-control",
        unit_template=unit, dropins_directory=synthetic_dropins, root=root,
    )
    staged_dropins = installer.host_path(
        root, installer.VERSIONS / release / "systemd" / (service + ".d"))
    assert {p.name: p.read_bytes() for p in staged_dropins.iterdir()} == successor
    assert "60-boot-a-restrictive-import.conf" not in successor
    selected = installer.host_path(root, installer.VERSIONS / release)
    assert result["execution_authorized"] is False
    assert result["installed_selection_reviewed"] is False
    assert installer._inventory(root, selected)
    python = selected / "venv/bin/python"
    subprocess.run([str(python), "-I", "-B", "-c",
                    "import sys, zog.root_control, zog.box_control, "
                    "zog.image_build, zog.image_build.remote_operations; "
                    "assert sys.version_info[:2] == (3, 12)"],
                   check=True)
    subprocess.run([str(python), "-m", "pip", "check"], check=True)
    # This is the corrected compiler peer contract, not just an import:
    # exact authenticated 0:0 is admissible; partial-zero identities are not.
    subprocess.run([str(python), "-I", "-B", "-c",
                    "from zog.root_control.build import authenticated_build_peer; "
                    "assert authenticated_build_peer((0, 0)) == (0, 0); "
                    "assert authenticated_build_peer((1234, 1234)) == (1234, 1234)"],
                   check=True)
    assert (selected / "bin/root-control").is_file()
    # Installed-byte acceptance is source/disposable evidence, never a
    # substitute for matching the actual Host's selected wheel RECORD.
    installed_modules = {}
    for role, rel in {
        "root-control": "zog/root_control/build.py",
        "box-control": "zog/box_control/build_jobs.py",
        "image-build": "zog/image_build/box_control_adapter.py",
    }.items():
        module = selected / "venv/lib/python3.12/site-packages" / rel
        assert module.is_file() and not module.is_symlink(), (
            "missing selected installed module", role, str(module))
        content = module.read_bytes()
        installed_modules[role] = {
            "relative_path": str(module.relative_to(selected)),
            "sha256": hashlib.sha256(content).hexdigest(),
            "size": len(content),
        }
    installed_records = {}
    site_packages = selected / "venv/lib/python3.12/site-packages"
    for role, module in installed_modules.items():
        dist_name = role.replace("-", "_")
        candidate_records = sorted(site_packages.glob(
            dist_name + "-*.dist-info/RECORD"))
        assert len(candidate_records) == 1, (
            "missing unique installed distribution RECORD", role,
            [str(p) for p in candidate_records])
        record = candidate_records[0]
        contents = record.read_bytes()
        names = {row[0]: row for row in csv.reader(
            io.StringIO(contents.decode("utf-8")))}
        module_path = module["relative_path"].split(
            "site-packages/", 1)[1]
        entry = names[module_path]
        expected = "sha256=" + base64.urlsafe_b64encode(
            bytes.fromhex(module["sha256"])).decode("ascii").rstrip("=")
        assert entry[1] == expected and entry[2] == str(module["size"]), (
            "installed module bytes differ from pip RECORD", role)
        installed_records[role] = {
            "relative_path": str(record.relative_to(selected)),
            "sha256": hashlib.sha256(contents).hexdigest(),
            "size": len(contents),
        }
    assert not any(item.is_symlink() for directory, dirs, files in
                   os.walk(selected) for item in
                   [Path(directory) / name for name in dirs + files])
    # Store a distinct, unapproved source-built candidate in the Actions
    # artifact store. No Host unit, rollback tree or historical record is used.
    artifact_dir = Path("/work/candidate-out")
    artifact_dir.mkdir(exist_ok=False)
    candidate = artifact_dir / ("compiler-runtime-" + release + ".tar.gz")
    with tarfile.open(candidate, mode="w:gz", dereference=False) as archive:
        archive.add(selected, arcname="versions/" + release)
    release_bytes = candidate.read_bytes()
    manifest = {
        "schema": "zog-compiler-disposable-candidate-v1",
        "release_id": release,
        "candidate_identity": candidate_identity,
        "verifier_handoff": selection["verifier_handoff"],
        "native_installed": False,
        "selection_approved": False,
        "execution_authorized": False,
        "service_unit_fixture_only": True,
        "synthetic_issuer_dropins_only": True,
        "synthetic_staged_dropin_sha256": {
            name: hashlib.sha256(content).hexdigest()
            for name, content in sorted(successor.items())
        },
        "requires_reviewed_real_unit_and_dropins": True,
        "source_revisions": {role: pins[0] for role, pins in installer.SOURCES.items()},
        "source_inventory_sha256": {role: pins[1] for role, pins in installer.SOURCES.items()},
        "installed_module_sha256": installed_modules,
        "installed_distribution_record_sha256": installed_records,
        "installed_module_record_binding_verified": True,
        "host_deploy_verifier_revision": verifier_revision,
        "runtime_tree_sha256": installer._inventory(root, selected),
        "archive_sha256": hashlib.sha256(release_bytes).hexdigest(),
        "archive_size": len(release_bytes),
        "archive_name": candidate.name,
    }
    (artifact_dir / "candidate-manifest.json").write_text(
        json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print("ZOG_AL2023_REAL_COMPILER_STAGE_PASS")
    print("release:", release)
    print("candidate_archive_sha256:", manifest["archive_sha256"])
    print("strict_inventory_sha256:", installer._inventory(root, selected))
