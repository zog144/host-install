"""Unit tests for the reviewed offline wheelhouse adapter, not native acceptance."""
from pathlib import Path
from types import SimpleNamespace

import pytest

from zog.host_install import compiler_release_offline as offline


@pytest.fixture(params=["r5", "fonts"])
def case(request, monkeypatch):
    profile = request.param
    schema, artifact, digest = offline.REVIEWED_PROFILES[profile]
    sources = {role: {"revision": revision, "source_tree_sha256": "a"*64}
               for role, revision in offline.PROFILES[profile].items()}
    manifest = {"sources": sources,
                "wheels": {role: {"record_members": 3}
                           for role in offline.versions(profile)}}
    report = {"profile": profile, "run_id": offline.REVIEWED_RUN,
              "artifact_id": artifact, "manifest_sha256": digest,
              "sources": sources, "execution_authorized": False,
              "native_installed": False,
              "hashed_wheel_record_members": 2*len(manifest["wheels"])}
    calls = []
    def verify(path):
        calls.append(path)
        return report
    verifier = SimpleNamespace(SELECTED_SOURCES=sources, verify_wheelhouse=verify)
    monkeypatch.setattr(offline, "reviewed_verifier", lambda selected: verifier
                        if selected == profile else pytest.fail("wrong profile dispatch"))
    return profile, digest, manifest, report, calls


def test_independent_report_exact_profile(case):
    profile, digest, manifest, report, calls = case
    private = Path("/private/copy")
    assert offline.verify_reviewed_wheelhouse(profile, private, digest, manifest) == report
    assert calls == [private]


def test_other_profile_digest_refused_before_verifier(case):
    profile, _, manifest, _, calls = case
    other = "fonts" if profile == "r5" else "r5"
    with pytest.raises(ValueError, match="independently selected package run"):
        offline.verify_reviewed_wheelhouse(profile, Path("/private/copy"),
                                           offline.REVIEWED_PROFILES[other][2], manifest)
    assert calls == []


@pytest.mark.parametrize("key,value", [
    ("profile", "foreign"), ("run_id", 1), ("artifact_id", 1),
    ("manifest_sha256", "0"*64), ("sources", {}),
    ("execution_authorized", True), ("native_installed", True),
    ("hashed_wheel_record_members", 0),
])
def test_independent_report_mismatch(case, key, value):
    profile, digest, manifest, report, _ = case
    report[key] = value
    with pytest.raises(ValueError, match="independent wheelhouse report"):
        offline.verify_reviewed_wheelhouse(profile, Path("/private/copy"), digest, manifest)


@pytest.fixture
def staged(case, tmp_path):
    profile, digest, manifest, report, _ = case
    release = "1"*32
    root = tmp_path
    dest = offline.installer.host_path(root, offline.installer.VERSIONS/release)
    dest.mkdir(parents=True)
    body = {"schema": offline.REVIEWED_STAGE_SCHEMA, "profile": profile,
            "release_id": release, "service": offline.SERVICE,
            "manifest_sha256": digest, "sources": manifest["sources"],
            "wheels": manifest["wheels"],
            "installed": {role: {} for role in manifest["wheels"]},
            "independent_wheelhouse": report, "installed_selection_reviewed": False,
            "execution_authorized": False, "requires_actual_predecessor_receipt": True}
    receipt = dest/"offline-stage.json"
    receipt.write_bytes(offline.canonical(body))
    (dest/"runtime-file").write_bytes(b"staged bytes")
    (dest/"systemd").mkdir()
    unit = dest/"systemd"/offline.SERVICE
    unit.write_bytes(b"[Service]\nExecStart=/fixture\n")
    return root, profile, release, dest, body, offline.sha(receipt.read_bytes()), offline.installer._inventory(root, dest)


def read(staged):
    root, profile, release, _, _, receipt, tree = staged
    return offline.read_reviewed_stage(profile, release, receipt, tree, root=root)


def test_actual_staged_tree_readback(staged):
    assert read(staged) == staged[4]


@pytest.mark.parametrize("file", ["runtime-file", "systemd/"+offline.SERVICE])
def test_changed_installed_file_or_unit_refused(staged, file):
    (staged[3]/file).write_bytes(b"foreign bytes")
    with pytest.raises(ValueError, match="complete runtime tree"):
        read(staged)


def test_changed_receipt_refused(staged):
    (staged[3]/"offline-stage.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="receipt differs"):
        read(staged)


def test_inert_historical_receipt_not_adopted(staged):
    root, profile, release, dest, body, _, _ = staged
    body["schema"] = offline.STAGED_SCHEMA
    raw = offline.canonical(body)
    (dest/"offline-stage.json").write_bytes(raw)
    with pytest.raises(ValueError, match="foreign or unreviewed"):
        offline.read_reviewed_stage(profile, release, offline.sha(raw),
                                     offline.installer._inventory(root, dest), root=root)


def test_same_receipt_cannot_be_used_for_other_profile(staged):
    root, profile, release, _, _, receipt, tree = staged
    other = "fonts" if profile == "r5" else "r5"
    with pytest.raises(ValueError, match="foreign or unreviewed"):
        offline.read_reviewed_stage(other, release, receipt, tree, root=root)
