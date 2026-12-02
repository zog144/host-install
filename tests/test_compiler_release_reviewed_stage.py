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
