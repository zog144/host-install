"""Exact successor selection and optional independent private artifact audit."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

TOOLS=Path(__file__).resolve().parents[1]/"tools"
sys.path.insert(0,str(TOOLS))
import verify_issuer_receiver_successor_capsule as v
import verify_issuer_receiver_capsule as predecessor
import prepare_issuer_receiver_successor_diagnostic as diagnostic

class Selection(unittest.TestCase):
    def test_distinct_closed_selection(self):
        self.assertEqual(v.SOURCE["root-control"],"dc5838514ec4c35ebd6681ab593230e2e983eb3f")
        self.assertEqual(v.SOURCE["host-install"],"e18977d5308fa380cbd8e96b512258bc4353201b")
        self.assertEqual(predecessor.SOURCE["root-control"],"7cea07336aacee09449597ac208ba5207ed2e51f")
        self.assertEqual(len(v.CRITICAL),5)
        self.assertEqual(len(v.EXACT_WHEEL_SHA256),25)
        self.assertEqual(v.EXACT_WHEEL_SHA256["root-control"],"1a03a88001222433b343a97146a69016866dc6dd3e631bc7f9f52526f196e813")
        self.assertNotEqual(v.CRITICAL["zog/root_control/issuer_https_receiver.py"],predecessor.CRITICAL["zog/root_control/issuer_https_receiver.py"])
        self.assertEqual(v.RELOCATION_RECEIPT_SHA,predecessor.RELOCATION_RECEIPT_SHA)

    def test_actual_selected_source(self):
        source=os.environ.get("ROOT_CONTROL_SUCCESSOR_SOURCE")
        if not source:self.skipTest("exact source lane")
        for path,expected in v.CRITICAL.items():
            self.assertEqual(v.sha((Path(source)/"src"/path).read_bytes()),expected,path)

    def test_predecessor_and_rehashed_wrong_resolution_refused_before_open(self):
        manifest=dict(schema=v.RELOCATION_SCHEMA,source_revisions=v.SOURCE,
                      dependency_resolution_sha256=v.EXACT_RESOLUTION_SHA256,
                      relocation_receipt_sha256=v.RELOCATION_RECEIPT_SHA,
                      interpreter=v.INTERPRETER,import_paths=v.PATHS,wheels=[],files={})
        cases=[{"source_revisions":predecessor.SOURCE},
               {"schema":v.SCHEMA},
               {"dependency_resolution_sha256":"0"*64}]
        for changes in cases:
            with self.subTest(changes=changes):
                selected={**manifest,**changes}
                if selected["schema"]==v.SCHEMA:selected.pop("relocation_receipt_sha256")
                raw=v.canonical(selected)
                with self.assertRaisesRegex(v.Hold,"selection differs"):
                    v.verify("/must-not-open",raw,v.sha(raw))

    def test_private_original_artifact(self):
        selected=os.environ.get("ZOG_SUCCESSOR_RECEIVER_ARTIFACT")
        if not selected:self.skipTest("private actual ZIP supplied independently")
        with tempfile.TemporaryDirectory(prefix="zog-receiver-successor-",dir="/root") as t:
            parent=Path(t)/"audit"
            report=diagnostic.prepare(Path(selected),parent)
            self.assertEqual(report["wheel_count"],25)
            self.assertEqual(report["installed_member_count"],2907)
            self.assertEqual(report["noninstalled_member_count"],1)
            root=parent/"diagnostic-capsule"
            raw=(parent/"diagnostic-v2-manifest.json").read_bytes()
            manifest=json.loads(raw)
            # Each changed descriptor is rehashed externally. An approval
            # digest alone must not authorize a different selected closure.
            for field,value in (("sha256","0"*64),("version","9.9"),
                                ("build_evidence_sha256","f"*64)):
                changed=json.loads(raw)
                changed["wheels"][0][field]=value
                b=v.canonical(changed)
                with self.assertRaisesRegex(v.Hold,"exact successor wheel descriptors"):
                    v.verify(str(root),b,v.sha(b))
            changed=json.loads(raw);changed["wheels"].pop()
            b=v.canonical(changed)
            with self.assertRaisesRegex(v.Hold,"exact successor wheel descriptors"):
                v.verify(str(root),b,v.sha(b))
            with self.assertRaisesRegex(predecessor.Hold,"selection differs"):
                predecessor.verify(str(root),raw,v.sha(raw))

if __name__=="__main__":unittest.main()
