"""Offline publication model. No GitHub API calls, no permanent keys."""
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import catalog_publish as p


def meta(data):
    return {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}


class TestRulesetReadback(unittest.TestCase):
    def test_build_id_binding_requires_proven_empty_bypass(self):
        for bypass in (None, [{"actor_id": 1}], []):
            details = {"conditions": {"ref_name": {"include": [p.BINDING_RULE], "exclude": []}},
                       "rules": [{"type": "update"}, {"type": "deletion"}]}
            if bypass is not None:
                details["bypass_actors"] = bypass
            with patch.object(p.GitHub, "_api", side_effect=[
                [{"id": 1, "target": "tag", "enforcement": "active"}], details
            ]):
                if bypass == []:
                    p.GitHub().binding_protected()
                else:
                    with self.assertRaisesRegex(ValueError, "non-bypassable"):
                        p.GitHub().binding_protected()


class Catalog:
    def __init__(self):
        self.items = {}
        self.channels = {}
        self.bindings = {}
        self.writes = []
        self.protected = True
        self.immutable = True
        self.corrupt_upload = False
        self.fail_sidecar = False
        self.drafts_read = 0

    def add(self, tag, files):
        self.items[tag] = {"id": len(self.items)+1, "tag_name": tag, "draft": True, "immutable": False,
                           "target_commitish": "main", "files": files.copy()}

    def _record(self, item):
        return {key: value for key, value in item.items() if key != "files"} | {
            "assets": [{"name": name, "id": [item["tag_name"],name], "state": "uploaded", "size": len(data),
                        "digest": "sha256:" + meta(data)["sha256"]} for name, data in item["files"].items()]}

    def draft(self, tag):
        self.drafts_read += 1
        item = self.items.get(tag)
        if not item or not item["draft"]:
            raise ValueError("not a draft")
        return self._record(item)

    def release_id(self, release_id):
        return self._record(next(item for item in self.items.values() if item["id"] == release_id))

    def frozen(self, tag):
        item = self.items[tag]
        if item["draft"] or not item["immutable"]:
            raise ValueError("not immutable")
        return self._record(item)

    def download(self, entry, destination):
        tag, name = entry["id"]
        destination.write_bytes(self.items[tag]["files"][name])

    def upload(self, tag, paths):
        storage = self.items[tag]["files"]
        for path in paths:
            if path.name in storage:
                raise ValueError("clobber")
            storage[path.name] = path.read_bytes()
        if self.corrupt_upload:
            storage["private-source.zip"] = b"unexpected"
        self.writes.append(("upload", tag))

    def freeze(self, release_id):
        item = next(item for item in self.items.values() if item["id"] == release_id)
        item["draft"] = False
        item["immutable"] = self.immutable
        self.writes.append(("freeze", item["tag_name"]))

    def content(self, channel, delta=False):
        return self.channels.get((channel, delta), (None, None))

    def cas(self, channel, old, blob, seq, delta=False):
        if delta and self.fail_sidecar:
            raise OSError("fixture: crash before delta CAS")
        if old != self.content(channel, delta)[0]:
            raise ValueError("CAS mismatch")
        self.channels[channel,delta] = (str(len(self.writes)), blob)
        self.writes.append(("cas", channel, seq, delta))

    def binding_protected(self):
        if not self.protected:
            raise ValueError("rule not protected")

    def binding(self, data, create=False, required=False):
        key = data["build_id"]
        old = self.bindings.get(key)
        if old is not None and old != data["tree_sha256"]:
            raise ValueError("BUILD_ID already bound")
        if old is None:
            if create:
                self.bindings[key] = data["tree_sha256"]
                self.writes.append(("binding", key))
            elif required:
                raise ValueError("BUILD_ID missing")


class TestCatalog(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.work = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.work.cleanup)
        cls.keys = {}
        cls.pems = {}
        root = Path(cls.work.name)
        for label in ("owner", "internal", "build_attestation"):
            path = root / (label + ".pem")
            subprocess.run(["openssl", "genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt",
                            "rsa_keygen_bits:3072", "-out", str(path)], check=True)
            cls.keys[label] = base64.b64encode(subprocess.check_output(
                ["openssl","pkey","-in",str(path),"-pubout","-outform","DER"])).decode()
            cls.pems[label] = path.read_text()
        cls.xdelta = os.environ.get("BITA_TEST_XDELTA") or shutil.which("xdelta3")

    def setUp(self):
        self.store = Catalog()
        self.approved_attestations = {}
        self.env = {f"BITA_{label.upper()}_PUBLIC_DER_B64": val for label, val in self.keys.items()}
        self.env |= {"BITA_IMMUTABLE_RELEASES_APPROVED":"true","BITA_ANDROID_CERT_SHA256":"e"*64}
        environ = patch.dict(os.environ, self.env, clear=False)
        environ.start()
        self.addCleanup(environ.stop)
        cert = patch.object(p.protocol, "assert_apk_signature", self.fixture_certificate_check)
        cert.start()
        self.addCleanup(cert.stop)

    def fixture_certificate_check(self, apk, signer, expected):
        self.assertTrue(apk.is_file())
        self.assertEqual(expected,"e"*64)

    def fixture(self, n=1, payload=None, previous="0"*40, initial=True, build_id=None):
        data = {"schema":1,"kind":"bita-release-only-build","catalog":p.REPO,"sequence":n,"version":f"QA {n}",
                "min_launcher":1,"changelog":f"Сборка QA {n}","source_sha":str(n)*40,
                "previous_sha":previous,"build_id":build_id or f"bita-qa-{n}","tree_sha256":str(n)*64,
                "runtime":p.RUNTIME,"register_embedded_baseline":initial}
        pack = payload if payload is not None else b"GDPC" + random.Random(49012).randbytes(256*1024)
        tag = f"u1-{n}-{data['source_sha'][:12]}"
        data["pck"] = meta(pack)
        files = {"game.pck":pack}
        if initial:
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as archive:
                archive.writestr("assets/baseline.pck",pack)
                props = {"runtime":p.RUNTIME,"baseline_build":data["build_id"],"baseline_sequence":str(n),
                         "launcher":"1","channel":"owner","key.owner":self.keys["owner"],
                         "key.internal":self.keys["internal"]}
                archive.writestr("assets/bita-updater.properties","".join(f"{key}={value}\n" for key,value in props.items()))
            files["launcher.apk"] = out.getvalue()
            data["apk"] = meta(files["launcher.apk"])
        files[p.ATTEST] = p.sign(data,self.keys["build_attestation"],self.pems["build_attestation"])
        self.store.add(tag,files)
        self.approved_attestations[tag] = meta(files[p.ATTEST])["sha256"]
        return tag,data,pack

    def action(self, channel, tuple_, *extra, signing=True):
        tag,data,_ = tuple_
        args = [channel,"--approved-tag",tag,"--approved-sha",data["source_sha"],
                "--approved-pck-sha256",data["pck"]["sha256"],
                "--approved-attestation-sha256",self.approved_attestations[tag],"--sequence",str(data["sequence"]),
                "--version",data["version"],"--min-launcher","1","--changelog",data["changelog"],
                "--xdelta",self.xdelta or "xdelta3",*extra]
        if channel == "internal" and data["register_embedded_baseline"]:
            args += ["--register-embedded-baseline"]
        env = {"BITA_MANIFEST_KEY_PEM": self.pems[channel]} if signing else {"BITA_MANIFEST_KEY_PEM": ""}
        with patch.dict(os.environ,env):
            p.main(args,gh=self.store)

    def test_private_stage_matches_public_check_only(self):
        # The producer sees only a disposable private fixture, never a project
        # checkout. Its emitted signed file (including newline) is used as-is.
        import build_attestation as private_signer
        with tempfile.TemporaryDirectory() as work:
            root=Path(work)
            source=root/"private"
            script=source/"scripts/systems/save_manager.gd"
            script.parent.mkdir(parents=True)
            script.write_text('const BUILD_ID := "private-fixture-A"\n')
            for argv in (("init","-b","experiment/borov-architecture-pilot"),("config","user.name","QA"),
                         ("config","user.email","fixture@example.invalid"),("add","."),("commit","-m","fixture")):
                private_signer.git(source,*argv)
            sha=private_signer.commit(source,"HEAD")
            pack=b"GDPCbinary-private-fixture"
            artifacts=root/"artifacts"
            artifacts.mkdir()
            (artifacts/"game.pck").write_bytes(pack)
            (artifacts/"forbidden-source.zip").write_bytes(b"fixture that must not be staged")
            receipt={"source_sha":sha,"previous_sha":sha,"build_id":"private-fixture-A","runtime":p.RUNTIME,**meta(pack)}
            (artifacts/"build.json").write_text(json.dumps(receipt))
            dest=root/"batch"
            args=SimpleNamespace(repo=source,artifacts=artifacts,release_dir=dest,
                                 key=Path(self.work.name)/"build_attestation.pem",
                                 approved_ref="refs/heads/experiment/borov-architecture-pilot",source_sha=sha,
                                 previous_sha=sha,version="A",changelog="Producer fixture",sequence=1,min_launcher=1,
                                 include_apk=False,register_embedded_baseline=False)
            with contextlib.redirect_stdout(io.StringIO()):
                sealed=private_signer.stage(args,*(base64.b64decode(self.keys[k]) for k in ("internal","owner")))
            exported={path.name:path.read_bytes() for path in dest.iterdir()}
            self.assertEqual(set(exported),{"game.pck",p.ATTEST})
            tag=f"u1-1-{sha[:12]}"
            self.approved_attestations[tag]=meta(exported[p.ATTEST])["sha256"]
            self.store.add(tag,exported)
            self.action("internal",(tag,sealed,pack),"--check-only",signing=False)
            self.assertEqual(self.store.writes,[])

    def test_preflight_has_no_signer_or_mutations(self):
        data = self.fixture()
        self.action("internal",data,"--metadata-only",signing=False)
        self.assertEqual(self.store.drafts_read,0)
        self.action("internal",data,"--check-only",signing=False)
        self.assertEqual(self.store.writes,[])
        self.assertTrue(self.store.items[data[0]]["draft"])

    def test_rejects_unapproved_asset_before_mutation(self):
        data = self.fixture()
        self.store.items[data[0]]["files"]["private-project.zip"] = b"unexpected"
        with self.assertRaisesRegex(ValueError,"only authenticated"):
            self.action("internal",data)
        self.assertEqual(self.store.writes,[])

    def test_rejects_wrong_private_signature(self):
        triplet = self.fixture()
        self.store.items[triplet[0]]["files"][p.ATTEST] = p.sign(triplet[1],self.keys["internal"],self.pems["internal"])
        wrong_blob = self.store.items[triplet[0]]["files"][p.ATTEST]
        with self.assertRaisesRegex(ValueError,"exact attestation SHA-256"):
            self.action("internal",triplet)
        with self.assertRaises(subprocess.CalledProcessError):
            self.action("internal",triplet,"--approved-attestation-sha256",meta(wrong_blob)["sha256"])
        self.assertEqual(self.store.writes,[])

    def test_rejects_relabel_and_wrong_pck(self):
        triplet = self.fixture()
        with self.assertRaisesRegex(ValueError,"differs from signed"):
            self.action("internal",triplet,"--version","not the private signed version")
        self.store.items[triplet[0]]["files"]["game.pck"] = b"wrong bytes"
        with self.assertRaisesRegex(ValueError,"size or SHA-256 mismatch"):
            self.action("internal",triplet)
        self.assertEqual(self.store.writes,[])

    def test_requires_distinct_keys(self):
        triplet = self.fixture()
        with patch.dict(os.environ,{"BITA_BUILD_ATTESTATION_PUBLIC_DER_B64":self.keys["owner"]}):
            with self.assertRaisesRegex(ValueError,"must be distinct"):
                self.action("internal",triplet,"--metadata-only",signing=False)
        self.assertEqual(self.store.writes,[])

    def test_protected_binding_preflight(self):
        triplet = self.fixture()
        self.store.protected=False
        with self.assertRaisesRegex(ValueError,"rule not protected"):
            self.action("internal",triplet)
        self.assertEqual(self.store.writes,[])

    def test_post_upload_inventory_rechecked_before_freeze(self):
        triplet = self.fixture()
        self.store.corrupt_upload=True
        with self.assertRaisesRegex(ValueError,"missing or unapproved"):
            self.action("internal",triplet)
        self.assertTrue(self.store.items[triplet[0]]["draft"])
        self.assertFalse(any(write[0] in ("freeze","cas") for write in self.store.writes))

    def test_nofreeze_proof_does_not_update_channel(self):
        triplet = self.fixture()
        self.store.immutable=False
        with self.assertRaisesRegex(ValueError,"not immutable"):
            self.action("internal",triplet)
        self.assertEqual(self.store.channels,{})

    def test_real_xdelta_with_offline_A_B_C_and_crash_repair(self):
        if not self.xdelta:
            self.fail("Set BITA_TEST_XDELTA to pinned xdelta3 3.2.2")
        a = self.fixture()
        self.action("internal",a)
        a0 = self.store.items[a[0]]["files"].copy()
        self.assertNotIn(("owner",False),self.store.channels)
        self.action("owner",a,"--check-only",signing=False)
        self.action("owner",a)
        owner_a=p.verify(self.store.content("owner")[1],self.keys["owner"])
        self.assertEqual(owner_a["sha256"],a[1]["pck"]["sha256"])
        self.assertEqual(owner_a["embedded_baseline"]["sha256"],a[1]["pck"]["sha256"])

        changed = a[2][:600] + b"BBBB" + a[2][604:]
        b = self.fixture(2,changed,a[1]["source_sha"],False)
        self.action("internal",b)
        self.assertEqual(self.store.items[a[0]]["files"],a0)
        before_owner = self.store.items[b[0]]["files"].copy()
        self.store.fail_sidecar=True
        with self.assertRaisesRegex(OSError,"crash before delta"):
            self.action("owner",b)
        owner_b=self.store.content("owner")
        self.store.fail_sidecar=False
        self.action("owner",b)
        self.assertEqual(self.store.content("owner"),owner_b)
        self.assertEqual(self.store.items[b[0]]["files"],before_owner)
        signed_delta_b=p.verify(self.store.content("owner",True)[1],self.keys["owner"])
        self.assertEqual([x["base_sha256"] for x in signed_delta_b["recipes"]],[a[1]["pck"]["sha256"]])

        c = self.fixture(3,changed[:21000]+b"CCCC"+changed[21004:],b[1]["source_sha"],False)
        self.action("internal",c)
        before_owner = self.store.items[c[0]]["files"].copy()
        self.action("owner",c)
        release = p.verify(self.store.content("owner")[1],self.keys["owner"])
        side = p.verify(self.store.content("owner",True)[1],self.keys["owner"])
        self.assertEqual([note["sequence"] for note in release["changelog_entries"]], [1,2,3])
        self.assertEqual({entry["base_sha256"] for entry in side["recipes"]},
                         {a[1]["pck"]["sha256"],b[1]["pck"]["sha256"]})
        self.assertEqual(side["target_sha256"], c[1]["pck"]["sha256"])
        self.assertEqual(release["sha256"], c[1]["pck"]["sha256"])
        self.assertEqual(self.store.items[c[0]]["files"],before_owner)
        with self.assertRaisesRegex(ValueError,"cannot decrease"):
            self.action("owner",b)
        self.assertTrue(all(entry[1]!="internal" or entry[0]!="cas" or entry[2]>0
                            for entry in self.store.writes if entry[0]=="cas"))

    def test_build_id_and_previous_pin_cannot_be_reused(self):
        a = self.fixture()
        self.action("internal",a)
        odd = self.fixture(2,None,"0"*40,False)
        with self.assertRaisesRegex(ValueError,"current source"):
            self.action("internal",odd)
        self.assertTrue(self.store.items[odd[0]]["draft"])
        odd = self.fixture(3,None,a[1]["source_sha"],False,a[1]["build_id"])
        with self.assertRaisesRegex(ValueError,"BUILD_ID already bound"):
            self.action("internal",odd)
        self.assertTrue(self.store.items[odd[0]]["draft"])


if __name__ == "__main__":
    unittest.main()
