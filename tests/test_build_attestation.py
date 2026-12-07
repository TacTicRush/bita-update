import base64
import contextlib
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import build_attestation as ba


class TestSourceAttestation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keydir = tempfile.TemporaryDirectory()
        for role in ("builder", "internal", "owner"):
            filename = Path(cls.keydir.name) / f"{role}.pem"
            ba.ssl("genpkey", "-quiet", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:3072", "-out", str(filename))
            setattr(cls, role + "_pem", filename)
            setattr(cls, role, ba.ssl("pkey", "-in", str(filename), "-pubout", "-outform", "DER"))

    @classmethod
    def tearDownClass(cls):
        cls.keydir.cleanup()

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        repo = self.root / "private"
        repo.mkdir()
        (repo / "scripts/systems").mkdir(parents=True)
        self.script = repo / "scripts/systems/save_manager.gd"
        self.script.write_text('const BUILD_ID := "build-old"\nvar qa = 42\n')
        p = self.root / "build"
        p.mkdir()
        pck = b"GDPC" + b"binary game fixture"
        (p / "game.pck").write_bytes(pck)
        (p / "launcher.apk").write_bytes(b"fixture byte blob; Android signature checked by catalog")
        (p / "private-source.gd").write_text("do not stage")
        for args in (("init","-b","experiment/borov-architecture-pilot"), ("config","user.name","QA"),
                     ("config","user.email","test@example.invalid"), ("add","."), ("commit","-m","A")):
            ba.git(repo, *args)
        old = ba.commit(repo,"HEAD")
        self.script.write_text('const BUILD_ID := "build-new"\nvar qa = 23\n')
        ba.git(repo,"commit","-am","B")
        sha = ba.commit(repo,"HEAD")
        self.receipt = {"source_sha": sha, "previous_sha": old, "build_id": "build-new", "size": len(pck),
                        "sha256": hashlib.sha256(pck).hexdigest(), "runtime": ba.RUNTIME}
        self.args = types.SimpleNamespace(repo=repo, artifacts=p, release_dir=self.root / "staged",
                             key=self.builder_pem, approved_ref="refs/heads/experiment/borov-architecture-pilot",
                             source_sha=sha, previous_sha=old, version="B", changelog="Краткая заметка",
                             sequence=2, min_launcher=2, include_apk=False, register_embedded_baseline=False)
        self.write_receipt()

    def tearDown(self):
        self.temp.cleanup()

    def write_receipt(self):
        (self.args.artifacts / "build.json").write_text(json.dumps(self.receipt))

    def run_stage(self, *keys):
        with contextlib.redirect_stdout(io.StringIO()):
            return ba.stage(self.args, *(keys or [self.internal, self.owner]))

    def test_exact_pck_three_fields_no_source(self):
        signed = self.run_stage()
        self.assertEqual(set(x.name for x in self.args.release_dir.iterdir()), {"game.pck", "build.attestation.json"})
        self.assertEqual(signed["catalog"], ba.CATALOG)
        self.assertEqual(signed["tree_sha256"], ba.fingerprint(self.args.repo, self.args.source_sha)[1])
        self.assertEqual(signed["pck"], {k:self.receipt[k] for k in ("size","sha256")})
        envelope = json.loads((self.args.release_dir/"build.attestation.json").read_text())
        self.assertEqual(json.loads(base64.b64decode(envelope["payload"])), signed)
        self.assertEqual(signed["sequence"], 2)
        self.assertEqual(signed["changelog"], "Краткая заметка")

    def test_apk_exact_attested_when_baseline(self):
        self.args.include_apk = self.args.register_embedded_baseline = True
        signed = self.run_stage()
        self.assertEqual(signed["apk"]["sha256"], hashlib.sha256((self.args.artifacts/"launcher.apk").read_bytes()).hexdigest())
        self.assertEqual(set(x.name for x in self.args.release_dir.iterdir()), {"game.pck","launcher.apk","build.attestation.json"})

    def test_invalid_key_reuse_even_same_encoding(self):
        with self.assertRaisesRegex(ValueError,"three distinct"):
            self.run_stage(self.builder,self.owner)
        self.assertFalse(self.args.release_dir.exists())

    def test_wrong_git_revision(self):
        self.args.source_sha = "1" * 40
        with self.assertRaises(subprocess.SubprocessError):
            self.run_stage()
        self.assertFalse(self.args.release_dir.exists())

    def test_unapproved_ref(self):
        self.args.approved_ref = "HEAD"
        with self.assertRaisesRegex(ValueError,"approved working ref"):
            self.run_stage()

    def test_real_private_tree_and_build_id_mismatch(self):
        self.script.write_text('const BUILD_ID := "build-old"\nvar qa = 9999\n')
        ba.git(self.args.repo,"commit","-am","illegal reuse")
        self.args.source_sha = ba.commit(self.args.repo,"HEAD")
        self.receipt.update(source_sha=self.args.source_sha,build_id="build-old")
        self.write_receipt()
        with self.assertRaisesRegex(ValueError,"prior playable tree"):
            self.run_stage()

    def test_no_pck_byte_change_after_receipt(self):
        f = self.args.artifacts/"game.pck"
        f.write_bytes(f.read_bytes()[:-1]+b"x")
        with self.assertRaisesRegex(ValueError,"exact PCK"):
            self.run_stage()
        self.assertFalse(self.args.release_dir.exists())

    def test_symlink_refused(self):
        f = self.args.artifacts/"game.pck"
        f.unlink()
        f.symlink_to(self.script)
        with self.assertRaises(OSError):
            self.run_stage()
        self.assertFalse(self.args.release_dir.exists())

    def test_reject_duplicate_receipt_fields(self):
        (self.args.artifacts/"build.json").write_text('{"source_sha":1,"source_sha":2}')
        with self.assertRaisesRegex(ValueError,"duplicate JSON key"):
            self.run_stage()

    def test_not_overwriting_bundle(self):
        self.args.release_dir.mkdir()
        (self.args.release_dir/"keep").write_text("do not touch")
        with self.assertRaises(FileExistsError):
            self.run_stage()
        self.assertEqual((self.args.release_dir/"keep").read_text(),"do not touch")

    def test_never_attest_apk_without_baseline_mode(self):
        self.args.include_apk = True
        with self.assertRaisesRegex(ValueError,"exactly when registering"):
            self.run_stage()

    def test_build_note_size_and_bounds(self):
        self.args.changelog = "🧪" * 257
        with self.assertRaisesRegex(ValueError,"changelog"):
            self.run_stage()
        self.args.changelog = "ok"
        self.args.sequence = 2 ** 53 + 1
        with self.assertRaisesRegex(ValueError,"bounded sequence"):
            self.run_stage()


if __name__ == "__main__":
    unittest.main()
