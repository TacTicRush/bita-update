"""Public handoff checks. Fake catalog and APK certificate, real RSA/xdelta."""
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import test_catalog_publish as tc
import local_owner as local

ISSUE = 1700000000


class TestLocalOwner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tc.TestCatalog.setUpClass.__func__(cls)

    setUp = tc.TestCatalog.setUp
    fixture_certificate_check = tc.TestCatalog.fixture_certificate_check
    fixture = tc.TestCatalog.fixture
    action = tc.TestCatalog.action

    def files(self, release):
        tag = release[0]
        self.assertIn(tag, self.store.items)
        return self.store.items[tag]["files"].copy()

    def args(self, op, release, *extra):
        tag, data, _ = release
        return [op, "--approved-tag", tag, "--approved-sha", data["source_sha"],
                "--approved-pck-sha256", data["pck"]["sha256"], "--sequence", str(data["sequence"]),
                "--approved-attestation-sha256", self.approved_attestations[tag],
                "--min-launcher", str(data["min_launcher"]), "--version", data["version"],
                "--changelog", data["changelog"], "--xdelta", self.xdelta or "xdelta3", *map(str, extra)]

    def invoke(self, op, release, *extra, now=lambda: ISSUE):
        return local.main(self.args(op, release, *extra), gh=self.store, now=now)

    def plan(self, release, parent):
        directory = Path(parent) / f"plan-{release[1]['sequence']}"
        written = list(self.store.writes)
        self.invoke("prepare", release, "--output", directory)
        self.assertEqual(self.store.writes, written)
        plan = json.loads((directory / local.PLAN).read_bytes())
        payload = (directory / local.FULL_PAYLOAD).read_bytes()
        self.assertEqual(plan["full_payload_sha256"], local.sha(payload))
        self.assertEqual(plan["owner_public_key_der_sha256"], hashlib.sha256(
            base64.b64decode(self.keys["owner"])).hexdigest())
        if plan["required_rsa_signatures"] == 2:
            delta = (directory / local.DELTA_PAYLOAD).read_bytes()
            self.assertEqual(local.sha(delta), plan["sidecar_payload_sha256"])
        else:
            self.assertIsNone(plan["sidecar_payload_sha256"])
            self.assertFalse((directory / local.DELTA_PAYLOAD).exists())
        return directory, plan

    def sign(self, value, who="owner"):
        return tc.p.sign(value, self.keys[who], self.pems[who])

    def bundle(self, directory, full_change=None, side_change=None, who="owner"):
        # The approval signer is intentionally separate from prepare/submit;
        # it signs the exact raw canonical bytes from the generated stage.
        full_payload = (directory / local.FULL_PAYLOAD).read_bytes()
        full = json.loads(full_payload)
        if full_change is not None:
            full_change(full)
        full_signed = directory / "signed-owner.json"
        full_signed.write_bytes(self.sign(full, who=who))
        if full_change is None:
            self.assertEqual(base64.b64decode(json.loads(full_signed.read_bytes())["payload"]), full_payload)
        args = ["--signed-full", full_signed]
        if (directory / local.DELTA_PAYLOAD).exists():
            side_payload = (directory / local.DELTA_PAYLOAD).read_bytes()
            side = json.loads(side_payload)
            if side_change is not None:
                side_change(side)
            side_signed = directory / "signed-owner.delta.json"
            side_signed.write_bytes(self.sign(side, who=who))
            if side_change is None:
                self.assertEqual(base64.b64decode(json.loads(side_signed.read_bytes())["payload"]), side_payload)
            args += ["--signed-sidecar", side_signed]
        return args

    def first(self):
        a = self.fixture()
        self.action("internal", a)
        return a

    def base_and_second(self, parent):
        if not self.xdelta:
            self.fail("Set BITA_TEST_XDELTA to exact xdelta3 3.2.2")
        a = self.first()
        directory, _ = self.plan(a, parent)
        self.invoke("publish", a, *self.bundle(directory))
        target = a[2][:2048] + b"BOO!" + a[2][2052:]
        b = self.fixture(2, target, a[1]["source_sha"], False)
        self.action("internal", b)
        return a, b

    def test_exact_A_bootstrap_and_optional_single_signature(self):
        a = self.first()
        assets = self.files(a)
        before = list(self.store.writes)
        with tempfile.TemporaryDirectory() as work:
            directory, plan = self.plan(a, work)
            self.assertIsNone(plan["expected_owner_full_sha256"])
            self.assertEqual(plan["required_rsa_signatures"], 1)
            signed = self.bundle(directory)
            self.invoke("check", a, *signed)
            self.assertEqual(self.store.writes, before)
            self.invoke("publish", a, *signed)
            assert type(signed[1]) is type(directory)
            self.assertEqual(self.store.content("owner")[1], signed[1].read_bytes())
            self.assertEqual(self.files(a), assets)
            with self.assertRaisesRegex(ValueError, "already exists"):
                self.plan(a, work)

    def test_B_requires_two_signatures_and_retries_original_bytes_only(self):
        with tempfile.TemporaryDirectory() as work:
            a, b = self.base_and_second(work)
            assets = self.files(b)
            previous = self.store.content("owner")[1]
            directory, plan = self.plan(b, work)
            self.assertEqual(plan["required_rsa_signatures"], 2)
            self.assertEqual(plan["expected_owner_full_sha256"], local.sha(previous))
            signed = self.bundle(directory)
            with self.assertRaisesRegex(ValueError, "required sidecar pair"):
                self.invoke("publish", b, *signed[:2])
            self.assertEqual(self.store.content("owner")[1], previous)
            self.store.fail_sidecar = True
            with self.assertRaisesRegex(OSError, "crash before delta"):
                self.invoke("publish", b, *signed)
            committed = self.store.content("owner")
            self.assertEqual(committed[1], signed[1].read_bytes())
            self.assertEqual(self.store.content("owner", delta=True), (None, None))
            self.store.fail_sidecar = False
            self.invoke("publish", b, *signed)
            self.assertEqual(self.store.content("owner"), committed)
            self.assertEqual(self.store.content("owner", delta=True)[1], signed[3].read_bytes())
            alt = directory / "same-payload-different-envelope.json"
            alt.write_bytes(signed[1].read_bytes() + b"\n")
            with self.assertRaisesRegex(ValueError, "different signed full bytes"):
                self.invoke("publish", b, "--signed-full", alt, "--signed-sidecar", signed[3])
            self.assertEqual(self.files(b), assets)

    def test_extra_sidecar_and_wrong_signing_key_rejected(self):
        a = self.first()
        with tempfile.TemporaryDirectory() as work:
            directory, _ = self.plan(a, work)
            signed = self.bundle(directory)
            wrong_extra = directory / "extra.json"
            wrong_extra.write_bytes(self.sign({"channel": "owner"}))
            before = list(self.store.writes)
            with self.assertRaisesRegex(ValueError, "required sidecar pair"):
                self.invoke("publish", a, *signed, "--signed-sidecar", wrong_extra)
            signed = self.bundle(directory, who="internal")
            with self.assertRaises(tc.subprocess.CalledProcessError):
                self.invoke("check", a, *signed)
            self.assertEqual(before, self.store.writes)

    def test_live_predecessor_bytes_identity_cannot_change(self):
        with tempfile.TemporaryDirectory() as work:
            _, b = self.base_and_second(work)
            directory, _ = self.plan(b, work)
            signed = self.bundle(directory)
            old, blob = self.store.content("owner")
            self.store.channels["owner", False] = (old + "-changed", blob + b"\n")
            before = list(self.store.writes)
            with self.assertRaisesRegex(ValueError, "Authenticated Owner predecessor"):
                self.invoke("publish", b, *signed)
            self.assertEqual(before, self.store.writes)

    def test_expired_before_publication_and_after_full_CAS(self):
        with tempfile.TemporaryDirectory() as work:
            _, b = self.base_and_second(work)
            directory, plan = self.plan(b, work)
            signed = self.bundle(directory)
            before = list(self.store.writes)
            with self.assertRaisesRegex(ValueError, "expired"):
                self.invoke("publish", b, *signed, now=lambda: plan["expires_at"])
            self.assertEqual(before, self.store.writes)
            times = iter((ISSUE, ISSUE, plan["expires_at"]))
            with self.assertRaisesRegex(ValueError, "expired"):
                self.invoke("publish", b, *signed, now=lambda: next(times))
            self.assertEqual(self.store.content("owner")[1], signed[1].read_bytes())
            self.assertEqual(self.store.content("owner", delta=True), (None, None))
            with self.assertRaisesRegex(ValueError, "expired"):
                self.invoke("publish", b, *signed, now=lambda: plan["expires_at"] + 1)

    def test_rejects_relabel_forged_full_and_forged_sidecar_even_with_valid_signatures(self):
        with tempfile.TemporaryDirectory() as work:
            _, b = self.base_and_second(work)
            directory, _ = self.plan(b, work)
            baseline = list(self.store.writes)
            signed = self.bundle(directory)
            with self.assertRaisesRegex(ValueError, "different exact release tuple"):
                self.invoke("publish", b, *signed, "--version", "not the same release")
            signed = self.bundle(directory, full_change=lambda full: full.update(changelog="forged"))
            with self.assertRaisesRegex(ValueError, "Signed full does not equal"):
                self.invoke("publish", b, *signed)
            signed = self.bundle(directory, side_change=lambda side: side.update(build_id="forged"))
            with self.assertRaisesRegex(ValueError, "sidecar does not reconstruct"):
                self.invoke("publish", b, *signed)
            signed = self.bundle(directory, full_change=lambda full: full[local.APPROVAL_FIELD].update(schema=True))
            with self.assertRaisesRegex(ValueError, "Signed full does not equal"):
                self.invoke("publish", b, *signed)
            self.assertEqual(self.store.writes, baseline)

    def test_compare_and_swap_intervening_live_state_at_final_gate(self):
        a = self.first()
        with tempfile.TemporaryDirectory() as work:
            directory, _ = self.plan(a, work)
            signed = self.bundle(directory)
            original = self.store.content
            calls = 0

            def raced(channel, delta=False):
                nonlocal calls
                if channel == "owner" and not delta:
                    calls += 1
                    if calls == 2:
                        return "raced", b"new signed data"
                return original(channel, delta)
            baseline = list(self.store.writes)
            with patch.object(self.store, "content", raced):
                with self.assertRaisesRegex(ValueError, "changed during verification"):
                    self.invoke("publish", a, *signed)
            self.assertEqual(baseline, self.store.writes)

    def test_key_and_symlink_refused(self):
        a = self.first()
        with tempfile.TemporaryDirectory() as work:
            with patch.dict(os.environ, {"BITA_OWNER_MANIFEST_KEY_PEM":"unavailable"}):
                with self.assertRaisesRegex(ValueError, "without an Owner signing key"):
                    self.plan(a, work)
            directory, _ = self.plan(a, work)
            signed = self.bundle(directory)
            link = directory / "link.json"
            link.symlink_to(signed[1])
            with self.assertRaisesRegex(ValueError, "must not be a symlink"):
                self.invoke("check", a, "--signed-full", link)


if __name__ == "__main__":
    unittest.main()
