import datetime
import os
import stat
import struct
import unittest
from unittest import mock

from analyzers import signature as sg
from tests import sig_builder as sb
from tests.test_analyzers import TempFileCase

UTC = datetime.timezone.utc


class SignatureParseTests(TempFileCase):
    def run_on(self, data, **kw):
        return sg.analyze_signature(self.write("s.exe", data), **kw)

    def test_valid_embedded_signature(self):
        r = self.run_on(sb.sign_pe())
        self.assertEqual(r["status"], "signed")
        self.assertIs(r["digest_match"], True)
        self.assertEqual(r["signer"]["common_name"], "Contoso Software Ltd")
        self.assertEqual(r["signer"]["organization"], "Contoso Software Ltd")
        self.assertFalse(r["self_signed"])
        self.assertEqual(r["digest_algorithm"], "sha256")

    def test_pe32_plus_and_sha1(self):
        self.assertIs(self.run_on(sb.sign_pe(pe64=True))["digest_match"], True)
        r = self.run_on(sb.sign_pe(algorithm="sha1"))
        self.assertIs(r["digest_match"], True)
        self.assertEqual(r["digest_algorithm"], "sha1")

    def test_tampered_digest_is_modified(self):
        r = self.run_on(sb.sign_pe(tamper=True))
        self.assertEqual(r["status"], "modified")
        self.assertIs(r["digest_match"], False)

    def test_byte_flip_after_signing_is_modified(self):
        data = bytearray(sb.sign_pe())
        data[0x250] ^= 0xFF                                  # inside a section body
        self.assertEqual(self.run_on(bytes(data))["status"], "modified")

    def test_checksum_change_does_not_break_digest(self):
        data = bytearray(sb.sign_pe())
        struct.pack_into("<I", data, 0x40 + 24 + 64, 0xDEADBEEF)
        self.assertIs(self.run_on(bytes(data))["digest_match"], True)

    def test_self_signed(self):
        r = self.run_on(sb.sign_pe(issuer_cn=None))
        self.assertEqual(r["status"], "self_signed")
        self.assertTrue(r["self_signed"])

    def test_expired_certificate_flagged(self):
        r = self.run_on(sb.sign_pe(not_before=datetime.datetime(2015, 1, 1, tzinfo=UTC),
                                   not_after=datetime.datetime(2016, 1, 1, tzinfo=UTC)),
                        now=datetime.datetime(2026, 1, 1, tzinfo=UTC))
        self.assertTrue(r["expired"])
        self.assertEqual(r["status"], "signed")

    def test_countersigned_and_dual(self):
        r = self.run_on(sb.sign_pe(countersign=True, nested=True))
        self.assertTrue(r["countersigned"])
        self.assertTrue(r["dual_signed"])

    def test_generalized_time_dates(self):
        self.assertEqual(self.run_on(sb.sign_pe(gentime_dates=True))["status"], "signed")

    def test_ber_indefinite_length(self):
        r = self.run_on(sb.sign_pe(indefinite=True))
        self.assertEqual(r["status"], "signed")
        self.assertIs(r["digest_match"], True)

    def test_signer_not_first_certificate(self):
        r = self.run_on(sb.sign_pe(wrong_signer=True))
        self.assertEqual(r["signer"]["common_name"], "Contoso Software Ltd")

    def test_unsigned_pe(self):
        data, _ = sb.build_unsigned_pe()
        r = self.run_on(data)
        self.assertEqual(r["status"], "unsigned")
        self.assertTrue(r["applicable"])

    def test_non_pe_not_applicable(self):
        r = self.run_on(b"just some text" * 50)
        self.assertFalse(r["applicable"])
        self.assertEqual(r["status"], "not_applicable")

    def test_garbage_blob_is_unreadable_not_a_crash(self):
        for blob in (b"\x00" * 64, b"\x30\x84\xff\xff\xff\xff", os.urandom(200), b"\x30\x80"):
            r = self.run_on(sb.sign_pe(blob_override=blob))
            self.assertEqual(r["status"], "unreadable", blob[:6])
            self.assertTrue(r["error"])

    def test_truncated_file_never_raises(self):
        data = sb.sign_pe()
        for cut in (2, 70, 300, 520, len(data) - 40, len(data) - 1):
            r = self.run_on(data[:cut])
            self.assertIn(r["status"], {"not_applicable", "unsigned", "unreadable", "modified", "signed"})

    def test_huge_certificate_table_refused(self):
        data = bytearray(sb.sign_pe())
        base = 0x40 + 24 + 96 + 32
        off, size = struct.unpack_from("<II", data, base)
        struct.pack_into("<II", data, base, off, 0x7FFFFFF0)
        self.assertEqual(self.run_on(bytes(data))["status"], "unreadable")

    def test_missing_file(self):
        r = sg.analyze_signature(os.path.join(self._dir.name, "nope.exe"))
        self.assertFalse(r["applicable"])


class OsTrustTests(TempFileCase):
    GOOD_JSON = '{"Status":"Valid","Message":"ok","Subject":"CN=X","Timestamped":true}'

    def signed(self):
        return sg.analyze_signature(self.write("t.exe", sb.sign_pe()))

    def shim(self, name, text="", sleep=0):
        """A fake powershell for this OS: a .cmd file on Windows, a /bin/sh script elsewhere."""
        if os.name == "nt":
            path = os.path.join(self._dir.name, name + ".cmd")
            lines = ["@echo off", "echo " + text]
            if sleep:
                lines.append("ping -n {} 127.0.0.1 >nul".format(sleep + 1))
            with open(path, "w", newline="\r\n") as fh:
                fh.write("\r\n".join(lines) + "\r\n")
        else:
            path = os.path.join(self._dir.name, name)
            lines = ["#!/bin/sh"]
            if text:
                lines.append("printf '%s\\n' '{}'".format(text.replace("'", "'\\''")))
            if sleep:
                lines.append("sleep {}".format(sleep))
            with open(path, "w") as fh:
                fh.write("\n".join(lines) + "\n")
            os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)
        return path

    def test_builtin_powershell_modules_are_available_first(self):
        env = {
            "SystemRoot": r"C:\Windows",
            "PSModulePath": r"C:\Program Files\App\Modules;C:\Windows\System32\WindowsPowerShell\v1.0\Modules",
        }
        sg._prepare_powershell_env(env)
        modules = r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules"
        self.assertEqual(env["PSModulePath"].split(";")[0], modules)
        self.assertEqual(env["PSModulePath"].split(";").count(modules), 1)

    def test_apply_trust_valid(self):
        r = sg.apply_os_trust(self.signed(), {"checked": True, "status": "Valid", "message": "", "subject": "", "timestamped": True, "reason": ""})
        self.assertEqual(r["status"], "trusted")
        self.assertTrue(sg.is_trusted(r))

    def test_apply_trust_not_trusted(self):
        r = sg.apply_os_trust(self.signed(), {"checked": True, "status": "UnknownError", "message": "chain", "subject": "", "timestamped": False, "reason": ""})
        self.assertEqual(r["status"], "untrusted")
        self.assertFalse(sg.is_trusted(r))

    def test_modified_never_trusted_even_if_os_says_valid(self):
        r = sg.analyze_signature(self.write("m.exe", sb.sign_pe(tamper=True)))
        sg.apply_os_trust(r, {"checked": True, "status": "Valid", "message": "", "subject": "", "timestamped": False, "reason": ""})
        self.assertFalse(sg.is_trusted(r))

    def test_unchecked_keeps_status(self):
        r = sg.apply_os_trust(self.signed(), {"checked": False, "status": "", "message": "", "subject": "", "timestamped": False, "reason": "x"})
        self.assertEqual(r["status"], "signed")

    def test_should_check_trust_threshold(self):
        r = self.signed()
        with mock.patch.object(sg, "os_trust_available", return_value=True):
            self.assertFalse(sg.should_check_trust(r, 5))
            self.assertTrue(sg.should_check_trust(r, 20))
        with mock.patch.object(sg, "os_trust_available", return_value=False):
            self.assertFalse(sg.should_check_trust(r, 90))

    def test_no_powershell_means_not_checked(self):
        with mock.patch.object(sg, "_powershell", return_value=None):
            out = sg.check_os_trust(self.write("n.exe", sb.sign_pe()))
        self.assertFalse(out["checked"])

    def test_disabled_switch(self):
        with mock.patch.object(sg, "OS_TRUST_ENABLED", False):
            self.assertFalse(sg.check_os_trust(self.write("d.exe", b"MZ"))["checked"])

    def test_subprocess_plumbing_with_fake_powershell(self):
        fake = self.shim("fakeps", self.GOOD_JSON)
        path = self.write("p.exe", sb.sign_pe())
        sg._trust_cache.clear()
        with mock.patch.object(sg, "_powershell", return_value=fake):
            out = sg.check_os_trust(path)
            self.assertTrue(out["checked"])
            self.assertEqual(out["status"], "Valid")
            with mock.patch("subprocess.run", side_effect=AssertionError("cache not used")):
                self.assertEqual(sg.check_os_trust(path)["status"], "Valid")      # served from cache

    def test_bad_output_and_timeout_degrade_gracefully(self):
        fake = self.shim("badps", "not-json")
        path = self.write("q.exe", sb.sign_pe())
        sg._trust_cache.clear()
        with mock.patch.object(sg, "_powershell", return_value=fake):
            self.assertFalse(sg.check_os_trust(path)["checked"])
        slow = self.shim("slowps", sleep=5)
        with mock.patch.object(sg, "_powershell", return_value=slow):
            out = sg.check_os_trust(path, timeout=0.3)
        self.assertFalse(out["checked"])


if __name__ == "__main__":
    unittest.main()
