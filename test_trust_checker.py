#!/usr/bin/env python3
"""Unit tests for trust_checker.py (stdlib unittest, no network).

Run: python3 -m unittest test_trust_checker -v

Live-verified vectors used below (checked against mainnet 2026-12-12):
  * Veilo privacy_pool upgrade authority
    cu82g8m9evMKYFyedsrfr789bz5kgKpqyssNwKfjayR is off-curve (a PDA).
  * Veilo's Anchor IDL account lives at
    8CX8GAErh34EzgiFSgQoDZ8o3Ewrq3PbRtK1X3YXDE9M and is owned by the
    program, which validates the IDL address derivation end to end.
"""

import struct
import time
import unittest

import trust_checker as tc

VEILO = "GYy4kM6GHhpgLCUscuABbzkD2ZbJ2fneYryaZ6Ch7fFU"
VEILO_AUTHORITY = "cu82g8m9evMKYFyedsrfr789bz5kgKpqyssNwKfjayR"
VEILO_IDL = "8CX8GAErh34EzgiFSgQoDZ8o3Ewrq3PbRtK1X3YXDE9M"
TOKEN_PROGRAM = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
SYSTEM_PROGRAM = "11111111111111111111111111111111"


class TestBase58(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(tc.b58encode(b""), "")
        self.assertEqual(tc.b58encode(b"\x00"), "1")
        self.assertEqual(tc.b58encode(b"hello world"), "StV1DL6CwTryKyV")
        self.assertEqual(tc.b58decode("StV1DL6CwTryKyV"), b"hello world")
        self.assertEqual(tc.b58encode(b"\x00" * 32), SYSTEM_PROGRAM)
        self.assertEqual(tc.b58decode(SYSTEM_PROGRAM), b"\x00" * 32)

    def test_round_trip(self):
        for text in (VEILO, VEILO_AUTHORITY, TOKEN_PROGRAM, VEILO_IDL):
            raw = tc.b58decode(text)
            self.assertEqual(len(raw), 32)
            self.assertEqual(tc.b58encode(raw), text)

    def test_invalid(self):
        with self.assertRaises(ValueError):
            tc.b58decode("0OIl")  # characters outside the alphabet
        with self.assertRaises(ValueError):
            tc.parse_pubkey("abc")  # valid base58, wrong length


class TestOnCurve(unittest.TestCase):
    def test_base_point_is_on_curve(self):
        # Compressed ed25519 base point: 0x58 followed by 31 bytes of 0x66.
        base_point = bytes([0x58]) + bytes([0x66]) * 31
        self.assertTrue(tc.is_on_curve(base_point))

    def test_identity_and_negative_zero(self):
        identity = bytes([1]) + bytes(31)  # y = 1, x = 0, sign 0
        self.assertTrue(tc.is_on_curve(identity))
        negative_zero = bytearray(identity)
        negative_zero[31] |= 0x80  # x = 0 but sign bit set: invalid
        self.assertFalse(tc.is_on_curve(bytes(negative_zero)))

    def test_veilo_authority_is_off_curve(self):
        # Live-verified: Veilo's upgrade authority is a PDA.
        self.assertFalse(tc.is_on_curve(tc.b58decode(VEILO_AUTHORITY)))

    def test_derived_pdas_are_off_curve(self):
        program = tc.b58decode(VEILO)
        for seeds in ([], [b"vault"], [b"a", b"b"], [bytes(32)]):
            address, bump = tc.find_program_address(seeds, program)
            self.assertFalse(tc.is_on_curve(address))
            self.assertTrue(0 <= bump <= 255)


class TestDerivation(unittest.TestCase):
    def test_anchor_idl_address_live_vector(self):
        derived = tc.b58encode(tc.anchor_idl_address(tc.b58decode(VEILO)))
        self.assertEqual(derived, VEILO_IDL)

    def test_find_program_address_deterministic(self):
        program = tc.b58decode(TOKEN_PROGRAM)
        first = tc.find_program_address([b"seed"], program)
        second = tc.find_program_address([b"seed"], program)
        self.assertEqual(first, second)


class FakeRpc:
    """Duck-typed RpcClient stand-in serving canned accounts."""

    def __init__(self, accounts, block_time=None):
        self.url = "fake://test"
        self.accounts = accounts
        self.block_time = block_time

    def get_account(self, address, slice_length=128):
        return self.accounts.get(address)

    def get_block_time(self, slot):
        return self.block_time

    def get_slot(self):
        return 500_000_000


def _account(owner, data_prefix, space=None, executable=True):
    return {
        "owner": owner,
        "executable": executable,
        "lamports": 1_000_000,
        "space": len(data_prefix) if space is None else space,
        "data_prefix": data_prefix,
    }


def _upgradeable_accounts(authority_bytes, deploy_slot=300_000_000,
                          elf_size=100_000):
    program_id = VEILO
    programdata_bytes = bytes(range(32))
    programdata_address = tc.b58encode(programdata_bytes)
    program_data = struct.pack("<I", 2) + programdata_bytes
    if authority_bytes is None:
        metadata = struct.pack("<IQB", 3, deploy_slot, 0) + bytes(32)
    else:
        metadata = struct.pack("<IQB", 3, deploy_slot, 1) + authority_bytes
    assert len(metadata) == tc.PROGRAMDATA_METADATA_SIZE
    pd_prefix = metadata + b"\x7fELF" + bytes(64)
    accounts = {
        program_id: _account(tc.UPGRADEABLE_LOADER, program_data),
        programdata_address: _account(
            tc.UPGRADEABLE_LOADER, pd_prefix,
            space=tc.PROGRAMDATA_METADATA_SIZE + elf_size,
        ),
    }
    return program_id, accounts


class TestInspectProgram(unittest.TestCase):
    def test_missing_account_scores_zero(self):
        report = tc.inspect_program(FakeRpc({}), VEILO)
        self.assertFalse(report["exists"])
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["flags"][0]["code"], "ACCOUNT_NOT_FOUND")

    def test_native_program_scores_100(self):
        accounts = {SYSTEM_PROGRAM: _account(tc.NATIVE_LOADER, b"")}
        report = tc.inspect_program(FakeRpc(accounts), SYSTEM_PROGRAM)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["authority_class"], "n/a")

    def test_loader_v2_immutable_scores_100(self):
        accounts = {TOKEN_PROGRAM: _account(tc.LOADER_V2, b"\x7fELF",
                                            space=150_000)}
        report = tc.inspect_program(FakeRpc(accounts), TOKEN_PROGRAM)
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["authority_class"], "none")

    def test_single_keypair_authority_big_deduction(self):
        keypair_bytes = bytes([0x58]) + bytes([0x66]) * 31  # on-curve
        program_id, accounts = _upgradeable_accounts(keypair_bytes)
        old = time.time() - 200 * 86400
        report = tc.inspect_program(FakeRpc(accounts, block_time=old),
                                    program_id)
        self.assertEqual(report["authority_class"], "keypair")
        codes = [f["code"] for f in report["flags"]]
        self.assertIn("SINGLE_KEYPAIR_AUTHORITY", codes)
        self.assertIn("NO_IDL_PUBLISHED", codes)  # fake RPC has no IDL acct
        self.assertEqual(report["score"], 100 - 45 - 10)

    def test_pda_authority_small_deduction(self):
        program_id, accounts = _upgradeable_accounts(
            tc.b58decode(VEILO_AUTHORITY))
        # Publish an IDL so only the PDA deduction applies.
        accounts[VEILO_IDL] = _account(program_id, bytes(64))
        old = time.time() - 200 * 86400
        report = tc.inspect_program(FakeRpc(accounts, block_time=old),
                                    program_id)
        self.assertEqual(report["authority_class"], "pda")
        self.assertTrue(report["idl_published"])
        self.assertEqual(report["score"], 90)
        self.assertTrue(report["elf_magic_verified"])
        self.assertEqual(report["elf_size"], 100_000)

    def test_immutable_upgradeable_scores_100(self):
        program_id, accounts = _upgradeable_accounts(None)
        old = time.time() - 200 * 86400
        report = tc.inspect_program(FakeRpc(accounts, block_time=old),
                                    program_id)
        self.assertEqual(report["authority_class"], "none")
        self.assertIsNone(report["authority"])
        self.assertEqual(report["score"], 100)

    def test_recent_deploy_deduction(self):
        program_id, accounts = _upgradeable_accounts(None)
        recent = time.time() - 2 * 86400
        report = tc.inspect_program(FakeRpc(accounts, block_time=recent),
                                    program_id)
        codes = [f["code"] for f in report["flags"]]
        self.assertIn("VERY_RECENT_DEPLOY", codes)
        self.assertEqual(report["score"], 85)

    def test_not_executable_scores_zero(self):
        accounts = {VEILO: _account(tc.UPGRADEABLE_LOADER, bytes(36),
                                    executable=False)}
        report = tc.inspect_program(FakeRpc(accounts), VEILO)
        self.assertEqual(report["score"], 0)
        self.assertEqual(report["flags"][0]["code"], "NOT_EXECUTABLE")


class TestDiff(unittest.TestCase):
    def _snapshot(self, authority, authority_class, slot, score):
        return {"programs": {VEILO: {
            "program_id": VEILO, "label": "Veilo", "exists": True,
            "authority": authority, "authority_class": authority_class,
            "deploy_slot": slot, "deploy_date": "2026-07-14 13:20 UTC",
            "idl_published": True, "score": score, "grade": "Excellent",
        }}}

    def test_no_change(self):
        snap = self._snapshot(VEILO_AUTHORITY, "pda", 432860998, 90)
        self.assertEqual(tc.diff_snapshots(snap, snap), [])

    def test_authority_change_alerts(self):
        old = self._snapshot(VEILO_AUTHORITY, "pda", 432860998, 90)
        new = self._snapshot("SomeKeypair1111111111111111111111111111111",
                             "keypair", 440000000, 45)
        changes = tc.diff_snapshots(old, new)
        text = "\n".join(changes)
        self.assertIn("ALERT", text)
        self.assertIn("REDEPLOY", text)
        self.assertIn("SCORE", text)

    def test_added_and_removed(self):
        old = self._snapshot(VEILO_AUTHORITY, "pda", 432860998, 90)
        changes = tc.diff_snapshots(old, {"programs": {}})
        self.assertIn("REMOVED", changes[0])
        changes = tc.diff_snapshots({"programs": {}}, old)
        self.assertIn("ADDED", changes[0])


class TestGrades(unittest.TestCase):
    def test_thresholds(self):
        self.assertEqual(tc.grade_for(100), "Excellent")
        self.assertEqual(tc.grade_for(90), "Excellent")
        self.assertEqual(tc.grade_for(89), "Good")
        self.assertEqual(tc.grade_for(75), "Good")
        self.assertEqual(tc.grade_for(74), "Caution")
        self.assertEqual(tc.grade_for(55), "Caution")
        self.assertEqual(tc.grade_for(54), "Risky")
        self.assertEqual(tc.grade_for(35), "Risky")
        self.assertEqual(tc.grade_for(34), "High risk")
        self.assertEqual(tc.grade_for(0), "Not a live program")


if __name__ == "__main__":
    unittest.main()
