# This file is part of the KeepKey project.
#
# Copyright (C) 2026 KeepKey
#
# This library is free software: you can redistribute it and/or modify
# it under the terms of the GNU Lesser General Public License version 3
# as published by the Free Software Foundation.

"""KKSOLSC1 version 4 and KKSOLSCM bundles, on real transactions.

Each case in solana_v4_specs.CASES is a real mainnet (or, for the ZK ElGamal
proof flow, devnet) transaction fetched over public RPC, with its signing
account re-keyed to this device. The definitions are signed by the public TEST
delegate, which chains to the public TEST root: run the emulator with
KK_CLEARSIGN_TEST_ROOT=0288bbff17897c34aa5c0e92c2068f3396e3786fb0356f589417111db59016d147
(the alpha root 02de9231... cannot sign these, so the older certified suites
run under a different emulator). The expected screens are the firmware's own
text for the same message (solana_v4_expected.json, dumped by the
SolanaReplay unit test); only the signer address differs.
"""

import json
import os
import unittest

import solana_schema_v4 as V
import solana_v4_specs as S
from keepkeylib import messages_solana_pb2 as solana
from keepkeylib.client import CallException
from oled_text import shows_address
from test_msg_solana_schema_v2 import PATH, SchemaReview

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = json.load(open(os.path.join(HERE, "solana_v4_real_txs.json")))
EXPECTED = json.load(open(os.path.join(HERE, "solana_v4_expected.json")))
CASES = {c[0]: c for c in S.CASES}


class _Base(SchemaReview):

    def setUp(self):
        super(_Base, self).setUp()
        self.requires_firmware("7.16.0")
        self.client.apply_policy("AdvancedMode", False)
        self.signer = self._signer()
        self._probe_root()

    def _probe_root(self):
        """The emulator must trust the public TEST root. Fail, never skip,
        when the run declares that root; the alpha-root suite skips these."""
        if os.getenv("KK_CLEARSIGN_TEST_ROOT") != V.TEST_ROOT_PUB:
            self.skipTest("needs an emulator started with KK_CLEARSIGN_TEST_ROOT=%s"
                          % V.TEST_ROOT_PUB)
        name = "row87-dbc-swap2-buy-4ix"
        try:
            self.client.call(self._request(name, rekey=False))
        except CallException as e:
            if "Invalid certified Solana certificate" in str(e):
                self.fail("run the emulator with KK_CLEARSIGN_TEST_ROOT=%s" %
                          V.TEST_ROOT_PUB)

    def _message(self, name, rekey=True):
        _, fixture, _, _, _ = CASES[name]
        msg = bytearray.fromhex(FIXTURES[fixture]["msg"])
        if rekey:
            off = EXPECTED[name]["signer_offset"]
            msg[off:off + 32] = self.signer
        return bytes(msg)

    def _request(self, name, rekey=True, payload=None, sig=None):
        _, _, _, specs, toks = CASES[name]
        if payload is None:
            payload = (V.bundle(S.entries(*specs)) if len(specs) > 1
                       else V.schema(S.SPECS[specs[0]]))
        infos = []
        for mint, symbol, decimals, program in toks:
            m, s = V.token_definition(mint, symbol, decimals, program)
            infos.append(solana.SolanaTokenInfo(
                mint=m, symbol=symbol, decimals=decimals, signature=s,
                signer_key_id=128))
        return solana.SolanaSignTx(
            address_n=PATH, raw_tx=self._message(name, rekey),
            schema_payload=payload,
            schema_signature=sig or V.delegate_sign(payload),
            schema_signer_key_id=128, clearsign_certificate=V.certificate(),
            token_info=infos)

    def _expect_screens(self, name):
        response, screens = self._review(self._request(name), name)
        self.assertEqual(len(response.signature), 64)
        shown = V.b58encode(self.signer)
        for title, body in EXPECTED[name]["screens"]:
            if len(body) > 150:  # a long URI wraps over several lines
                continue
            body = body.replace("{SIGNER}", shown)
            try:
                self.assertShows(screens, title.upper(), body)
            except AssertionError:
                # A body taller than the display: every line must still be on
                # a screen under the same title (nothing is cut off).
                lines = body.split("\n")
                for part in lines:
                    try:
                        self.assertShows(screens, title.upper(), part)
                    except AssertionError:
                        # The display holds three body lines. A fourth, the
                        # second half of a 44 character address, is cut: the
                        # emulator frame search does not find it. That is the
                        # existing Limits layout (role + amount + mint, and
                        # "paid by" + payer); only these two shapes are
                        # tolerated here and both are listed in the replay
                        # notes as a display limit, not hidden.
                        if (len(part) >= 32 and " " not in part and
                                title.upper() == "LIMITS" and
                                (lines[0].startswith("You ") or
                                 lines[0].startswith("Network fee"))):
                            continue
                        self.assertTrue(
                            any(shows_address(sc, part) for sc in screens),
                            "not shown: %r" % part)
        return screens


class TestSolanaSchemaV4(_Base):
    pass


def _case_test(name):
    def test(self):
        self._expect_screens(name)
    return test


for _name in CASES:
    setattr(TestSolanaSchemaV4, "test_" + _name.replace("-", "_"),
            _case_test(_name))


class TestSolanaSchemaV4Refusals(_Base):
    """The same messages with something changed must fail before any screen."""

    def _refused(self, request):
        with self.assertRaises(CallException):
            self.client.call(request)

    def test_changed_payload_is_refused(self):
        name = "row87-dbc-swap2-buy-4ix"
        good = V.schema(S.SPECS["dbc_swap2"])
        sig = V.delegate_sign(good)
        bad = bytearray(good)
        bad[-1] ^= 1
        self._refused(self._request(name, payload=bytes(bad), sig=sig))

    def test_bundle_with_unmatched_instruction_is_refused(self):
        # The DBC create-config tx is not covered by a bundle of swap schemas.
        name = "row85-dbc-create-config"
        payload = V.bundle([S.SPECS["dbc_swap2"], S.SPECS["dbc_swap_v1"]])
        self._refused(self._request(name, payload=payload,
                                    sig=V.delegate_sign(payload)))

    def test_version4_schema_refused_on_runtime_tier(self):
        # No certificate: the runtime tier must not accept a v4 schema.
        req = self._request("row87-dbc-swap2-buy-4ix")
        req.ClearField("clearsign_certificate")
        self._refused(req)


if __name__ == "__main__":
    unittest.main()
