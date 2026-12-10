"""Certified ERC-7730 definitions for LI.FI Diamond swaps and bridges and
Relay depository deposits, replayed on the emulator with REAL calldata.

Each fixture is a transaction a live quote API (li.quest, api.relay.link) or
the chain itself produced; the definition is compiled by erc7730_compiler,
signed by the PUBLIC emulator-only test root of test_msg_ethereum_erc7730_safe
(KK_CLEARSIGN_TEST_ROOT=0288bbff...), never by any production issuer, and the
device is asked to sign. The screens read over DebugLink are asserted, and
written to $KK_REPLAY_OUT (one JSON file per fixture) when it is set.
"""
import hashlib
import json
import os
import unittest

import common
from keepkeylib import erc7730, erc7730_compiler
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto
from keepkeylib.signed_metadata import keccak256
from test_msg_ethereum_erc7730_runtime import Erc7730Harness
from test_msg_ethereum_erc7730_safe import TestBaseSafeIncident

import coverage_bridges_defs as defs

PATH = [0x8000002C, 0x8000003C, 0x80000000, 0, 0]
TEST_ROOT = "0288bbff17897c34aa5c0e92c2068f3396e3786fb0356f589417111db59016d147"
DATA = os.path.join(os.path.dirname(__file__), "data")


def certified_envelope(program, chain_id):
    """Sign `program` as a certified (root-chained) definition for one chain.
    Mirrors TestBaseSafeIncident._catalog: public test keys, test root only."""
    from ecdsa import SigningKey, SECP256k1
    from ecdsa.util import sigencode_string_canonize
    root = SigningKey.from_string(TestBaseSafeIncident.ROOT_KEY, curve=SECP256k1)
    delegate = SigningKey.from_string(TestBaseSafeIncident.DELEGATE_KEY,
                                      curve=SECP256k1)
    assert root.verifying_key.to_string("compressed").hex() == TEST_ROOT
    body = (bytes([1, 1]) + chain_id.to_bytes(4, "big") +
            (1893456000).to_bytes(4, "big") +
            b"Coverage TEST ONLY".ljust(32, b"\0") +
            delegate.verifying_key.to_string("compressed"))
    domain = bytes.fromhex(
        "8839401f8d0112b4348770ddace152e96fc5e5081aefeed6b5d8bef0d6ecdf66")
    certificate = body + root.sign_digest_deterministic(
        keccak256(b"\x19\x01" + domain + keccak256(body)),
        hashfunc=hashlib.sha256, sigencode=sigencode_string_canonize)
    return erc7730.sign_envelope(program, certificate,
                                 TestBaseSafeIncident.DELEGATE_KEY)


class BridgeReplay(Erc7730Harness, common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_release_capability("safe-typed-calls")
        if os.getenv("KK_CLEARSIGN_TEST_ROOT") != TEST_ROOT:
            raise unittest.SkipTest("requires emulator-only test root")
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 0)

    def replay(self, name, chain_id, to, value, data, signature, descriptor,
               trailing_data=False):
        """Returns (result, pages). `data` is the full calldata, selector
        first."""
        program = erc7730_compiler.compile_calldata(
            descriptor, signature, chain_id, to,
            capabilities=erc7730_compiler.EXTENDED_CAPABILITIES,
            trailing_data=trailing_data)
        selector = data[:4]
        self.assertEqual(program[38:42], selector)
        envelope = certified_envelope(program, chain_id)
        definition = erc7730.Definition(
            envelope, 1, chain_id, program[18:38], program[38:42])
        erc7730.preload(self.client, definition)
        self._drop_setup_screenshots()
        result = self._walk(eth.EthereumSignTx(
            address_n=PATH, nonce=b"", gas_price=b"\x01", gas_limit=b"\xff\xff",
            to=to if isinstance(to, bytes) else bytes.fromhex(to[2:]),
            value=value.to_bytes((value.bit_length() + 7) // 8, "big"),
            chain_id=chain_id, data_length=len(data),
            data_initial_chunk=selector),
            envelope=envelope, arguments=data[4:],
            catalog=erc7730.Catalog((definition,)))[0]
        pages = [(t, b) for t, b in self._first_pages()]
        out = os.environ.get("KK_REPLAY_OUT")
        if out:
            os.makedirs(out, exist_ok=True)
            with open(os.path.join(out, name + ".json"), "w") as handle:
                json.dump({"name": name, "chain": chain_id,
                           "to": "0x" + (to.hex() if isinstance(to, bytes)
                                          else to[2:]),
                           "value": value, "selector": "0x" + selector.hex(),
                           "data_len": len(data),
                           "signed": isinstance(result, eth.EthereumTxRequest)
                           and result.HasField("signature_r"),
                           "failure": None if isinstance(
                               result, eth.EthereumTxRequest)
                           else str(result).strip(),
                           "pages": pages}, handle, indent=1)
        return result, pages

    def _fixtures(self, filename):
        with open(os.path.join(DATA, filename)) as handle:
            return json.load(handle)


class TestLifiSwaps(BridgeReplay):
    def test_lifi_swaps(self):
        for fx in self._fixtures("lifi_swaps.json"):
            name = fx["name"]
            data = bytes.fromhex(fx["data"][2:])
            sig, desc = defs.lifi_swap_for(fx["function"])
            to = fx["to"]
            result, pages = self.replay(
                name, fx["chain"], to, int(fx.get("value", "0x0"), 16), data,
                sig, desc)
            self.assertIsInstance(result, eth.EthereumTxRequest, (name, str(result)))
            self.assertTrue(result.HasField("signature_r"), name)
            titles = [t for t, _ in pages]
            self.assertTrue(any(t.startswith("Verified by KeepKey")
                                for t in titles), (name, titles))


class TestRelayDeposits(BridgeReplay):
    BUILD = {"depositNative": defs.relay_deposit_native,
             "depositErc20": defs.relay_deposit_erc20}

    def test_relay_deposits(self):
        for fx in self._fixtures("relay_deposits.json"):
            if fx["function"] not in self.BUILD:
                continue
            name = fx["name"]
            data = bytes.fromhex(fx["data"][2:])
            sig, desc = self.BUILD[fx["function"]]()
            result, pages = self.replay(
                name, fx["chain"], fx["to"], int(fx.get("value", "0x0"), 16),
                data, sig, desc)
            self.assertIsInstance(result, eth.EthereumTxRequest,
                                  (name, str(result)))
            self.assertTrue(result.HasField("signature_r"), name)
            self.assertTrue(any(t.startswith("Verified by KeepKey")
                                for t, _ in pages), name)

    def test_router_multicall_cannot_hide_its_inner_calls(self):
        """Row 52. The router's multicall carries opaque swap calldata. No
        formatter can show it, and a definition that omitted it would hide
        what the calls do under a "Verified" description, so the device must
        refuse: an embedded call that cannot be clear-signed fails, and a
        raw bytes value too long to show fails (both measured here)."""
        fx = [f for f in self._fixtures("relay_deposits.json")
              if f["function"] == "multicall"][0]
        data = bytes.fromhex(fx["data"][2:])
        sig, desc = defs.relay_router_multicall()
        result, pages = self.replay(
            fx["name"], fx["chain"], fx["to"], int(fx["value"], 16), data,
            sig, desc, trailing_data=True)
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, "Value too long to clear-sign")


class TestLifiBridges(BridgeReplay):
    def test_lifi_bridges(self):
        for fx in self._fixtures("lifi_bridges.json"):
            name = fx["name"]
            data = bytes.fromhex(fx["data"][2:])
            sig, desc = defs.lifi_bridge(fx["signature"])
            result, pages = self.replay(
                name, fx["chain"], fx["to"], int(fx.get("value", "0x0"), 16),
                data, sig, desc)
            self.assertIsInstance(result, eth.EthereumTxRequest,
                                  (name, str(result)))
            self.assertTrue(result.HasField("signature_r"), name)


B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode32(text):
    value = 0
    for ch in text:
        value = value * 58 + B58.index(ch)
    raw = value.to_bytes(32, "big")
    pad = len(text) - len(text.lstrip("1"))
    assert raw[:pad] == bytes(pad)
    return raw


class TestSolanaAddressFormatter(BridgeReplay):
    """Formatter 15: a bytes32 shown as the full base58 Solana address."""
    SIG = "toSolana(bytes32 receiver,uint256 amount)"
    DESC = {"display": {"formats": {SIG: {
        "intent": "Bridge to Solana", "fields": [
            {"path": "receiver", "label": "Solana receiver",
             "format": "solanaAddress"},
            {"path": "amount", "label": "Amount", "format": "raw"}]}}}}
    CONTRACT = bytes.fromhex("33" * 20)
    # System program, the USDC mint, wrapped SOL, and a 43-character key.
    ADDRESSES = ("11111111111111111111111111111111",
                 "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
                 "So11111111111111111111111111111111111111112",
                  "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN")

    def _send(self, name, receiver_word):
        data = (keccak256(self.SIG.replace(" receiver", "").replace(
            " amount", "").encode())[:4] + receiver_word + (7).to_bytes(32, "big"))
        return self.replay(name, 1, self.CONTRACT, 0, data, self.SIG, self.DESC)

    def test_every_address_is_shown_whole_and_exact(self):
        for address in self.ADDRESSES:
            result, pages = self._send("solana-" + address[:8],
                                       b58decode32(address))
            self.assertTrue(result.HasField("signature_r"), address)
            fields = [b for t, b in pages if t == "Signer field"]
            self.assertEqual(fields[0], "Solana receiver:\n" + address)

    def test_a_narrower_bytes_value_is_refused_at_run_time(self):
        # bytes4 passes the preload class check (it is fixed bytes) but is
        # not an account: the device refuses to render a padded word.
        sig = "toSolana(bytes4 receiver,uint256 amount)"
        desc = {"display": {"formats": {sig: {
            "intent": "Bridge to Solana", "fields": [
                {"path": "receiver", "label": "Solana receiver",
                 "format": "solanaAddress"}]}}}}
        data = (keccak256(b"toSolana(bytes4,uint256)")[:4] +
                bytes.fromhex("11223344") + bytes(28) + (7).to_bytes(32, "big"))
        result, pages = self.replay("solana-bytes4", 1, self.CONTRACT, 0, data,
                                    sig, desc)
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.message, "Unable to format ERC-7730 field")
        self.assertEqual([t for t, _ in pages if t == "Signer field"], [])

    def test_a_uint256_value_is_refused_at_preload(self):
        sig = "toSolana(uint256 receiver)"
        desc = {"display": {"formats": {sig: {
            "intent": "Bridge to Solana", "fields": [
                {"path": "receiver", "label": "Solana receiver",
                 "format": "solanaAddress"}]}}}}
        with self.assertRaises(erc7730_compiler.DeviceCannotExecute):
            erc7730_compiler.compile_calldata(
                desc, sig, 1, self.CONTRACT,
                capabilities=erc7730_compiler.EXTENDED_CAPABILITIES)
        program = erc7730_compiler.compile_calldata(
            desc, sig, 1, self.CONTRACT, executable_only=False,
            capabilities=erc7730_compiler.EXTENDED_CAPABILITIES)
        envelope = certified_envelope(program, 1)
        result = self._raw_preload(envelope)
        self.assertIsInstance(result, proto.Failure)


class TestLifiEveryLiveSelector(BridgeReplay):
    """Every LI.FI entry point the deployed Diamond routes (DiamondLoupe
    facets() on eight chains, 2026-12-09) with synthetic calldata: proves
    each definition compiles, is accepted at preload and renders. Slow (one
    signing per selector): set KK_BRIDGE_SWEEP=1."""

    def test_sweep(self):
        if os.environ.get("KK_BRIDGE_SWEEP") != "1":
            raise unittest.SkipTest("set KK_BRIDGE_SWEEP=1")
        failures = []
        for fx in self._fixtures("lifi_selectors.json"):
            if fx["kind"] == "swap":
                sig, desc = defs.lifi_swap_for(fx["function"])
            else:
                sig, desc = defs.lifi_bridge(fx["signature"])
            data = defs.synthetic_calldata(sig)
            self.assertEqual(data[:4].hex(), fx["selector"][2:])
            chain = int(fx["chains"][0])
            result, pages = self.replay(
                "sweep-%s-%d" % (fx["function"], chain), chain,
                defs.LIFI_DIAMOND, 0, data, sig, desc)
            if not (isinstance(result, eth.EthereumTxRequest) and
                    result.HasField("signature_r")):
                failures.append((fx["function"], str(result)))
        self.assertEqual(failures, [])


NON_EVM_ADDRESS = "11f111f111f111f111f111f111f111f111f111f1"  # LI.FI's marker
SOLANA_CHAIN_ID = 1151111081099710


class TestMayanToSolana(BridgeReplay):
    """Row 27. Layout and selector are the live Mayan swapAndStart call
    (captured li.quest quote, Base to Arbitrum); the values are chosen: a
    Solana destination needs LI.FI's non-EVM marker as receiver and the
    account in MayanData.nonEVMReceiver. SYNTHETIC values, live layout."""
    RECEIVER = "HUfWeMBDAv2t2HiBZGYdbDkipZJLrwoba7hp2xSuFpiz"

    def test_the_solana_receiver_is_shown_whole(self):
        fx = [f for f in self._fixtures("lifi_bridges.json")
              if f["function"] == "swapAndStartBridgeTokensViaMayan"][0]
        sig, desc = defs.lifi_bridge(fx["signature"])
        data = defs.synthetic_calldata(sig, overrides={
            "destinationChainId": SOLANA_CHAIN_ID,
            "receiver": NON_EVM_ADDRESS,
            "nonEVMReceiver": b58decode32(self.RECEIVER)})
        result, pages = self.replay("lifi-mayan-to-solana", fx["chain"],
                                    fx["to"], 0, data, sig, desc)
        self.assertTrue(result.HasField("signature_r"))
        shown = dict((b.split(":\n")[0], b.split(":\n", 1)[1])
                     for t, b in pages if t == "Signer field")
        self.assertEqual(shown["Bridge receiver if Solana"], self.RECEIVER)
        self.assertEqual(shown["Destination chain"],
                         "label set by signer\nSolana (1151111081099710)")
        self.assertIn(NON_EVM_ADDRESS, shown["Receiver"].lower())
        self.assertEqual(shown["Bridge receiver (raw)"],
                         "0x" + b58decode32(self.RECEIVER).hex())
