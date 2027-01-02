"""Device review of SafeTx without a catalog. Only synthetic calls and public
contract addresses. Every success is checked against the independent encoder.
"""
import json
import os
from pathlib import Path
import re
import tempfile
from unittest.mock import patch

from eth_keys import keys
from vectors.eip155_oracle import derive, rlp, seed_from_mnemonic

import common
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto
from keepkeylib import types_pb2 as types
from test_msg_eip712_streaming import _keccak, recover_signer, reference_eip712_hashes
from test_msg_ethereum_erc7730_runtime import Erc7730Harness
from test_msg_ethereum_erc7730_safe import PATH, safe_doc


def checksum(address):
    digits = address[2:].lower()
    mask = _keccak(digits.encode()).hex()
    return "0x" + "".join(c.upper() if int(m, 16) >= 8 else c
                          for c, m in zip(digits, mask))


SAFE = checksum("0x" + "a7b8" * 10)
INNER = checksum("0x" + "bc19" * 10)
PERSON = checksum("0x" + "de38" * 10)
OTHER = checksum("0x" + "ff0b" * 10)
ZERO = "0x" + "00" * 20
USDC = checksum("0x833589fcd6edb6e08f4c7c32d4f71b54bda02913")
WETH = checksum("0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2")
MULTI = checksum("0x38869bf66a61cf6bdb996a6ae40d5853fd43b526")
ONLY = checksum("0x9641d764fc13c8b624c04430c7356c1c7c8102e2")
PERMIT2 = checksum("0x000000000022d473030f116ddee9f6b43ac78ba3")
SIGNER = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"  # public abandon mnemonic
MAX = 2**256 - 1


def word(x):
    return (int(x, 16) if isinstance(x, str) else x).to_bytes(32, "big")


def call(signature, *args):
    return _keccak(signature.encode())[:4] + b"".join(word(x) for x in args)


TRANSFER = call("transfer(address,uint256)", PERSON, 1500000)


def document(data=TRANSFER, to=USDC, chain=8453, **kw):
    d = safe_doc(data=data, to=to, **kw)
    d["domain"] = dict(verifyingContract=SAFE)
    if chain is None:
        d["types"]["EIP712Domain"] = d["types"]["EIP712Domain"][1:]
    else:
        d["domain"]["chainId"] = chain
    return d


def tail(data):
    return word(len(data)) + data + bytes(-len(data) % 32)


def batch(*calls):
    packed = b"".join(bytes([op]) + word(to)[12:] + word(value) + word(len(data)) + data
                      for op, to, value, data in calls)
    return call("multiSend(bytes)", 32) + tail(packed)


def execute(to, data, op=0, gas=0, value=0, signatures=b""):
    head = call("execTransaction(address,uint256,bytes,uint8,uint256,uint256,"
                "uint256,address,address,bytes)", to, value, 320, op, 0, 0,
                gas, ZERO, OTHER if gas else ZERO, 320 + len(tail(data)))
    return head + tail(data) + tail(signatures)


def nested_document():
    inside = batch((0, USDC, 0, TRANSFER), (0, OTHER, 13, b""),
                   (0, INNER, 0, call("enableModule(address)", PERSON)))
    return document(batch((0, PERSON, 31, b""), (0, INNER, 0, execute(ONLY, inside, 1)),
                          (0, USDC, 0, call("approve(address,uint256)", OTHER, 1000000))),
                    to=MULTI, operation=1)


class SafeHarness(Erc7730Harness):
    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_structured_eip712()
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 0)

        self.oracle = keys.PrivateKey(word(derive(seed_from_mnemonic(self.mnemonic_abandon), PATH)))
        self.assertEqual(self.oracle.public_key.to_checksum_address(), SIGNER)

    def _fixture_root(self, key):
        if os.getenv("KK_CLEARSIGN_TEST_ROOT") != key and not hasattr(self, "_owned"):
            # CI's main emulator trusts a different fixture root. Isolate
            # this test on its own port pair and flash image in that case.
            from test_storage_version_gate import Emulator
            directory = tempfile.TemporaryDirectory()
            self.addCleanup(directory.cleanup)
            self._owned = Emulator(directory.name)
            self.addCleanup(self._owned.halt)
            with patch.dict(os.environ, KK_CLEARSIGN_TEST_ROOT=key):
                self._owned.boot()
            self.client.close()
            self.client = self._owned.client(self._testMethodName)
            self.setup_mnemonic_abandon()
            self.client.apply_policy("AdvancedMode", 0)

    def _fixture_record(self, fixture, key, key_id):
        # Public TEST-certified emulator fixtures. No issuer keys here.
        root = Path(os.environ.get("KK_FIRMWARE_ROOT", Path(__file__).resolve().parents[3]))
        with (root / "scripts/emulator/fixtures" / fixture).open() as f:
            records = json.load(f)
        self._fixture_root(records["__test_root_public_key"])
        return self.client.ethereum_send_tx_metadata(
            signed_payload=bytes.fromhex(records[key]), metadata_version=3, key_id=key_id)

    def _identity(self):
        ack = self._fixture_record("evm_tokens_simple_certified.json",
                                   "prod-base-usdc-transfer", 0x81)
        self.assertEqual((ack.classification, ack.display_summary), (1, "Token identity"))

    def _walk(self, start, **kw):
        # Released hosts have no callback for a definition here. Reject
        # anything except ordinary buttons and this request's own protocol.
        raw = self.client.call_raw
        typed = isinstance(start, eth.EthereumSignTypedData)
        allowed = ((eth.EthereumTypedDataStructRequest, eth.EthereumTypedDataValueRequest,
                    eth.EthereumTypedDataSignature) if typed else
                   (eth.EthereumMessageSignature,) if isinstance(start, eth.EthereumSignMessage)
                   else (eth.EthereumTxRequest,))
        remaining = (start.data_length - len(start.data_initial_chunk)
                     if isinstance(start, eth.EthereumSignTx) else 0)

        def legacy(message):
            nonlocal remaining
            if isinstance(message, eth.EthereumTxAck):
                self.assertTrue(0 < len(message.data_chunk) <= min(1024, remaining))
                remaining -= len(message.data_chunk)
            response = raw(message)
            self.assertIsInstance(response, allowed + (proto.ButtonRequest, proto.Failure))
            if isinstance(response, eth.EthereumTxRequest):
                self.assertEqual(response.HasField("data_length"), remaining > 0)
                if remaining:
                    self.assertEqual(response.data_length, min(1024, remaining))
                    self.assertFalse(response.HasField("signature_r"))
            return response

        with patch.object(self.client, "call_raw", legacy):
            return super()._walk(start, **kw)

    def _signature(self, digest):
        sig = self.oracle.sign_msg_hash(digest).to_bytes()
        return sig[:64] + bytes([27 + sig[-1]])

    def _run_safe(self, doc, **kw):
        start = eth.EthereumSignTypedData(address_n=PATH, primary_type=doc["primaryType"],
                                          metamask_v4_compat=True)
        r, _, _, walks = self._walk(start, doc=doc, **kw)
        self.assertEqual(self.definition_requests, 0)
        return r, walks

    def _signed(self, doc, budget, walks=2):
        r, count = self._run_safe(doc)
        self.assertIsInstance(r, eth.EthereumTypedDataSignature, r)
        domain, message, digest = reference_eip712_hashes(doc)
        self.assertEqual((r.domain_separator_hash, r.message_hash), (domain, message))
        self.assertEqual(r.signature, self._signature(digest))
        self.assertEqual(recover_signer(r.signature, digest), word(SIGNER)[12:])
        self.assertEqual(r.address, SIGNER)
        self.assertEqual(count, walks)
        self.assertLessEqual(len(self.screens), budget, self.screens)
        pages = self._first_pages()
        self.assertEqual(pages[-1], ("Sign Typed Data",
                                     "Sign %s\nfrom %s?" % (doc["primaryType"], SIGNER)))
        return pages

    def _review(self, doc, budget, *needles, actions=1):
        pages = self._signed(doc, budget)
        self.assertEqual(pages[0][0], "Safe transaction")
        for part in (SAFE, "Nonce " + str(doc["message"]["nonce"]),
                     str(actions) + " action"):
            self.assertIn(part, pages[0][1])
        if "chainId" in doc["domain"]:
            chain = int(doc["domain"]["chainId"])
            self.assertIn("\non " + {1: "Ethereum", 8453: "Base"}.get(chain, "chain %d" % chain),
                          pages[0][1])
        titles = [t for t, _ in pages if t.startswith("Action ")]
        self.assertEqual(titles, ["Action %d of %d" % (i + 1, actions)
                                  for i in range(actions)])
        text = "\n".join("%s\n%s" % p for p in pages)
        self.assertNotIn("bytes:", text)
        self.assertNotIn("Verified", text)
        for address in re.findall(r"0x[0-9a-fA-F]+", text):
            self.assertIn(len(address), (4, 6, 8, 10, 42, 66), address)
            if len(address) == 42:
                self.assertEqual(address, checksum(address))
        for part in needles:
            self.assertIn(part, text)
        return pages

    def _titles(self, *titles):
        pages = self._first_pages()
        self.assertEqual([t for t, _ in pages], list(titles))
        return pages


    def _transaction(self, data, to=SAFE, first=1024, chain=1, value=0,
                     dynamic=False, **kw):
        dest = word(to)[12:]
        start = eth.EthereumSignTx(address_n=PATH, nonce=b"\x07", gas_limit=b"\x01\x00\x00",
                                   to=dest, value=word(value).lstrip(b"\x00"), chain_id=chain)
        if data:
            start.data_length = len(data)
            start.data_initial_chunk = data[:first]
        if dynamic:
            start.type = 2
            start.max_priority_fee_per_gas = b"\x02"
            start.max_fee_per_gas = b"\x05"
            encoded = b"\x02" + rlp([chain, 7, 2, 5, 65536, dest, value, data, []])
        else:
            start.gas_price = b"\x05"
            encoded = rlp([7, 5, 65536, dest, value, data, chain, 0, 0])
        result, _, passes, _ = self._walk(start, arguments=data[first:], **kw)
        if "cancel_button" in kw or "cancel_title" in kw:
            self.assertIsInstance(result, proto.Failure)
            self.assertEqual(result.code, types.Failure_ActionCancelled)
            return
        self.assertEqual(self.definition_requests, 0)
        self.assertIsInstance(result, eth.EthereumTxRequest, result)
        self.assertEqual(passes, int(first < len(data)))
        self.assertEqual(sum(self.calldata_chunk_sizes), len(data[first:]))
        digest = _keccak(encoded)
        self.assertEqual(result.hash, digest)
        sig = self._signature(digest)
        self.assertEqual(result.signature_r + result.signature_s, sig[:64])
        self.assertEqual(result.signature_v, sig[-1] - 27 + (0 if dynamic else 35 + chain * 2))
        pages = self._first_pages()
        self.assertIn("for gas?", next(b for t, b in pages if t in ("Transaction", "Tx on Base")))
        return pages


class TestSafeReview(SafeHarness, common.KeepKeyTest):
    def test_plain_base_usdc(self):
        self._identity()
        pages = self._review(document(), 8, "1.5 USDC", PERSON, USDC)
        self.assertEqual(len(pages), 3)

    def test_identity_is_scoped_to_one_signature(self):
        transfer = call("transfer(address,uint256)", PERSON, 500000000)

        def plain():
            pages = self._review(document(transfer), 8, USDC, PERSON,
                                 "500000000 base units", "unknown token")
            self.assertNotIn("USDC", str(pages))
            self._titles("Safe transaction", "Action 1 of 1", "Sign Typed Data")

        plain()
        self._identity()
        self._review(document(transfer), 8, "500 USDC", PERSON, USDC)
        self._titles("Safe transaction", "Action 1 of 1", "Sign Typed Data")
        plain()
        # A late action, several chunks after the first one. Wrong contract
        # and wrong chain must never get the identity.
        data = batch((0, USDC, 0, transfer), (0, OTHER, 0, transfer),
                     (0, INNER, 0, bytes(2037)), (0, USDC, 0, transfer))
        doc = document(data, ONLY, operation=1)
        self._identity()
        pages = self._review(doc, 27, "unknown token", actions=4)
        self._titles("Safe transaction", "Action 1 of 4", "Action 2 of 4",
                     "Action 3 of 4", "Data hash", "Action 4 of 4", "Sign Typed Data")
        for i in (1, 5):
            self.assertIn("500 USDC", pages[i][1])
        self.assertIn("500000000 base units", pages[2][1])
        self.assertNotIn("USDC", pages[2][1])
        plain()
        for chain in (1, None, 8453 + 2**32):
            self._identity()
            pages = self._review(document(transfer, chain=chain), 10, "500000000 base units")
            self.assertNotIn("USDC", str(pages))
        self._identity()
        r, _ = self._run_safe(document(transfer), cancel_title="Sign Typed Data")
        self.assertIsInstance(r, proto.Failure)
        self.assertEqual(r.code, types.Failure_ActionCancelled)
        self.assertIn("500 USDC", str(self.screens))
        plain()
        for abort in (proto.Cancel(), proto.Initialize()):
            self._identity()
            start = eth.EthereumSignTypedData(address_n=PATH, primary_type="SafeTx",
                                              metamask_v4_compat=True)
            self.assertIsInstance(self.client.call_raw(start), eth.EthereumTypedDataStructRequest)
            if isinstance(abort, proto.Initialize):
                self.assertIsInstance(self.client.call_raw(abort), proto.Features)
            else:
                self.assertIsInstance(self.client.call_raw(abort), proto.Failure)
            plain()
        self._identity()
        r = self.client.call_raw(eth.EthereumSignTypedData(primary_type=""))
        self.assertIsInstance(r, proto.Failure)
        self.assertEqual(r.code, types.Failure_SyntaxError)
        plain()

    def test_wording_and_reason_for_opaque_actions(self):
        for name, label in (("setGuard", "guard"), ("setModuleGuard", "module guard"),
                            ("setFallbackHandler", "fallback handler")):
            self._review(document(call(name + "(address)", ZERO), SAFE), 10,
                         "Remove " + label, SAFE)
            self._titles("Safe transaction", "Action 1 of 1", "Sign Typed Data")
        self._review(document(call("approve(address,uint256)", PERSON, 77), OTHER), 10,
                     "Approve", "amount or NFT ID", "77 base units", "unknown token", OTHER)
        self._titles("Safe transaction", "Action 1 of 1", "Sign Typed Data")
        self._review(document(call("approve(address,address,uint160,uint48)", USDC, PERSON,
                                   4, 1700000000), PERMIT2), 13,
                     "Permit2 approve", "2023-11-14 22:13 UTC")
        self._titles("Safe transaction", "Action 1 of 1", "Sign Typed Data")
        data = batch(*[(0, PERSON, 0, b"")] * 256)
        pages = self._unknown(document(data, MULTI, operation=1), data, MULTI, budget=18)
        self._titles("Safe transaction", "Cannot list", "Delegatecall", "Action 1 of 1",
                     "Data hash", "Sign Typed Data")
        self.assertEqual(pages[1][1], "Too many actions to list")
        leaf = execute(USDC, TRANSFER)
        data = leaf
        for _ in range(5):
            data = execute(INNER, data)
        pages = self._unknown(document(data, INNER), leaf, INNER, actor=INNER, budget=28)
        self.assertEqual(pages[-4], ("Cannot list", "Nested too deeply to list"))
        self.assertEqual([t for t, _ in pages[-3:]], ["Action 1 of 1", "Data hash",
                                                       "Sign Typed Data"])

    def test_native_and_rejection(self):
        self._review(document(b"", PERSON, value=10**18), 7, "1 ETH", PERSON)
        self._review(document(b"", SAFE), 7, "Reject / cancel nonce 12")
        self._review(document(b"", SAFE, value=5), 8, "5 Wei", SAFE)

    def test_approve_and_allowances(self):
        for method in ("approve", "increaseApproval", "increaseAllowance",
                       "decreaseApproval", "decreaseAllowance"):
            for n in (1500000, 2**255 - 1, 2**255, MAX):
                with self.subTest(method=method, n=n):
                    data = call(method + "(address,uint256)", PERSON, n)
                    self._identity()
                    label = {"approve": "Approve", "increaseApproval": "Raise allowance by",
                             "increaseAllowance": "Raise allowance by",
                             "decreaseApproval": "Lower allowance by",
                             "decreaseAllowance": "Lower allowance by"}[method]
                    pages = self._review(document(data), 11, PERSON, USDC, label)
                    text = pages[1][1]
                    if n >= 2**255 and not method.startswith("decrease"):
                        self.assertIn("UNLIMITED", text)
                        self.assertIn("Allow %s to spend ALL the Safe's USDC" % PERSON, text)
                    else:
                        self.assertNotIn("UNLIMITED", text)
                        self.assertIn("1.5 USDC" if n == 1500000 else str(n // 10**6), text)
                    self.assertEqual(len(pages), 3)

    def test_token_and_nft_calls(self):
        for method in ("transferFrom", "safeTransferFrom"):
            data = call(method + "(address,address,uint256)", OTHER, PERSON, 1500000)
            self._identity()
            self._review(document(data, value=17), 12,
                         "Transfer from" if method == "transferFrom" else "Send NFT",
                         OTHER, PERSON, USDC,
                         "17 Wei", "1.5 USDC" if method == "transferFrom" else "1500000")
        for active in (0, 1):
            data = call("setApprovalForAll(address,bool)", PERSON, active)
            self._review(document(data, OTHER), 9, OTHER, PERSON,
                         "Allow operator for ALL NFTs" if active else "Remove operator")
        for amount in (1500000, 2**160 - 1):
            data = call("approve(address,address,uint160,uint48)", USDC, PERSON, amount, 0)
            self._identity()
            self._review(document(data, PERMIT2), 12, "Permit2 approve", PERSON, USDC, PERMIT2,
                         "UNLIMITED" if amount > 1500000 else "1.5 USDC", "block")

    def test_weth_requires_identity(self):
        for name, data, value in (("Wrap", call("deposit()"), 10**18),
                                  ("Unwrap", call("withdraw(uint256)", 10**18), 0)):
            self._review(document(data, WETH, 1, value=value), 9, WETH, name, "1 WETH")
            self._unknown(document(data, OTHER, 1, value=value), data, OTHER)

    def test_safe_administration(self):
        for fn, args, words in (
                ("addOwnerWithThreshold(address,uint256)", (PERSON, 7), ("Add owner", PERSON, "7")),
                ("removeOwner(address,address,uint256)", (OTHER, PERSON, 7),
                 ("Remove owner", OTHER, PERSON, "7")),
                ("swapOwner(address,address,address)", (OTHER, PERSON, INNER),
                 ("Swap owner", OTHER, PERSON, INNER)),
                ("changeThreshold(uint256)", (7,), ("threshold", "7")),
                ("enableModule(address)", (PERSON,), ("Enable module", PERSON, "can spend everything")),
                ("disableModule(address,address)", (OTHER, PERSON), ("Disable module", OTHER, PERSON)),
                ("setGuard(address)", (PERSON,), ("Set guard", PERSON)),
                ("setModuleGuard(address)", (PERSON,), ("Set module guard", PERSON)),
                ("setFallbackHandler(address)", (PERSON,), ("Set fallback handler", PERSON)),
                ("approveHash(bytes32)", (MAX,), ("Approve hash", "0x" + "ff" * 32))):
            with self.subTest(method=fn):
                pages = self._review(document(call(fn, *args), SAFE), 12, *words)
                self.assertEqual(len(pages), 3)
                self.assertTrue(pages[1][1].endswith("\nSafe " + SAFE))
                # Zodiac modules have these three too, and any Safe can take
                # a hash. To another address the rest is some unknown call.
                elsewhere = {"enableModule": "Contract ", "disableModule": "Contract ",
                             "setGuard": "Contract ", "approveHash": "Safe "}.get(fn.split("(")[0])
                if elsewhere:
                    pages = self._review(document(call(fn, *args), INNER), 12, *words)
                    self.assertEqual(len(pages), 3)
                    self.assertTrue(pages[1][1].endswith("\n" + elsewhere + INNER))
                else:
                    pages = self._unknown(document(call(fn, *args), INNER), call(fn, *args), INNER)
                    self.assertNotIn(words[0], str(pages))

    def test_multisend_and_call_only(self):
        data = batch((0, USDC, 0, TRANSFER), (0, OTHER, 123, b""),
                     (0, SAFE, 0, call("setGuard(address)", INNER)))
        for to in (ONLY, MULTI):
            self._identity()
            pages = self._review(document(data, to, operation=1), 15,
                                 PERSON, OTHER, "123 Wei", INNER, "Set guard", actions=3)
            self.assertEqual(len(pages), 5)
            self.assertIn("1.5 USDC", pages[1][1])

    def test_exec_batch_and_nested_batch(self):
        inside = batch((0, USDC, 0, TRANSFER), (0, OTHER, 13, b""))
        data = execute(MULTI, inside, 1, signatures=bytes(range(65)))
        pages = self._review(document(data, INNER), 18, PERSON, OTHER, "13 Wei", actions=2)
        for title, body in pages:
            if title.startswith("Action "):
                self.assertIn(INNER, body)
        doc = nested_document()
        self.assertGreater(len(bytes.fromhex(doc["message"]["data"][2:])), 1024)
        self._identity()
        pages = self._review(doc, 25, "1.5 USDC", "1 USDC", "31 Wei", "13 Wei", PERSON,
                             "can spend everything", OTHER, actions=5)
        self.assertEqual(len(pages), 7)
        for i in (2, 3, 4):
            self.assertIn("Through " + INNER, pages[i][1])
        for i in (1, 5):
            self.assertNotIn(INNER, pages[i][1])

    def test_module_and_roles_exec(self):
        for suffix in ("", "ReturnData"):
            for role in (None, "uint16", "bytes32"):
                method = "execTransactionWithRole" if role else "execTransactionFromModule"
                signature = method + suffix + "(address,uint256,bytes,uint8" + (
                    "," + role + ",bool)" if role else ")")
                extra = (17, 1) if role else ()
                data = call(signature, USDC, 9, 192 if role else 128, 0, *extra) + tail(TRANSFER)
                self._identity()
                self._review(document(data, INNER), 16, "Through " + INNER, PERSON, "1.5 USDC", "9 Wei")

    def test_new_zodiac_module(self):
        factory = "0x000000000000aDdB49795b0f9bA5BC298cDda236"
        setup = call("setUp(bytes)", 32, 96, SAFE, SAFE, SAFE)
        data = call("deployModule(address,bytes,uint256)", OTHER, 96, 77) + tail(setup)
        self.assertEqual(len(data), 324)
        pages = self._review(document(data, factory), 12, "Create a module (not enabled yet)",
                             "Template " + OTHER, "Owner " + SAFE, "Acts for " + SAFE,
                             "Factory " + factory, "0x" + word(77).hex())
        self.assertNotIn("Calls through", str(pages))
        other = call("setUp(bytes)", 32, 96, SAFE, SAFE, PERSON)
        self._review(document(data[:132] + tail(other)[32:], factory), 12,
                     "Calls through " + PERSON)
        for i in (4, 36, 68 + 32, 132, 136, 168, 200, 232, 264, 323):
            with self.subTest(changed=i):
                bad = data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]
                self._unknown(document(bad, factory), bad, factory)
        for bad, to in ((data, OTHER), (data + bytes(32), factory), (data[:-1], factory)):
            self._unknown(document(bad, to), bad, to)
        self._unknown(document(data, factory, operation=1), data, factory)

    def _unknown(self, doc, data, target, actor=SAFE, budget=13):
        pages = self._review(doc, budget, "NOT VERIFIED. KeepKey cannot read this action. It can take the Safe's funds.", target, _keccak(data).hex(),
                             "0x" + data[:4].hex(), "%d bytes" % len(data), actor)
        action = next(i for i, (t, _) in enumerate(pages) if t.startswith("Action "))
        self.assertTrue(pages[action][1].startswith(
            "NOT VERIFIED. KeepKey cannot read this action. It can take the Safe's funds.\nContract "))
        # The first screen already names the Safe this request is for.
        (self.assertNotIn if actor == SAFE else self.assertIn)("Through " + actor, pages[action][1])
        self.assertIn("0x" + _keccak(data).hex(), pages[action + 1][1])
        return pages

    def test_unknown_and_chunked_data(self):
        for n in (1, 3, 4, 1024, 1025, 4097):
            data = (bytes(range(256)) * 17)[:n]
            pages = self._unknown(document(data, OTHER, value=37), data, OTHER)
            self.assertIn("37 Wei", pages[1][1])
            self.assertEqual(len(pages), 4)

    def test_unpinned_delegatecall_at_each_level(self):
        for data in (TRANSFER, batch((0, USDC, 0, TRANSFER))):
            for doc, actor in ((document(data, OTHER, operation=1), SAFE),
                               (document(batch((1, OTHER, 0, data)), MULTI, operation=1), SAFE),
                               (document(execute(OTHER, data, 1), INNER), INNER)):
                pages = self._unknown(doc, data, OTHER, actor, 16)
                self.assertEqual(pages[1][0], "Delegatecall")
                self.assertIn(OTHER, pages[1][1])
                self.assertIn("your Safe's full authority. Not checked.", pages[1][1])
                self.assertEqual(len(pages), 5)

    def test_malformed_becomes_one_unknown(self):
        dirty = bytearray(TRANSFER)
        dirty[4] = 1
        for data in (bytes(dirty), TRANSFER + b"\x00", call("approve(address,uint256)", PERSON, MAX)[:-1],
                     execute(USDC, TRANSFER)[:-1] + b"\x01", execute(USDC, TRANSFER) + bytes(32)):
            self._unknown(document(data, OTHER), data, OTHER)
        many = batch(*[(0, USDC, 0, TRANSFER)] * 12)
        bad = many[:-1] + b"\x80"
        self._identity()
        pages = self._unknown(document(bad, MULTI, operation=1), bad, MULTI, budget=16)
        self.assertNotIn("1.5 USDC", str(pages))

    def test_refund_and_inner_refund(self):
        for doc in (document(gasPrice=34, refundReceiver=OTHER),
                    document(execute(USDC, TRANSFER, gas=34), INNER)):
            self._review(doc, 19, "safeTxGas", "baseGas", "gasPrice", "34", "gasToken",
                         ZERO, "refundReceiver", OTHER, "Safe pays a refund", PERSON)
        pages = self._review(document(safeTxGas=45), 17, "45", "gasPrice", ZERO, PERSON)
        self.assertNotIn("pays a refund", str(pages))

    def test_unknown_chain_and_chainless_safe(self):
        for chain in (None, 7654321):
            pages = self._review(document(chain=chain), 10, PERSON, USDC, "unknown token",
                                 "1500000 base units")
            self.assertNotIn("USDC", str(pages))
            self.assertNotIn("ETH", str(pages))
            self.assertEqual(len([t for t, _ in pages if t.startswith("Action ")]), 1)
            if chain is None:
                self.assertIn("not tied to a network", str(pages))
            self._review(document(b"", PERSON, chain, value=10**18), 10, PERSON,
                         "1000000000000000000 Wei")

    def test_replay_must_match(self):
        for field in ("data", "operation", "to", "value", "nonce", "gasPrice", "chunk"):
            def change(d, walk, path):
                if walk == 2:
                    m = d["message"]
                    if field in ("data", "chunk"):
                        m["data"] = m["data"][:-2] + "01"
                    elif field == "to":
                        m["to"] = OTHER
                    else:
                        m[field] = int(m[field]) + 1
            doc = document(bytes(1300)) if field == "chunk" else document()
            result, walks = self._run_safe(doc, typed_altered=change)
            self.assertEqual(walks, 2)
            self.assertIsInstance(result, proto.Failure)
            self.assertEqual(result.code, types.Failure_SyntaxError)
            self.assertNotIn("Sign Typed Data", str(self.screens))
            self.assertLessEqual(len(self.screens), 15)

    def test_cancel_each_page(self):
        doc = document()
        self._review(doc, 8, PERSON)
        for page in range(1, len(self.screens) + 1):
            result, _ = self._run_safe(doc, cancel_button=page)
            self.assertIsInstance(result, proto.Failure)
            self.assertEqual(result.code, types.Failure_ActionCancelled)
            self.assertEqual(len(self.screens), page)

    def test_near_miss_keeps_each_original_page(self):
        for extra in (True, False):
            doc = document(bytes.fromhex("12345678"))
            if extra:
                doc["types"]["SafeTx"].append(dict(name="extra", type="uint8"))
                doc["message"]["extra"] = 3
            else:
                doc["primaryType"] = "SafeTxn"
                doc["types"]["SafeTxn"] = doc["types"].pop("SafeTx")
            self._signed(doc, 19 if extra else 18, walks=1)
            expected = [(1, "EIP-712 Domain", "chainId\nuint256: 8453"),
                        (1, "EIP-712 Domain 1/2", "verifyingContract\naddress: "),
                        (1, "EIP-712 Domain 2/2", SAFE)]
            for f in doc["types"][doc["primaryType"]]:
                name, kind = f["name"], f["type"]
                value = doc["message"][name]
                prefix = name + "\n" + kind + ": "
                if kind == "address":
                    expected += [(1, "EIP-712 Message 1/2", prefix),
                                 (1, "EIP-712 Message 2/2", value)]
                else:
                    expected.append((1, "EIP-712 Message", prefix + str(value)))
            expected += [(8, "Sign Typed Data 1/2", "Sign " + doc["primaryType"] + "\nfrom "),
                         (1, "Sign Typed Data 2/2", SIGNER + "?")]
            self.assertEqual(self.confirmations.raw, expected)


def safe_message(data, chain=8453):
    doc = document(chain=chain)
    del doc["types"]["SafeTx"]
    doc["primaryType"] = "SafeMessage"
    doc["types"]["SafeMessage"] = [dict(name="message", type="bytes")]
    doc["message"] = {"message": "0x" + data.hex()}
    return doc


class TestSafeMessage(SafeHarness, common.KeepKeyTest):
    def test_typed_message(self):
        for chain in (8453, None):
            for data in (b"Sign in for voting", b"M" * 32, b"", bytes(range(32)),
                         b"\0\xff", b"X" * 1024 + b"\0tail", bytes(4109)):
                with self.subTest(chain=chain, length=len(data)):
                    pages = self._signed(safe_message(data, chain), 10)
                    text = bool(data) and all(32 <= b < 127 for b in data)
                    self._titles("Safe message", "Message" if text else "Message hash",
                                 "Sign Typed Data")
                    self.assertEqual(pages[0][1], "Message for the whole Safe " + SAFE +
                                     ("\non Base" if chain else
                                      "\nSignature is not tied to a network."))
                    if text:
                        self.assertEqual(pages[1][1], data.decode())
                    elif len(data) == 32:
                        self.assertEqual(pages[1][1], "a 32-byte hash. You cannot see here "
                                         "what it approves\n0x" + data.hex())
                    else:
                        self.assertEqual(pages[1][1], "%d bytes\nKeccak256\n0x%s" %
                                         (len(data), _keccak(data).hex()))

    def test_typed_long_text(self):
        data = b"a" * 1024 + b"Last words"
        pages = self._signed(safe_message(data), 40)
        self._titles("Safe message", "Message", "Message", "Sign Typed Data")
        self.assertEqual("".join(body for _, body in pages[1:-1]), data.decode())

        def change(doc, walk, path):
            if walk == 2:
                doc["message"]["message"] = "0x" + (data[:-1] + b"!").hex()
        r, _ = self._run_safe(safe_message(data), typed_altered=change)
        self.assertIsInstance(r, proto.Failure)
        self.assertEqual(r.code, types.Failure_SyntaxError)
        self.assertNotIn("Sign Typed Data", str(self.screens))

    def test_exact_message_type_and_domain_only(self):
        for change in ("field", "domain", "width", "chain"):
            doc = safe_message(b"0" * 32)
            if change == "field":
                doc["types"]["SafeMessage"][0]["name"] = "msg"
                doc["message"]["msg"] = doc["message"].pop("message")
            elif change == "width":
                doc["types"]["SafeMessage"][0]["type"] = "bytes32"
            elif change == "domain":
                doc["types"]["EIP712Domain"].append(dict(name="name", type="string"))
                doc["domain"]["name"] = "X"
            else:
                doc["domain"]["chainId"] = 2**64 + 1
            pages = self._signed(doc, 17, walks=1)
            self._titles(*(["EIP-712 Domain"] * len(doc["domain"]) +
                           ["EIP-712 Message", "Sign Typed Data"]))
            self.assertIn(str(doc["domain"]["chainId"]), pages[0][1])
            self.assertIn(SAFE, pages[1][1])
            self.assertIn("0x" + "30" * 32, pages[-2][1])

    def test_personal_hash_warns_only_for_32_binary_bytes(self):
        for data in (bytes(range(32)), b"X" * 32, bytes(31), bytes(33)):
            start = eth.EthereumSignMessage(address_n=PATH, message=data)
            r, _, _, _ = self._walk(start)
            self.assertIsInstance(r, eth.EthereumMessageSignature)
            digest = _keccak(b"\x19Ethereum Signed Message:\n%d" % len(data) + data)
            self.assertEqual(r.signature, self._signature(digest))
            self.assertEqual(r.address, word(SIGNER)[12:])
            text = data.startswith(b"X")
            pages = self._titles("Sign Ethereum Message" if text else "Sign Binary Message",
                                 "Sign Message From")
            expected = data.decode() if text else "0x" + data.hex()
            if len(data) == 32 and not text:
                expected += "\nIt can approve a payment from a Safe."
            self.assertEqual(pages[0][1].rstrip("\n"), expected)



def long_exec():
    nested = batch((0, PERSON, 17, b""), (0, USDC, 0, TRANSFER))
    data = batch((0, PERSON, 13, b""), (0, INNER, 0, execute(ONLY, nested, 1)))
    return execute(MULTI, data, 1, signatures=bytes(range(130)))


class TestSafeExecution(SafeHarness, common.KeepKeyTest):
    def _exec_intro(self, target=SAFE, chain=1):
        title, body = self._first_pages()[0]
        self.assertEqual(title, "Safe execution")
        self.assertIn("Through " + target, body)
        self.assertIn("on " + {1: "Ethereum", 8453: "Base"}[chain], body)
        self.assertIn("This wallet executes it and pays the gas.", body)

    def test_exec_and_signatures(self):
        for size, label in ((0, "Signatures attached: 0"), (65, "Signatures attached: 1"),
                            (130, "Signatures attached: 2"), (67, "67 signature bytes")):
            with self.subTest(length=size):
                data = execute(USDC, TRANSFER, gas=9, value=17, signatures=bytes(range(size)))
                self._identity()
                pages = self._transaction(data, chain=8453, value=23, dynamic=size == 130)
                self._titles("Safe execution", "Gas and refund", "Action 1 of 1",
                             "Exec signatures", "Tx on Base")
                self._exec_intro(chain=8453)
                self.assertIn("23 Wei", pages[0][1])
                self.assertIn("Safe pays a refund", pages[1][1])
                for text in ("1.5 USDC", PERSON, "17 Wei"):
                    self.assertIn(text, pages[2][1])
                self.assertEqual(pages[3][1], label)
                self.assertNotIn("Keccak", str(pages))

    def test_all_exec_modules_and_delay(self):
        for suffix in ("", "ReturnData"):
            for role in (None, "uint16", "bytes32", "delay"):
                if role == "delay" and suffix:
                    continue
                fn = ("executeNextTx" if role == "delay" else
                      "execTransactionWithRole" if role else "execTransactionFromModule")
                has_role = role in ("uint16", "bytes32")
                signature = fn + suffix + "(address,uint256,bytes,uint8" + (
                    "," + role + ",bool)" if has_role else ")")
                with self.subTest(method=signature):
                    args = (17, 1) if has_role else ()
                    data = call(signature, OTHER, 81, 192 if has_role else 128, 0, *args) + tail(b"")
                    pages = self._transaction(data, INNER, first=4, chunk_size=7)
                    self._titles("Safe execution", "Action 1", "Transaction")
                    self._exec_intro(INNER)
                    if has_role:
                        self.assertIn("0x" + word(17).hex(), pages[0][1])
                        self.assertIn("Revert on failure yes", pages[0][1])
                    for text in ("81 Wei", OTHER):
                        self.assertIn(text, pages[1][1])

    def test_single_pass_long_exec(self):
        data = long_exec()
        self.assertGreater(len(data), 1024)
        for first, step in ((1024, None), (7, 71), (132, 1024)):
            with self.subTest(first=first):
                pages = self._transaction(data, first=first, chunk_size=step)
                self._titles("Safe execution", "Action 1", "Action 2", "Action 3",
                             "Exec signatures", "Exec signatures", "Transaction")
                self._exec_intro()
                self.assertIn("13 Wei", pages[1][1])
                self.assertIn("17 Wei", pages[2][1])
                self.assertIn("Through " + INNER, pages[3][1])
                self.assertIn(PERSON, pages[3][1])
                self.assertEqual(pages[5][1], "Signatures attached: 2")

    def test_bad_final_signature_extent_or_padding(self):
        valid = long_exec()
        for data in (valid[:-1] + b"\x01", valid + bytes(32), valid[:-33]):
            with self.subTest(size=len(data)):
                pages = self._transaction(data)
                self.assertEqual([t for t, _ in pages[:5]], [
                    "Safe execution", "Action 1", "Action 2",
                    "Action 3", "Exec signatures"])
                if len(data) == len(valid):
                    self.assertEqual(pages[5], ("Exec signatures", "Signatures attached: 2"))
                self.assertEqual(len(pages), 9 + int(len(data) == len(valid)))
                self.assertEqual([t for t, _ in pages[-4:]],
                                 ["Malformed request", "Unknown action", "Data hash", "Transaction"])
                self.assertEqual(pages[-4][1], "This request is not well formed. Treat it as unknown.")
                self.assertTrue(pages[-3][1].startswith(
                    "NOT VERIFIED. KeepKey cannot read this action. It can take the Safe's funds."))
                for text in (SAFE, "0x6a761202", "%d bytes" % len(data)):
                    self.assertIn(text, pages[-3][1])
                self.assertIn("0x" + _keccak(data).hex(), pages[-2][1])

    def test_bad_exec_and_delegatecall(self):
        good = execute(USDC, TRANSFER)
        for at in (4, 68, 99, 228, 260, 323, 354, 424):
            with self.subTest(index=at):
                data = good[:at] + bytes([good[at] ^ 1]) + good[at+1:]
                pages = self._transaction(data)
                self._titles("Unknown action", "Data hash", "Transaction")
                self.assertEqual(pages[0][1],
                                 "NOT VERIFIED. KeepKey cannot read this action. It can take the Safe's funds."
                                 f"\nContract {SAFE}\nSelector 0x6a761202  {len(data)} bytes"
                                 "\nOperation 0\nValue 0 Wei")
                self.assertIn(_keccak(data).hex(), pages[1][1])
        # A 69th zero byte belongs to the leaf, leaving the wrapper canonical.
        extended = TRANSFER + b"\x00"
        pages = self._transaction(execute(USDC, extended))
        self._titles("Safe execution", "Action 1 of 1", "Data hash", "Exec signatures",
                     "Transaction")
        self.assertIn(_keccak(extended).hex(), pages[2][1])
        for op in (1, 2, 1 << 255):
            data = good[:100] + word(op) + good[132:]
            pages = self._transaction(data)
            if op == 1:
                self._titles("Safe execution", "Delegatecall", "Action 1 of 1", "Data hash",
                             "Exec signatures", "Transaction")
                self.assertIn(_keccak(TRANSFER).hex(), pages[3][1])
            else:
                self._titles("Delegatecall", "Unknown action", "Data hash", "Transaction")
                self.assertIn(_keccak(data).hex(), pages[2][1])
            warning = next(b for t, b in pages if t == "Delegatecall")
            self.assertIn(USDC, warning)
            self.assertIn("full authority", warning)

    def test_direct_multisend_is_an_ordinary_wallet_call(self):
        data = batch((0, USDC, 0, TRANSFER))
        pages = self._transaction(data, ONLY)
        self._titles("Send", "NOT VERIFIED", "Unverified Call", "Unverified Call",
                     "Transaction", "Ethereum Data Hash")
        self.assertIn(ONLY, pages[2][1])
        self.assertEqual(pages[-1][1], _keccak(data).hex().upper())

    def test_cancel_every_page_then_sign_a_payment(self):
        long = long_exec()
        typed = nested_document()
        for request in (lambda **kw: self._transaction(long, **kw),
                        lambda **kw: self._run_safe(typed, **kw)):
            request()
            pages = len(self.screens)
            self.assertGreater(pages, 10)
            for index in range(1, pages + 1):
                with self.subTest(total=pages, index=index):
                    result = request(cancel_button=index)
                    if result:
                        self.assertIsInstance(result[0], proto.Failure)
                        self.assertEqual(result[0].code, types.Failure_ActionCancelled)
                    self.assertEqual(len(self.screens), index)
                    self._transaction(b"", PERSON, value=19)
                    self._titles("Send", "Transaction")

    def test_approve_safe_hash(self):
        data = call("approveHash(bytes32)", MAX - 712)
        for first in (4, 1024):
            pages = self._transaction(data, OTHER, first=first)
            self._titles("Approve Safe hash", "Transaction")
            for text in (OTHER, "Approve a Safe request by its hash", "0x" + data[4:].hex(),
                         "You cannot see here what the request does."):
                self.assertIn(text, pages[0][1])
        for bad in (data[:-1], data + b"\x00"):
            pages = self._transaction(bad)
            self._titles("Unknown action", "Data hash", "Transaction")
            self.assertIn(_keccak(bad).hex(), pages[1][1])


SINGLETON = checksum("0x41675c099f32341bf84bfc5382af534df5c7461a")
L2 = checksum("0x29fcb43b46531bca003ddc8fcb67ffe91900c762")
HANDLER = checksum("0xfd0732dc9e303f09fcef3a7388ad10a83459ec99")
SETUP = checksum("0xbd89a1ce4dde368ffab0ec35506eece0b1ffdc54")
OWNERS = (PERSON, OTHER, INNER)


def create_safe(chain_specific=False, singleton=SINGLETON, owners=OWNERS, threshold=2,
                module=ZERO, data=b"", handler=HANDLER, payment=0, token=ZERO):
    setup = call("setup(address[],uint256,address,bytes,address,address,uint256,address)",
                 256, threshold, module, 288 + 32 * len(owners), handler, token, payment, PERSON)
    setup += word(len(owners)) + b"".join(word(a) for a in owners) + tail(data)
    method = "createChainSpecificProxyWithNonce" if chain_specific else "createProxyWithNonce"
    return call(method + "(address,bytes,uint256)", singleton, 96, 887) + tail(setup)


class TestSafeCreation(SafeHarness, common.KeepKeyTest):
    def test_factory_and_setup(self):
        for specific, singleton in ((False, SINGLETON), (True, L2), (True, OTHER)):
            with self.subTest(factory=specific, singleton=singleton):
                pages = self._transaction(create_safe(specific, singleton))
                self._titles("Create Safe", "Safe owner", "Safe owner", "Safe owner",
                             "Safe setup", "Transaction")
                for text in (SAFE, "Safe version contract", singleton, "2 of 3", "887"):
                    self.assertIn(text, pages[0][1])
                self.assertEqual("Chain-specific" in pages[0][1], specific)
                self.assertEqual("unknown Safe contract" in pages[0][1], singleton == OTHER)
                for i, address in enumerate(OWNERS, 1):
                    self.assertEqual(pages[i][1], "Owner %d of 3\n%s" % (i, address))
                self.assertIn("Compatibility fallback handler", pages[4][1])
                self.assertIn(HANDLER, pages[4][1])
                self.assertNotIn("Payment", str(pages))
                self.assertNotIn("Delegatecall", str(pages))

    def test_setup_module_and_payment(self):
        good = call("setupToL2(address)", L2)
        for module, data, token in ((SETUP, good, ZERO), (INNER, good, USDC),
                                    (SETUP, call("setupToL2(address)", OTHER), ZERO),
                                    (SETUP, good + bytes(32), ZERO), (OTHER, b"", USDC),
                                    (INNER, bytes(range(256)) * 16 + b"!", ZERO)):
            with self.subTest(module=module, n=len(data), token=token):
                raw = create_safe(module=module, data=data, handler=OTHER, token=token, payment=75)
                pages = self._transaction(raw, first=4, chunk_size=73)
                expected = ["Create Safe"] + ["Safe owner"] * 3
                if module == SETUP and data == good:
                    self.assertIn("Switch to Safe L2", pages[-2][1])
                    self.assertIn(L2, pages[-2][1])
                else:
                    expected.append("Delegatecall")
                    self.assertIn("full authority", pages[-3][1])
                    self.assertIn(module, pages[-3][1])
                    self.assertIn(_keccak(data).hex(), pages[-2][1])
                    self.assertIn("%d bytes" % len(data), pages[-2][1])
                self._titles(*expected, "Safe setup", "Transaction")
                for text in (module, "Fallback handler " + OTHER, "Payment", PERSON):
                    self.assertIn(text, pages[-2][1])
                if token == ZERO:
                    self.assertIn("75 Wei", pages[-2][1])
                else:
                    self.assertIn("75 base units", pages[-2][1])
                    self.assertIn(USDC, pages[-2][1])

    def test_many_owners_and_late_malformed_setup(self):
        owners = [checksum("0x" + ("%02x" % (i + 40)) * 20) for i in range(35)]
        data = create_safe(owners=owners, threshold=33)
        pages = self._transaction(data)
        self._titles("Create Safe", *(["Safe owner"] * 35), "Safe setup", "Transaction")
        self.assertIn("33 of 35", pages[0][1])
        for i, owner in enumerate(owners, 1):
            self.assertEqual(pages[i][1], "Owner %d of 35\n%s" % (i, owner))
        broken = data[:-1] + b"\x01"
        pages = self._transaction(broken)
        self._titles("Create Safe", *(["Safe owner"] * 35), "Safe setup",
                     "Malformed request", "Unknown action", "Data hash", "Transaction")
        self.assertIn(_keccak(broken).hex(), pages[-2][1])

    def test_invalid_creation_is_one_unknown_call(self):
        data = create_safe(module=SETUP, data=call("setupToL2(address)", L2))
        cases = [create_safe(threshold=0), create_safe(threshold=4), data[:-1], data + b"\x00"]
        for at in (4, 67, 131, 132, 136, 167, 168, 200, 263, 264, 296, 360, 392, 423,
                   424, 456, 488, 520, 551, 588, len(data) - 1):
            cases.append(data[:at] + bytes([data[at] ^ 128]) + data[at + 1:])
        for index, raw in enumerate(cases):
            with self.subTest(case=index):
                pages = self._transaction(raw)
                self._titles("Unknown action", "Data hash", "Transaction")
                self.assertIn(_keccak(raw).hex(), pages[1][1])
                self.assertIn(SAFE, pages[0][1])

    def test_creation_in_safe_batch(self):
        data = batch((0, OTHER, 91, create_safe()), (0, PERSON, 80, b""))
        pages = self._signed(document(data, MULTI, operation=1), 26)
        self._titles("Safe transaction", "Action 1 of 2", "Safe owner", "Safe owner",
                     "Safe owner", "Safe setup", "Action 2 of 2", "Sign Typed Data")
        for text in (OTHER, "Create Safe", "91 Wei", "2 of 3"):
            self.assertIn(text, pages[1][1])
        self.assertIn("80 Wei", pages[-2][1])


# The v2 ABI, including all tuple components. Keep selectors out of the fixtures.
ROLES_ABI = {
    "assignRoles": "address,bytes32[],bool[]",
    "scopeTarget": "bytes32,address",
    "allowTarget": "bytes32,address,uint8",
    "revokeTarget": "bytes32,address",
    "allowFunction": "bytes32,address,bytes4,uint8",
    "revokeFunction": "bytes32,address,bytes4",
    "scopeFunction": "bytes32,address,bytes4,(uint8,uint8,uint8,bytes)[],uint8",
    "setTransactionUnwrapper": "address,bytes4,address",
    "setDefaultRole": "address,bytes32",
    "setAllowance": "bytes32,uint128,uint128,uint128,uint64,uint64",
}
ROLE = int.from_bytes(b"Operators".ljust(32, b"\x00"), "big")
ROLE_HEX = "0x" + word(ROLE).hex()
FN = int.from_bytes(_keccak(b"synthetic(bytes)")[:4].ljust(32, b"\x00"), "big")
FN_HEX = "0x" + word(FN)[:4].hex()
RULE = {0: "Pass", 1: "And", 2: "Or", 3: "Nor", 5: "Matches", 6: "any item",
        7: "every item", 8: "subset", 15: "is the Safe", 16: "equals",
        17: "greater than", 18: "less than", 19: "signed greater than",
        20: "signed less than", 21: "bitmask", 22: "custom", 28: "within allowance",
        29: "ETH within allowance", 30: "call within allowance"}


def roles(method, *args):
    return call(method + "(" + ROLES_ABI[method] + ")", *args)


def assignments(keys, flags):
    return (roles("assignRoles", PERSON, 96, 128 + 32 * len(keys)) + word(len(keys))
            + b"".join(word(k) for k in keys) + word(len(flags))
            + b"".join(word(v) for v in flags))


def scope(nodes, options=0):
    # Offsets of tuple[] elements are relative to the end of the array length.
    base = roles("scopeFunction", ROLE, OTHER, FN, 160, options) + word(len(nodes))
    offsets = b""
    body = b""
    for parent, kind, op, value in nodes:
        offsets += word(len(nodes) * 32 + len(body))
        body += word(parent) + word(kind) + word(op) + word(128) + tail(value)
    return base + offsets + body


def synthetic_rules():
    # Eight scopes. Only topology and operator shapes, with invented values.
    root = (0, 5, 5, b"")
    any_of = (0, 0, 2, b"")
    accept = (0, 1, 0, b"")

    def addresses(parent, n):
        return [(parent, 1, 16, word(0x1234000000000000000000000000000000000000 + i))
                for i in range(1, n + 1)]

    yield [root, any_of, accept] + addresses(1, 2)
    for address in (PERSON, OTHER, INNER, SAFE):
        yield [root, (0, 1, 16, word(address)), accept]
    yield [root, any_of, accept] + addresses(1, 3)
    for wide in (True, False):
        a = [root, accept, accept, (0, 4, 7, b""),
             any_of if wide else (0, 1, 16, word(OTHER)), accept, (3, 3, 5, b"")]
        if wide:
            a += addresses(4, 2) + [(4, 1, 15, b"")]
        p = len(a)
        a += [(6, 0, 2, b""), (6, 0, 2, b""), (6, 1, 0, b""), (6, 1, 16, word(PERSON))]
        yield a + addresses(p, 3) + addresses(p + 1, 5)


class TestSafeRoles(SafeHarness, common.KeepKeyTest):
    def _role(self, data, *parts, key=True, target=True):
        pages = self._signed(document(data, INNER), 50)
        self._titles("Safe transaction", "Action 1 of 1", "Sign Typed Data")
        body = pages[1][1]
        self.assertIn("Module " + INNER, body)
        if key:
            self.assertIn(ROLE_HEX, body)
            self.assertIn("Operators", body)
        if target:
            self.assertIn(OTHER, body)
        for part in parts:
            self.assertIn(part, body)
        return body

    def test_role_settings(self):
        mixed = int.from_bytes(b"Fake\x00more".ljust(32, b"\x00"), "big")
        body = self._role(assignments([ROLE, MAX, mixed], [1, 0, 1]), PERSON, "Add ", "Remove ",
                          "0x" + word(MAX).hex(), "0x" + word(mixed).hex(), target=False)
        self.assertNotIn("Fake", body)
        self.assertEqual([s.split()[0] for s in body.splitlines() if "0x" + "00" not in s
                          and s.startswith(("Add ", "Remove "))], ["Add", "Remove", "Add"])
        self._role(roles("scopeTarget", ROLE, OTHER), "Allow only listed functions on")
        self._role(roles("revokeTarget", ROLE, OTHER), "Revoke target")
        self._role(roles("revokeFunction", ROLE, OTHER, FN), "Revoke function", FN_HEX)
        self._role(roles("setTransactionUnwrapper", OTHER, FN, PERSON),
                   "Transaction unwrapper", PERSON, FN_HEX, key=False)
        self._role(roles("setDefaultRole", PERSON, ROLE), "Default role", PERSON, target=False)
        self._role(roles("setAllowance", ROLE, 812, 1234, 200, 86400, 1711000000),
                   "Set allowance", "Balance 812", "Max refill 1234", "Refill 200",
                   "Period 86400", "Timestamp 1711000000", target=False)
        for i, text in enumerate(("none", "send ETH", "delegatecall", "both")):
            for method, args in (("allowTarget", ()), ("allowFunction", (FN,))):
                with self.subTest(method=method, options=i):
                    data = roles(method, ROLE, OTHER, *args, i)
                    body = self._role(data, "Options " + text,
                                      "Allow function" if args else "Allow EVERYTHING on")
                    if args:
                        self.assertIn(FN_HEX, body)
                    self.assertEqual("full authority" in body, bool(i & 2))

    def _hidden(self, raw, n):
        body = self._role(raw, FN_HEX, "%d conditions, not shown" % n, "0x" + _keccak(raw).hex())
        self.assertNotIn("Matches", body)

    def test_every_synthetic_tree(self):
        cases = list(synthetic_rules())
        self.assertEqual([len(row) for row in cases], [5, 3, 3, 3, 3, 6, 22, 19])
        for i, nodes in enumerate(cases):
            with self.subTest(case=i):
                data = scope(nodes)
                body = self._role(data, FN_HEX, "Limit function", "Options none",
                                  "%d conditions" % len(nodes))
                self.assertNotIn("not shown", body)
                lines = body.splitlines()[-len(nodes):]
                for j, ((parent, kind, op, value), line) in enumerate(zip(nodes, lines)):
                    self.assertEqual(line, line.lstrip())
                    self.assertIn(RULE[op], line)
                    if j:
                        self.assertIn("%d(%d)" % (j + 1, parent + 1), line)
                    if value:
                        self.assertIn(checksum("0x" + value[12:].hex()), line)

    def test_operators_and_comparisons(self):
        for op in list(RULE) + [4, 27, 255]:
            with self.subTest(operator=op):
                val = word(MAX - 1923) if op >= 16 else b""
                data = scope([(0, 5, 5, b""), (0, 1, op, val)], 3)
                body = self._role(data, FN_HEX, "Options both", "full authority",
                                  RULE.get(op, "operator %d" % op))
                if val:
                    self.assertIn(str(MAX - 1923), body)
        for value in (b"\x01", word(PERSON), bytes(range(95))):
            data = scope([(0, 5, 5, b""), (0, 2, 16, value)])
            self._role(data, "0x" + value.hex())

    def test_conditions_malformed_or_too_large(self):
        nodes = [(0, 5, 5, b""), (0, 2, 16, b"\x12\x34")]
        valid = scope(nodes)
        for i in (196, 227, 259, 260, 292, 324, 356, 387, 388, 420, 451, 452, 484, 516,
                  548, 579, len(valid) - 1):
            with self.subTest(index=i):
                self._hidden(valid[:i] + bytes([valid[i] ^ 0x80]) + valid[i+1:], 2)
        for bad in (valid + b"\x00", valid + bytes(32), valid[:-1],
                    scope([nodes[0], (1, 1, 16, b"")] )):
            self._hidden(bad, 2)
        self._hidden(scope([nodes[0]] + [(0, 1, 0, b"")] * 64), 65)
        self._hidden(scope([nodes[0], (0, 2, 16, bytes(8000))]), 2)
        self._hidden(scope([nodes[0]] + [(0, 1, 16, word(MAX))] * 16), 17)

    def test_malformed_settings(self):
        samples = [
            (assignments([ROLE], [1]), [4, 36, 67, 68, 99, 100, 164, 196, 227]),
            (roles("scopeTarget", ROLE, OTHER), [36]),
            (roles("revokeTarget", ROLE, OTHER), [36]),
            (roles("allowTarget", ROLE, OTHER, 3), [36, 68, 99]),
            (roles("allowFunction", ROLE, OTHER, FN, 2), [36, 72, 99, 100, 131]),
            (roles("revokeFunction", ROLE, OTHER, FN), [36, 72, 99]),
            (scope(next(synthetic_rules())), [36, 72, 99, 100, 131, 132, 163]),
            (roles("setTransactionUnwrapper", OTHER, FN, PERSON), [4, 40, 67, 68]),
            (roles("setDefaultRole", PERSON, ROLE), [4]),
            (roles("setAllowance", ROLE, 17, 19, 1, 1, 1), [36, 68, 100, 132, 164]),
        ]
        for raw, positions in samples:
            variants = [raw[:p] + bytes([raw[p] ^ 128]) + raw[p+1:] for p in positions]
            if raw[:4] != roles("scopeFunction"):
                variants.extend([raw + b"\x00", raw[:-1]])
            for i, data in enumerate(variants):
                with self.subTest(method=raw[:4].hex(), case=i):
                    pages = self._signed(document(data, INNER), 16)
                    self._titles("Safe transaction", "Action 1 of 1", "Data hash", "Sign Typed Data")
                    self.assertIn("NOT VERIFIED. KeepKey cannot read this action. It can take the Safe's funds.", pages[1][1])
                    self.assertIn(_keccak(data).hex(), pages[2][1])

    def test_streamed_roles_in_exec(self):
        nodes = list(synthetic_rules())[-2]
        raw = execute(INNER, scope(nodes), signatures=bytes(65))
        pages = self._transaction(raw, first=4, chunk_size=137)
        self._titles("Safe execution", "Action 1", "Exec signatures", "Transaction")
        for part in ("22 conditions", INNER, FN_HEX, ROLE_HEX):
            self.assertIn(part, pages[1][1])
        self.assertNotIn("not shown", pages[1][1])
