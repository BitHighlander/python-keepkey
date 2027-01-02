"""Device review of SafeTx without a catalog. Only synthetic calls and public
contract addresses. Every success is checked against the independent encoder.
"""
import re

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


class TestSafeReview(Erc7730Harness, common.KeepKeyTest):
    def setUp(self):
        super().setUp()
        self.requires_fullFeature()
        self.requires_structured_eip712()
        self.setup_mnemonic_abandon()
        self.client.apply_policy("AdvancedMode", 0)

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
            self.assertIn(str(doc["domain"]["chainId"]), pages[0][1])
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

    def test_plain_base_usdc(self):
        pages = self._review(document(), 8, "ETH", "1.5 USDC", PERSON, USDC)
        self.assertEqual(len(pages), 3)

    def test_native_and_rejection(self):
        self._review(document(b"", PERSON, value=10**18), 7, "1 ETH", PERSON)
        self._review(document(b"", SAFE), 7, "Reject / cancel nonce 12")
        self._review(document(b"", SAFE, value=5), 8, "5 Wei", SAFE)

    def test_approve_and_allowances(self):
        for method in ("approve", "increaseApproval", "increaseAllowance", "decreaseAllowance"):
            for n in (1500000, 2**255 - 1, 2**255, MAX):
                with self.subTest(method=method, n=n):
                    data = call(method + "(address,uint256)", PERSON, n)
                    pages = self._review(document(data), 11, PERSON, USDC, method)
                    text = pages[1][1]
                    if n >= 2**255 and method != "decreaseAllowance":
                        self.assertIn("UNLIMITED", text)
                        self.assertIn("Allow %s to spend ALL the Safe's USDC" % PERSON, text)
                    else:
                        self.assertNotIn("UNLIMITED", text)
                        self.assertIn("1.5 USDC" if n == 1500000 else str(n // 10**6), text)
                    self.assertEqual(len(pages), 3)

    def test_token_and_nft_calls(self):
        for method in ("transferFrom", "safeTransferFrom"):
            data = call(method + "(address,address,uint256)", OTHER, PERSON, 1500000)
            self._review(document(data, value=17), 12, method, OTHER, PERSON, USDC,
                         "17 Wei", "1.5 USDC" if method == "transferFrom" else "1500000")
        for active in (0, 1):
            data = call("setApprovalForAll(address,bool)", PERSON, active)
            self._review(document(data, OTHER), 9, OTHER, PERSON, "setApprovalForAll",
                         "Authorize" if active else "Remove")
        for amount in (1500000, 2**160 - 1):
            data = call("approve(address,address,uint160,uint48)", USDC, PERSON, amount, 0)
            self._review(document(data, PERMIT2), 12, "Permit2", PERSON, USDC, PERMIT2,
                         "UNLIMITED" if amount > 1500000 else "1.5 USDC", "block")

    def test_weth_requires_identity(self):
        for name, data, value in (("deposit", call("deposit()"), 10**18),
                                  ("withdraw", call("withdraw(uint256)", 10**18), 0)):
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
                pages = self._review(document(call(fn, *args), INNER), 12, *words)
                self.assertEqual(len(pages), 3)
                self.assertIn(INNER, pages[1][1])

    def test_multisend_and_call_only(self):
        data = batch((0, USDC, 0, TRANSFER), (0, OTHER, 123, b""),
                     (0, SAFE, 0, call("setGuard(address)", INNER)))
        for to in (ONLY, MULTI):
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
        pages = self._review(doc, 25, "1.5 USDC", "1 USDC", "31 Wei", "13 Wei", PERSON,
                             "can spend everything", OTHER, actions=5)
        self.assertEqual(len(pages), 7)
        for i in (2, 3, 4):
            self.assertIn(INNER, pages[i][1])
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
                self._review(document(data, INNER), 16, INNER, PERSON, "1.5 USDC", "9 Wei")

    def _unknown(self, doc, data, target, actor=SAFE, budget=13):
        pages = self._review(doc, budget, "Unknown action", target, _keccak(data).hex(),
                             "0x" + data[:4].hex(), "%d bytes" % len(data), actor)
        action = next(i for i, (t, _) in enumerate(pages) if t.startswith("Action "))
        self.assertIn(actor, pages[action][1])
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
