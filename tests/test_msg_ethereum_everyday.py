"""Exact reviews, old-host flows and independent signatures for everyday EVM actions."""
import copy

import common
from keepkeylib import erc7730, erc7730_compiler
from test_msg_ethereum_erc7730_bridges import TEST_ROOT, certified_envelope
from test_msg_ethereum_erc7730_runtime import Erc7730Harness
from vectors.eip155_oracle import rlp
import test_msg_eip712_streaming as streaming
from keepkeylib import messages_ethereum_pb2 as eth
from keepkeylib import messages_pb2 as proto, types_pb2 as types
from test_msg_ethereum_safe_review import (
    SafeHarness, PATH, MAX, OTHER, PERSON, SIGNER, USDC as BASE_USDC, call, checksum, word,
    batch, document, execute, tail, SAFE, MULTI, INNER, PERMIT2,
)


USDC = checksum("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")
DAI = checksum("0x6b175474e89094c44da98b954eedeac495271d0f")
TIME = "2030-01-01 00:00:00 UTC"
LAST_SECOND = 253402300799
COW = checksum("0x9008d19f58aabd9ed0d60971565aa8510560ab41")


def permit(dai=False):
    docs = streaming.TestMsgEip712Streaming
    doc = copy.deepcopy(docs.DAI_PERMIT if dai else docs.USDC_PERMIT)
    doc["message"].update(spender=PERSON, nonce=17)
    if dai:
        doc["message"]["holder"] = SIGNER
    else:
        doc["message"].update(owner=SIGNER, value=5000000)
    return doc


class TestEveryday(SafeHarness, common.KeepKeyTest):
    def typed(self, doc, action, budget=12, walks=1):
        result, count = self._run_safe(doc)
        self.assertIsInstance(result, eth.EthereumTypedDataSignature, result)
        domain, message, digest = streaming.reference_eip712_hashes(doc)
        self.assertEqual((result.domain_separator_hash, result.message_hash),
                         (domain, message))
        self.assertEqual(result.signature, self._signature(digest))
        self.assertEqual(streaming.recover_signer(result.signature, digest), word(SIGNER)[12:])
        self.assertEqual(result.address, SIGNER)
        self.assertEqual(count, walks)
        pages = self._first_pages()
        self.assertLessEqual(len(self.screens), budget, self.screens)
        self.assertEqual(pages[-1], ("Sign Typed Data", "Sign %s\nfrom %s?" % (action, SIGNER)))
        self.assertNotIn("Verified", str(pages))
        return pages[:-1]

    def cancel_each(self, doc):
        count = len(self.screens)
        for page in range(1, count + 1):
            result, _ = self._run_safe(doc, cancel_button=page)
            self.assertIsInstance(result, proto.Failure, result)
            self.assertEqual(result.code, types.Failure_ActionCancelled)
            self.assertEqual(len(self.screens), page)
            self._transaction(b"", to=PERSON, value=1)

    def test_permit(self):
        doc = permit()
        self.assertEqual(self.typed(doc, "allowance", 8), [
            ("Allow spending", f"Allow {PERSON} to spend 5 USDC from this wallet\n"
                               f"Use signature by {TIME}"),
            ("Allowance details", f"Nonce 17\nToken {USDC}\non Ethereum\n"
                                  "App calls it USD Coin\nVersion 2"),
        ])
        self.cancel_each(doc)

    def test_permit_overrides_and_unknown(self):
        doc = permit()
        doc["domain"].update(name="FAKE\nUSDC", version="2 ", verifyingContract=OTHER)
        doc["message"].update(owner=OTHER, deadline=MAX)
        pages = self.typed(doc, "allowance")
        self.assertEqual(pages, [
            ("Allow spending", f"Allow {PERSON} to spend 5000000 base units from {OTHER}"
                               f"\nNOT this wallet\nUse signature by {MAX}\n(not a date)"),
            ("Allowance details", f"Nonce 17\nunknown token {OTHER}\non Ethereum\n"
                                  "App calls it FAKE\\x0aUSDC\nVersion 2\\x20"),
        ])
        doc = permit()
        doc["domain"].update(chainId=8453, verifyingContract=BASE_USDC, name="USDC")
        self._identity()
        p = self.typed(doc, "allowance", 8)
        self.assertIn("5 USDC from this wallet", p[0][1])
        self.assertEqual(p[1], ("Allowance details",
                                 f"Nonce 17\nToken {BASE_USDC}\non Base\nVersion 2"))
        p = self.typed(doc, "allowance", 8)
        self.assertIn("5000000 base units", p[0][1])
        self.assertIn(f"unknown token {BASE_USDC}\non Base\nApp calls it USDC", p[1][1])

    def test_permit_app_text_does_not_name_asset(self):
        doc = permit()
        doc["domain"].update(name="DAI", version=" 2\n")
        p = self.typed(doc, "allowance", 8)
        self.assertEqual(p[0], ("Allow spending",
                         f"Allow {PERSON} to spend 5 USDC from this wallet\nUse signature by {TIME}"))
        self.assertEqual(p[1], ("Allowance details", f"Nonce 17\nToken {USDC}\non Ethereum\n"
                                 "App calls it DAI\nVersion \\x202\\x0a"))
        self.cancel_each(doc)
        doc["domain"].update(name="USDC", version="1")
        self.assertEqual(self.typed(doc, "allowance", 8)[1], ("Allowance details",
                         f"Nonce 17\nToken {USDC}\non Ethereum\nVersion 1"))

    def test_permit_domain_extension(self):
        doc = permit()
        doc["types"]["EIP712Domain"] = doc["types"]["EIP712Domain"][2:] + [
            dict(name="extra", type="Extension")]
        doc["types"]["Extension"] = [dict(name="name", type="string")]
        doc["domain"].pop("name")
        doc["domain"].pop("version")
        doc["domain"]["extra"] = {"name": "separate binding"}
        pages = self.typed(doc, "allowance", 16)
        self.assertEqual([t for t, _ in pages], [
            "EIP-712 Domain", "EIP-712 Domain", "EIP-712 type", "EIP-712 Domain",
            "Allow spending", "Allowance details"])
        self.assertIn("extra.name\nstring: separate binding", pages[3][1])
        self.assertNotIn("App calls it", pages[-1][1])

    def test_permit_limits(self):
        doc = permit()
        for val in (0, 2**255 - 1, 2**255, MAX):
            doc["message"].update(value=val, deadline=0)
            title, text = self.typed(doc, "allowance", 8 if val in (0, MAX) else 12)[0]
            self.assertEqual(title, "UNLIMITED allowance" if val >= 2**255 else "Allow spending")
            self.assertIn("Use signature by 1970-01-01 00:00:00 UTC", text)
            if val >= 2**255:
                self.assertIn("UNLIMITED", text)
                self.assertIn("does not expire", text)
            if val != MAX:
                whole, fraction = divmod(val, 10**6)
                amount = f"{whole}.{fraction:06d}".rstrip("0").rstrip(".")
                self.assertIn(f"{amount} USDC", text)

    def test_dai(self):
        doc = permit(True)
        self.assertEqual(self.typed(doc, "allowance", 8), [
            ("UNLIMITED allowance", f"Allow {PERSON} to spend UNLIMITED DAI from this wallet\n"
                                    "No signature deadline\nAllowance does not expire"),
            ("Allowance details", f"Nonce 17\nToken {DAI}\non Ethereum\n"
                                  "App calls it Dai Stablecoin\nVersion 1"),
        ])
        doc["message"].update(allowed=False, expiry=1893456001)
        self.assertEqual(self.typed(doc, "allowance", 8)[0], (
            "Remove allowance", f"Stop {PERSON} spending DAI from this wallet\n"
                                "Use signature by 2030-01-01 00:00:01 UTC"))

    def test_permit_near_miss(self):
        for dai in (True, False):
            doc = permit(dai)
            doc["types"]["Permit"][2]["type"] = "uint248"
            pages = self.typed(doc, "Permit", 24)
            self.assertEqual([title for title, _ in pages],
                             ["EIP-712 Domain"] * 4 + ["EIP-712 Message"] * 4 +
                             ["UNLIMITED approval" if dai else "EIP-712 Message"])
            self.assertIn("version\nstring: 2" if not dai else "version\nstring: 1", pages[1][1])

    @staticmethod
    def authorization(primary):
        doc = permit()
        doc["primaryType"] = primary
        doc["types"].pop("Permit")
        cancel = primary == "CancelAuthorization"
        fields = ([("authorizer", "address")] if cancel else [
            ("from", "address"), ("to", "address"), ("value", "uint256"),
            ("validAfter", "uint256"), ("validBefore", "uint256")])
        doc["types"][primary] = [dict(name=n, type=t)
                                 for n, t in fields + [("nonce", "bytes32")]]
        doc["message"] = ({"authorizer": SIGNER} if cancel else
                          {"from": SIGNER, "to": PERSON, "value": 5000000,
                           "validAfter": 1, "validBefore": 1893456000})
        doc["message"]["nonce"] = "0x" + bytes(range(32)).hex()
        return doc

    def test_authorizations(self):
        for primary in ("TransferWithAuthorization", "ReceiveWithAuthorization",
                        "CancelAuthorization"):
            doc = self.authorization(primary)
            cancel = primary == "CancelAuthorization"
            notice = ("Only the recipient can use this signature" if primary.startswith("Receive")
                      else "Anyone holding this signature can send it")
            pages = self.typed(doc, "cancellation" if cancel else "payment", 11)
            intro = "Cancel payment authorization" if cancel else f"Pay 5 USDC to {PERSON}"
            dates = ("" if cancel else "Valid after 1970-01-01 00:00:01 UTC\n"
                                      f"Valid before {TIME}\n")
            self.assertEqual(pages, [
                ("Cancel payment" if cancel else "Payment",
                 f"{intro} from this wallet" + ("" if cancel else "\n" + notice)),
                ("Payment details",
                 f"{dates}Nonce {doc['message']['nonce']}\nToken {USDC}\non Ethereum\n"
                 "App calls it USD Coin\nVersion 2"),
            ])
            if primary.startswith("Transfer"):
                self.cancel_each(doc)

    def test_authorization_calendar_edges(self):
        for primary in ("TransferWithAuthorization", "ReceiveWithAuthorization"):
            doc = self.authorization(primary)
            for start, end, label in (
                    (0, 0, "Valid before 1970-01-01 00:00:00 UTC"),
                    (0, LAST_SECOND, "Valid before 9999-12-31 23:59:59 UTC"),
                    (0, LAST_SECOND + 1, "Payment has no end date"),
                    (1, 2**248 + 7, "Valid after 1970-01-01 00:00:01 UTC\nPayment has no end date"),
                    (0, MAX, "Payment has no end date")):
                doc["message"].update(validAfter=start, validBefore=end)
                p = self.typed(doc, "payment", 11)
                self.assertEqual(p[1], ("Payment details",
                    f"{label}\nNonce {doc['message']['nonce']}\nToken {USDC}\non Ethereum\n"
                    "App calls it USD Coin\nVersion 2"))
        self.cancel_each(doc)

    def test_authorization_unknown_and_near_miss(self):
        for primary in ("TransferWithAuthorization", "ReceiveWithAuthorization",
                        "CancelAuthorization"):
            doc = self.authorization(primary)
            doc["domain"].update(chainId=2222222, verifyingContract=OTHER)
            cancel = primary == "CancelAuthorization"
            doc["message"]["authorizer" if cancel else "from"] = OTHER
            if not cancel:
                doc["message"].update(validAfter=0, validBefore=MAX, value=MAX)
            pages = self.typed(doc, "cancellation" if cancel else "payment", 20)
            self.assertIn(f"from {OTHER}\nNOT this wallet", pages[0][1])
            self.assertIn(f"unknown token {OTHER}\non chain 2222222", pages[1][1])
            self.assertNotIn("USDC", str(pages))
            if not cancel:
                self.assertIn(f"Pay {MAX} base units to {PERSON}", pages[0][1])
                self.assertTrue(pages[1][1].startswith("Payment has no end date\nNonce "))
                self.assertNotIn("1970", pages[1][1])
            doc["types"][primary][-1]["name"] = "salt"
            doc["message"]["salt"] = doc["message"].pop("nonce")
            pages = self.typed(doc, primary, 30)
            self.assertEqual([t for t, _ in pages], ["EIP-712 Domain"] * 4 +
                             ["EIP-712 Message"] * len(doc["message"]))
            self.assertEqual(pages[-1][1], "salt\nbytes32: " + doc["message"]["salt"])

    @staticmethod
    def permit2(primary, count=2):
        doc = copy.deepcopy(streaming.TestMsgEip712Streaming.UNISWAP_PERMIT2)
        doc["primaryType"] = primary
        doc["types"].pop("PermitSingle")
        transfer = primary not in ("PermitBatch", "PermitSingle")
        name = "permitted" if transfer else "details"
        inner = "TokenPermissions" if transfer else "PermitDetails"
        batch = "Batch" in primary
        if transfer:
            doc["types"].pop("PermitDetails")
            doc["types"][inner] = [dict(name="token", type="address"),
                                   dict(name="amount", type="uint256")]
        fields = [dict(name=name, type=inner + ("[]" if batch else "")),
                  dict(name="spender", type="address")]
        items = [dict(token=USDC if not i else OTHER, amount=5000000 if not i else
                      MAX if transfer else 2**160 - 1) for i in range(count)]
        if not transfer:
            for i, item in enumerate(items):
                item.update(expiration=0 if i else 1893456000, nonce=9+i)
        message = {name: items if batch else items[0], "spender": PERSON}
        if transfer:
            fields.append(dict(name="nonce", type="uint256"))
            message["nonce"] = MAX
        end = "deadline" if transfer else "sigDeadline"
        fields.append(dict(name=end, type="uint256"))
        message[end] = 1893456001
        if "Witness" in primary:
            fields.append(dict(name="witness", type="Order"))
            doc["types"]["Order"] = [dict(name="token", type="address"),
                                     dict(name="units", type="uint256[]")]
            message["witness"] = dict(token=OTHER, units=[1, 999999])
        doc["types"][primary] = fields
        doc["message"] = message
        return doc

    def test_permit2_single_identity(self):
        doc = self.permit2("PermitSingle", 1)
        doc["domain"]["chainId"] = 8453
        doc["message"]["details"]["token"] = BASE_USDC
        p2 = checksum(doc["domain"]["verifyingContract"])
        details = ("Permit2 details", "Use signature by 2030-01-01 00:00:01 UTC\n"
                                      f"Permit2 {p2}\non Base")
        self._identity()
        self.assertEqual(self.typed(doc, "allowance", 7, walks=0), [
            ("Permit2", f"Allow {PERSON} to spend 5 USDC\nToken {BASE_USDC}\n"
                        f"Expires {TIME}\nNonce 9"), details])
        # A later request does not inherit this identity.
        self.assertEqual(self.typed(doc, "allowance", 7, walks=0), [
            ("Permit2", f"Allow {PERSON} to spend 5000000 base units\nunknown token {BASE_USDC}\n"
                        f"Expires {TIME}\nNonce 9"), details])
        self.cancel_each(doc)

    def test_permit2_single_desktop_record(self):
        router = checksum("0xd6145b2d3f379919e8cdeda7b97e37c4b2ca9c40")

        def record():
            ack = self._fixture_record("evm_routers_certified.json", "ur-uniswap-v212-8453", 0x80)
            self.assertEqual(ack.classification, 1)

        doc = self.permit2("PermitSingle", 1)
        doc["domain"]["chainId"] = 8453
        doc["message"]["spender"] = router
        doc["message"]["details"]["token"] = BASE_USDC
        for signed_token in (False, True):
            if signed_token:
                self._identity()
            record()
            pages = self.typed(doc, "allowance", 8, walks=0)
            self.assertEqual(pages[0], ("Permit2", f"Allow Uniswap {router} to spend 5 USDC\n"
                                         f"Token {BASE_USDC}\nExpires {TIME}\nNonce 9"))
            who = "Spender" if signed_token else "Spender and token"
            self.assertEqual(pages[2:], [("KeepKey ClearSign",
                f"{who} named by KeepKey TEST F49495CA\ncertified by KeepKey")])
        # A cancelled voucher is consumed even on the source screen.
        record()
        result, _ = self._run_safe(doc, cancel_title="KeepKey ClearSign")
        self.assertIsInstance(result, proto.Failure)
        self.assertEqual(result.code, types.Failure_ActionCancelled)
        bare = self.typed(doc, "allowance", 8, walks=0)
        self.assertIn("5000000 base units\nunknown token " + BASE_USDC, bare[0][1])
        self.assertEqual(len(bare), 2)
        # The same record loaded just before a batch cannot name its token.
        doc = self.permit2("PermitBatch", 1)
        doc["domain"]["chainId"] = 8453
        doc["message"]["spender"] = router
        doc["message"]["details"][0]["token"] = BASE_USDC
        record()
        batch = self.typed(doc, "allowance", 9)
        self.assertEqual(batch[0][1], bare[0][1] + "\n1 of 1")
        self.assertEqual(batch[1:], bare[1:])

    def test_permit2_single_limits(self):
        doc = self.permit2("PermitSingle", 1)
        for amount, words in [(2**160 - 1, "UNLIMITED"),
                              (2**160 - 2, "1461501637330902918203684832716283019655932.542974")]:
            doc["message"]["details"].update(amount=amount, expiration=0, nonce=2**48 - 1)
            title = "UNLIMITED approval" if words == "UNLIMITED" else "Permit2"
            self.assertEqual(self.typed(doc, "allowance", 8, walks=0)[0],
                             (title, f"Allow {PERSON} to spend {words} USDC\nToken {USDC}\n"
                                     "Until the end of the execution block\nNonce 281474976710655"))

    def test_permit2_calendar_edges(self):
        doc = self.permit2("PermitBatch", 4)
        for item, end in zip(doc["message"]["details"],
                             (0, LAST_SECOND, LAST_SECOND + 1, 2**48 - 1)):
            item["expiration"] = end
        doc["message"]["sigDeadline"] = MAX
        p = self.typed(doc, "allowance", 24)
        for i, line in enumerate(("Until the end of the execution block",
                                  "Expires 9999-12-31 23:59:59 UTC",
                                  "Allowance has no end date", "Allowance has no end date")):
            self.assertIn(f"\n{line}\nNonce {i + 9}\n{i + 1} of 4", p[i][1])
        self.assertEqual(p[4], ("Permit2 details",
                         f"Signature has no end date\nPermit2 {PERMIT2}\non Ethereum"))
        self.assertNotIn("1970", str(p))
        for primary in ("PermitSingle", "PermitTransferFrom", "PermitBatchWitnessTransferFrom"):
            doc = self.permit2(primary, 1)
            single = primary == "PermitSingle"
            if single:
                doc["message"]["details"]["expiration"] = 2**48 - 1
            for end, line in ((LAST_SECOND, "Use signature by 9999-12-31 23:59:59 UTC"),
                              (LAST_SECOND + 1, "Signature has no end date"),
                              (2**248 + 7, "Signature has no end date"),
                              (MAX, "Signature has no end date")):
                doc["message"]["sigDeadline" if single else "deadline"] = end
                p = self.typed(doc, "allowance" if single else "one-time spending",
                               24, walks=int("Batch" in primary))
                if single:
                    self.assertIn("\nAllowance has no end date\nNonce 9", p[0][1])
                self.assertEqual(p[1], ("Permit2 details", ("" if single else f"Nonce {MAX}\n") +
                                 f"{line}\nPermit2 {PERMIT2}\non Ethereum"))

    def test_permit2_safe_calendar_edges(self):
        for end, line in ((0, "Until the end of the execution block"),
                          (LAST_SECOND, "Expires 9999-12-31 23:59 UTC"),
                          (LAST_SECOND + 1, "Allowance has no end date"),
                          (2**48 - 1, "Allowance has no end date")):
            data = call("approve(address,address,uint160,uint48)", USDC, PERSON, 5000000, end)
            body = self._signed(document(data, PERMIT2, 1), 13)[1][1]
            self.assertEqual(body, f"Permit2 approve\nSpender {PERSON}\n5 USDC\nToken {USDC}"
                                   f"\nContract {PERMIT2}\n{line}")

    def test_permit_batch(self):
        doc = self.permit2("PermitBatch")
        p2 = checksum(doc["domain"]["verifyingContract"])
        pages = self.typed(doc, "allowance", 13)
        self.assertEqual(pages, [
            ("Permit2", f"Allow {PERSON} to spend 5 USDC\nToken {USDC}\n"
                        f"Expires {TIME}\nNonce 9\n1 of 2"),
            ("UNLIMITED approval", f"Allow {PERSON} to spend UNLIMITED tokens\n"
                                   f"unknown token {OTHER}\nUntil the end of the execution block\n"
                                   "Nonce 10\n2 of 2"),
            ("Permit2 details", "Use signature by 2030-01-01 00:00:01 UTC\n"
                                f"Permit2 {p2}\non Ethereum"),
        ])
        self.cancel_each(doc)
        p = self.typed(self.permit2("PermitBatch", 0), "allowance", 7)
        self.assertEqual(p, [("Permit2 details", f"No tokens\nSpender {PERSON}\n" + pages[2][1])])

    def test_signature_transfers_and_witnesses(self):
        for primary in ("PermitTransferFrom", "PermitBatchTransferFrom",
                        "PermitWitnessTransferFrom", "PermitBatchWitnessTransferFrom"):
            batch = "Batch" in primary
            doc = self.permit2(primary)
            p2 = checksum(doc["domain"]["verifyingContract"])
            pages = self.typed(doc, "one-time spending", 24, walks=int(batch))
            expected = [("Permit2", f"Allow {PERSON} to spend 5 USDC once\nToken {USDC}" +
                         ("\n1 of 2" if batch else ""))]
            if batch:
                expected.append(("UNLIMITED approval", f"Allow {PERSON} to spend UNLIMITED tokens"
                                 f" once\nunknown token {OTHER}\n2 of 2"))
            expected.append(("Permit2 details", f"Nonce {MAX}\nUse signature by 2030-01-01 "
                             f"00:00:01 UTC\nPermit2 {p2}\non Ethereum"))
            if "Witness" in primary:
                expected += [("EIP-712 type", "witness\nOrder: struct"),
                             ("EIP-712 Message", f"witness.token\naddress: {OTHER}"),
                             ("EIP-712 Message", "witness.units\nuint256[]: 2 items"),
                             ("EIP-712 Message", "witness.units[0]\nuint256: 1"),
                             ("EIP-712 Message", "witness.units[1]\nuint256: 999999")]
            self.assertEqual(pages, expected)
            if primary == "PermitBatchWitnessTransferFrom":
                self.cancel_each(doc)

    def test_permit2_lookalikes(self):
        for primary in ("PermitSingle", "PermitBatch", "PermitTransferFrom", "PermitBatchTransferFrom",
                        "PermitWitnessTransferFrom", "PermitBatchWitnessTransferFrom"):
            for change in ("verifier", "name", "domain", "order", "amount"):
                doc = self.permit2(primary, 1)
                if change == "verifier":
                    doc["domain"]["verifyingContract"] = OTHER
                elif change == "name":
                    doc["domain"]["name"] += " "
                elif change == "domain":
                    doc["types"]["EIP712Domain"].append(dict(name="version", type="string"))
                    doc["domain"]["version"] = "1"
                elif change == "order":
                    members = doc["types"][primary]
                    members[1], members[2] = members[2], members[1]
                else:
                    inner = "PermitDetails" if primary in ("PermitBatch", "PermitSingle") else "TokenPermissions"
                    doc["types"][inner][1]["type"] = "uint128"
                with self.subTest(primary, change=change):
                    p = self.typed(doc, primary, 36, walks=int("Batch" in primary))
                    n = len(doc["types"]["EIP712Domain"])
                    self.assertEqual([t for t, _ in p[:n]], ["EIP-712 Domain"] * n)
                    self.assertEqual(p[2][1], "verifyingContract\naddress: " +
                                     checksum(doc["domain"]["verifyingContract"]))
                    self.assertIn(("EIP-712 Message", f"spender\naddress: {PERSON}"), p)
                    self.assertFalse(any("Permit2" in t for t, _ in p))

    def test_large_permit_batch(self):
        doc = self.permit2("PermitBatchTransferFrom", 29)
        pages = self.typed(doc, "one-time spending", 160)
        self.assertEqual(len(pages), 30)
        for i, (_, text) in enumerate(pages[:-1]):
            self.assertTrue(text.endswith(f"{i + 1} of 29"))

    def cancel_call(self, data, **kw):
        for page in range(1, len(self.screens) + 1):
            self._transaction(data, cancel_button=page, **kw)
            self.assertEqual(len(self.screens), page)
            self._transaction(b"", to=PERSON, value=1)

    @staticmethod
    def router_plan(steps):
        body = heads = b""
        for _, arg in steps:
            heads += word(32 * len(steps) + len(body))
            body += tail(arg)
        return (word(64) + word(128) + tail(bytes(op for op, _ in steps)) +
                word(len(steps)) + heads + body)

    def router_refund(self, method, exact_in, returned, cancel=False):
        router = checksum("0xd6145b2d3f379919e8cdeda7b97e37c4b2ca9c40")
        weth = word("0x4200000000000000000000000000000000000006")
        coin = word(BASE_USDC)
        pulled = method == "pull"
        value = 0 if pulled else 2 * 10**18
        one = 10**6 if pulled else 10**18
        amount, limit = (one, 25000000) if exact_in else (25000000, one)
        if method == "native":
            # A swap before SETTLE_ALL, then TAKE_ALL of USDC.
            args = (word(32) + word(0) + coin + word(500) + word(10) + word(0) +
                    word(1) + word(amount) + word(limit) + word(0) + word(320) + word(0))
            swap = self.router_plan([(6 if exact_in else 8, args),
                                     (12, word(0) + word(one)), (15, coin + word(0))])
            steps = [(16, swap)]
            refund = (4, word(0) + word(1) + word(0))
        else:
            if pulled:
                steps = [(2, coin + word(2) + word(2 * one))]
                refund = (4, coin + word(1) + word(0))
            else:
                steps = [(11, word(2) + word(value))]
                refund = (12, word(1) + word(0))
            first, last = (weth, coin) if exact_in or pulled else (coin, weth)
            path = first[12:] + bytes.fromhex("0001f4") + last[12:]
            steps.append((0 if exact_in else 1, word(1) + word(amount) + word(limit) +
                          word(160) + word(0) + tail(path)))
        if returned:
            steps.append(refund)
        plan = self.router_plan(steps)
        data = call("execute(bytes,bytes[],uint256)", 96, 160, 2100000000) + plan[64:]

        def run(**kw):
            self._identity()
            ack = self._fixture_record("evm_routers_certified.json", "ur-uniswap-v212-8453", 0x80)
            self.assertEqual(ack.classification, 1)
            return self._transaction(data, to=router, chain=8453, value=value, **kw)

        pages = run()
        unit = "USDC" if pulled else "ETH"
        amount = "25000000 base units" if pulled else "25 USDC"
        summary = ("Swap " + ("at most " if returned else "") + f"2 {unit} for " +
                   ("at least " if exact_in else "") + amount + "\nTo this wallet")
        if not returned:
            summary += f"\nUnused {unit} is not returned"
        self.assertEqual(pages[0], ("Uniswap", summary))
        if pulled:
            self.assertEqual(pages[1], ("Output token",
                             "unknown token\n0x4200000000000000000000000000000000000006"))
        self.assertEqual(pages[-3][1], f"{router}\nSwap by 2036-07-18 13:20:00 UTC")
        self.assertLessEqual(len(self.screens), 8)
        if cancel:
            for page in range(1, len(self.screens) + 1):
                run(cancel_button=page)
                self.assertEqual(len(self.screens), page)
                self._transaction(b"", to=PERSON, value=1)

    def test_router_refund_exact_output(self):
        for method in ("wrap", "native", "pull"):
            for returned in (True, False):
                with self.subTest(method, returned=returned):
                    self.router_refund(method, False, returned, cancel=method == "pull" and not returned)

    def test_router_refund_exact_input(self):
        for method in ("wrap", "native"):
            for returned in (True, False):
                with self.subTest(method, returned=returned):
                    self.router_refund(method, True, returned, cancel=method == "native" and not returned)

    def test_approval_spender_names(self):
        main = checksum("0x23617e59a5925b2a4bf75d73ff6711cd0b29de85")
        base = checksum("0xd6145b2d3f379919e8cdeda7b97e37c4b2ca9c40")
        for chain, target, name in (
            (1, PERMIT2, "Permit2 "), (8453, PERMIT2, "Permit2 "),
            (1, main, "Uniswap Router "), (8453, main, ""),
            (8453, base, "Uniswap Router "), (1, base, ""),
        ):
            data = call("increaseApproval(address,uint256)", target, 1)
            p = self._transaction(data, to=OTHER, chain=chain)
            self.assertEqual(p[:-1], [("Raise allowance",
                f"Raise by 1 base units\nSpender {name}{target}\nunknown token {OTHER}")])
        data = call("approve(address,uint256)", PERMIT2, 1000000)
        self.assertEqual(self._transaction(data, to=USDC)[:-1], [
            ("Approve", f"Allow Permit2 {PERMIT2} to spend 1 USDC?")])
        self.assertEqual(self._transaction(data, to=OTHER)[:-1], [
            ("Approve", f"Unknown token contract {OTHER}\nAllow Permit2 {PERMIT2} "
                        "amount or token ID: 1000000?")])
        self.assertEqual(self._signed(document(data, USDC, 1), 9)[1], (
            "Action 1 of 1", f"Approve\nSpender Permit2 {PERMIT2}\n1 USDC\nToken {USDC}"))
        for chain in (None, 1 + 2**32):
            p = self._signed(document(data, USDC, chain), 12)
            self.assertNotIn("Permit2 ", str(p))
        data = call("approve(address,uint256)", main, MAX)
        p = self._transaction(data, to=USDC)
        self.assertEqual(p[:-1], [
            ("UNLIMITED approval", f"Allow Uniswap Router {main} to spend ALL your USDC"),
            ("Approve", f"Unlock full USDC balance for withdrawal by Uniswap Router {main}?"),
        ])
        self.cancel_call(data, to=USDC)
        p = self._transaction(call("transfer(address,uint256)", main, 1), to=USDC)
        self.assertNotIn("Uniswap", str(p))

    def test_typed_spender_names(self):
        spender = checksum("0x66a9893cc07d91d95644aedd05d03f95e1dba8af")
        for doc in (permit(), self.permit2("PermitBatch", 1)):
            doc["message"]["spender"] = spender
            page = self.typed(doc, "allowance")[0]
            self.assertTrue(page[1].startswith(f"Allow Uniswap Router {spender} to spend 5 USDC"))
            doc["domain"]["chainId"] = 8453
            self.assertNotIn("Uniswap", str(self.typed(doc, "allowance")))

    def test_permit2_zksync_deployment(self):
        zk = checksum("0x0000000000225e31d15943971f47ad3022f714fa")
        for contract, chain in ((PERMIT2, 324), (zk, 1), (zk, 324)):
            doc = self.permit2("PermitBatch", 1)
            doc["domain"].update(chainId=chain, verifyingContract=contract)
            if contract == zk and chain == 324:
                p = self.typed(doc, "allowance", 12)
                self.assertEqual([t for t, _ in p], ["Permit2", "Permit2 details"])
                self.assertIn(f"Permit2 {zk}\non chain 324", p[-1][1])
            else:
                p = self.typed(doc, "PermitBatch", 36)
                self.assertEqual(p[2], ("EIP-712 Domain",
                                        f"verifyingContract\naddress: {contract}"))
                self.assertFalse(any("Permit2" in t for t, _ in p))

    def test_allowance_changes(self):
        for name in ("increaseAllowance", "decreaseAllowance", "increaseApproval", "decreaseApproval"):
            verb = "Lower" if name.startswith("decrease") else "Raise"
            data = call(name + "(address,uint256)", PERSON, 5000001)
            for token, chain, named in ((USDC, 1, True), (BASE_USDC, 8453, True),
                                        (BASE_USDC, 8453, False), (USDC, 8453, False)):
                with self.subTest(method=name, token=token, chain=chain, named=named):
                    if chain == 8453 and named:
                        self._identity()
                    p = self._transaction(data, to=token, chain=chain)
                    amount = "5.000001 USDC" if named else "5000001 base units"
                    label = "Token" if named else "unknown token"
                    self.assertEqual(p[:-1], [(verb + " allowance",
                        f"{verb} by {amount}\nSpender {PERSON}\n{label} {token}")])
                    self.assertIn("Send the approval change from your wallet", p[-1][1])
                    self.assertLessEqual(len(self.screens), 6)
            self.cancel_call(data, to=USDC, chain=8453)

    def test_decrease_approval_batch(self):
        data = call("decreaseApproval(address,uint256)", PERMIT2, MAX)
        self.assertEqual(data[:4].hex(), "66188463")
        body = (f"Lower allowance by\nSpender Permit2 {PERMIT2}\n{MAX} base units"
                f"\nunknown token {OTHER}")
        packed = batch((0, OTHER, 0, data),
                       (0, OTHER, 0, call("decreaseAllowance(address,uint256)", PERMIT2, MAX)))
        doc = document(packed, MULTI, 1, operation=1)
        self.assertEqual(self._signed(doc, 16)[1:-1], [
            ("Action 1 of 2", body), ("Action 2 of 2", body)])
        self.cancel_each(doc)
        other = data[:3] + bytes([data[3] ^ 1]) + data[4:]
        p = self._signed(document(other, OTHER, 1), 14)
        self.assertIn(("Data hash", "Keccak256\n0x" + streaming._keccak(other).hex()), p)

    @staticmethod
    def collectibles(pairs, extra=b"", single=False):
        if single:
            return (call("safeTransferFrom(address,address,uint256,uint256,bytes)",
                         SAFE, PERSON, *pairs[0], 160) + tail(extra))
        n = len(pairs)
        return (call("safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
                     SAFE, PERSON, 160, 192 + 32 * n, 224 + 64 * n, n)
                + b"".join(word(i) for i, _ in pairs) + word(n)
                + b"".join(word(q) for _, q in pairs) + tail(extra))

    @staticmethod
    def collectibles_text(pairs, size=0):
        text = f"Send tokens\nFrom {SAFE}\nTo {PERSON}\nCollection {OTHER}"
        if size:
            text += f"\nExtra data {size} bytes"
        if not pairs:
            text += "\nNo tokens"
        if len(pairs) > 11:
            text += f"\nWarning: only first 11 of {len(pairs)} shown"
        return text + "".join(f"\nID {i} amount {q}" for i, q in pairs[:11])

    def test_erc1155(self):
        for pairs, size, single in (([(MAX, 0)], 0, True), ([(0, MAX)], 2049, True),
                                    ([], 0, False), ([(0, 1), (MAX, MAX)], 32, False),
                                    ([(i, i + 2) for i in range(11)], 1151, False)):
            data = self.collectibles(pairs, b"\xcd" * size, single)
            for first in (4, 7, 195, 1024):
                with self.subTest(first=first, n=len(pairs), size=size):
                    p = self._transaction(data, to=OTHER, first=first)
                    # The length alone would not tell two requests apart.
                    self.assertEqual(p[1:-1], [("Data hash", "Keccak256\n0x" + streaming._keccak(data).hex())]
                                     if size else [])
                    self.assertEqual((p[0][0], p[-1][0]), ("Send tokens", "Transaction"))
                    self.assertEqual(p[0][1], self.collectibles_text(pairs, size))
                    self.assertLessEqual(len(self.screens), 13)
        self.cancel_call(data, to=OTHER, first=7)

    def test_incomplete_selectors_stay_on_the_ordinary_path(self):
        for data in (self.collectibles([(7, 2)], single=True),
                     self.collectibles([(7, 2)]),
                     call("setPreSignature(bytes,bool)", 64, 1) + tail(bytes(range(56)))):
            # Flip the last selector byte. Both the genuine call and its
            # unrelated twin must follow the same short-chunk policy.
            twin = data[:3] + bytes([data[3] ^ 1]) + data[4:]
            for first in (1, 2, 3):
                for raw in (data, twin):
                    with self.subTest(selector=raw[:4].hex(), first=first):
                        start = eth.EthereumSignTx(
                            address_n=PATH, nonce=b"\x07", gas_price=b"\x05",
                            gas_limit=b"\x01\x00\x00", chain_id=1, to=word(OTHER)[12:],
                            value=b"", data_length=len(raw), data_initial_chunk=raw[:first])
                        result = self._walk(start, arguments=raw[first:])[0]
                        self.assertIsInstance(result, proto.Failure)
                        self.assertEqual(result.code, types.Failure_SyntaxError)
                        self.assertEqual(result.message, "Data arrived in a shape the device will not sign")
                        self.assertEqual(self.calldata_chunk_sizes, [])
                        self.assertEqual(self._first_pages(), [("Send", f"Send request to {OTHER}")])
            pages = self._transaction(twin, to=OTHER)
            self.assertEqual([t for t, _ in pages], [
                "Send", "NOT VERIFIED", "Unverified Call", "Unverified Call",
                "Transaction", "Ethereum Data Hash"])
            self.assertEqual(pages[-1][1], streaming._keccak(twin).hex().upper())
        self._transaction(b"", to=PERSON, value=1)

    def test_erc1155_safe_and_long_batch(self):
        many = [(i * 9, i * 22) for i in range(34)]
        one = [(MAX, 2)]
        first = self.collectibles(one, single=True)
        data = self.collectibles(many, b"x")
        digest = ("Data hash", "Keccak256\n0x" + streaming._keccak(data).hex())
        p = self._transaction(data, to=OTHER, first=173)
        self.assertEqual(p[:-1], [("Send tokens", self.collectibles_text(many, 1)), digest])
        self.cancel_call(data, to=OTHER, first=173)
        packed = batch((0, OTHER, 0, first), (0, OTHER, 0, data))
        doc = document(packed, MULTI, operation=1)
        expected = [("Action 1 of 2", self.collectibles_text(one)),
                    ("Action 2 of 2", self.collectibles_text(many, 1)), digest]
        self.assertEqual(self._review(doc, 30, actions=2)[1:-1], expected)
        self.cancel_each(doc)
        p = self._transaction(execute(MULTI, packed, op=1), first=7)
        for title, (_, text) in zip(("Action 1", "Action 2", "Data hash"), expected):
            self.assertIn((title, text), p)
        # Each unsigned number is 78 digits. Never truncate to fit a screen.
        huge = [(MAX, MAX - i) for i in range(11)]
        p = self._transaction(self.collectibles(huge), to=OTHER)
        self.assertEqual("".join(body for _, body in p[:-1]), self.collectibles_text(huge))
        self.assertTrue(all(t == "Send tokens" for t, _ in p[:-1]))

    def test_erc1155_near_misses(self):
        for single in (False, True):
            data = self.collectibles([(7, 5)], b"a" * 2049, single)
            offsets = [4, 36, 132, 163, 164, 195, len(data) - 1]
            if not single:
                offsets.extend([68, 99, 100, 131, 228, 259, 292, 323])
            bad = [data[:i] + bytes([data[i] ^ 1]) + data[i + 1:] for i in offsets]
            for altered in bad + [data + word(0), data[:-1]]:
                p = self._transaction(altered, first=7, to=OTHER)
                self.assertEqual([t for t, _ in p], ["Unknown action", "Data hash", "Transaction"])
                self.assertIn(OTHER, p[0][1])
                self.assertTrue(p[0][1].startswith(
                    "NOT VERIFIED. KeepKey cannot read this action. It can take your funds."))
                self.assertEqual(p[1][1], "Keccak256\n0x" + streaming._keccak(altered).hex())

    @staticmethod
    def cow_order(owner, sign=1, end=1893456000):
        uid = bytes(range(32)) + word(owner)[12:] + word(end)[-4:]
        return call("setPreSignature(bytes,bool)", 64, sign) + tail(uid)

    def test_cow_order(self):
        for sign, action, end, date in (
            (1, "Approve", 1893456000, TIME),
            (0, "Cancel", 0xffffffff, "2106-02-07 06:28:15 UTC"),
            (0, "Cancel", 0, "1970-01-01 00:00:00 UTC"),
        ):
            for owner in (SIGNER, SAFE, OTHER):
                data = self.cow_order(owner, sign, end)
                text = (f"{action} a CoW order by its id\nYou cannot see the order here."
                        f"\nOrder ID 0x{data[100:156].hex()}\nOwner {owner}")
                expires = f"\nExpires {date}\nContract {COW}"
                wallet = text + ("\n(this wallet)" if owner == SIGNER else "") + expires
                safe = text + ("\n(this Safe)" if owner == SAFE else "") + expires
                for first in (4, 7, 1024):
                    p = self._transaction(data, first=first, to=COW, chain=8453 if first == 7 else 1)
                    self.assertEqual(p[:-1], [("CoW order", wallet)])
                    self.assertLessEqual(len(self.screens), 8)
                doc = document(data, COW, 1)
                self.assertEqual(self._signed(doc, 12)[1:-1], [("Action 1 of 1", safe)])
                if sign and owner == SAFE:
                    self.cancel_each(doc)
                    p = self._transaction(execute(COW, data), to=SAFE, first=7)
                    self.assertEqual(p[1], ("Action 1", safe))
                if sign and owner == SIGNER:
                    self._transaction(data, to=COW)
                    self.cancel_call(data, to=COW)
        data = self.cow_order(INNER)
        p = self._signed(document(execute(COW, data), INNER, 1), 18)
        self.assertIn(f"Owner {INNER}\n(this Safe)\nExpires", str(p[-2][1]))
        p = self._signed(document(execute(COW, self.cow_order(SAFE)), INNER, 1), 18)
        self.assertNotIn("(this Safe)", p[-2][1])

    def test_cow_order_wrong_contract(self):
        other = checksum("0x9008d19f58aabd9ed0d60971565aa8510560ab40")
        for sign in (0, 1):
            data = self.cow_order(SIGNER, sign)
            digest = ("Data hash", "Keccak256\n0x" + streaming._keccak(data).hex())
            prefix = "NOT VERIFIED. KeepKey cannot read this action. It can take "
            suffix = (f" funds.\nContract {other}\nSelector 0xec6cb13f  164 bytes"
                      "\nOperation 0\nValue 7 Wei")
            for first in (4, 7, 1024):
                p = self._transaction(data, first=first, to=other, value=7)
                self.assertEqual(p[:-1], [("Unknown action", prefix + "your" + suffix), digest])
            if sign:
                self.cancel_call(data, to=other, value=7)
            for doc in (document(data, other, 1, value=7),
                        document(batch((0, other, 7, data)), MULTI, 1, operation=1)):
                p = self._signed(doc, 16)
                self.assertEqual(p[1:-1], [("Action 1 of 1", prefix + "the Safe's" + suffix), digest])
            if sign:
                self.cancel_each(doc)

    def test_cow_order_malformed(self):
        data = call("setPreSignature(bytes,bool)", 64, 1) + tail(bytes(range(56)))
        malformed = [data[:i] + bytes([data[i] ^ 2]) + data[i + 1:]
                     for i in (4, 35, 36, 67, 68, 99, 156, 163)]
        for altered in malformed:
            p = self._transaction(altered, first=7, to=COW)
            self.assertEqual([t for t, _ in p], ["Unknown action", "Data hash", "Transaction"])
            self.assertEqual(p[0][1], "NOT VERIFIED. KeepKey cannot read this action. "
                             f"It can take your funds.\nContract {COW}\nSelector "
                             "0xec6cb13f  164 bytes\nOperation 0\nValue 0 Wei")
            self.assertEqual(p[1][1], "Keccak256\n0x" + streaming._keccak(altered).hex())
        for altered in (data[:-1], data + b"\0", data + word(0)):
            p = self._transaction(altered, to=COW)
            self.assertEqual([t for t, _ in p], [
                "Send", "NOT VERIFIED", "Unverified Call", "Unverified Call",
                "Transaction", "Ethereum Data Hash"])
            self.assertEqual(p[-1][1], streaming._keccak(altered).hex().upper())

    def test_domain_verifier(self):
        domain = bytes(range(32))
        for who, action in (
            (OTHER, "Let another contract sign for this Safe\nIt could spend Safe funds."),
            ("0x" + "00" * 20, "Remove the verifier\nSignatures may stop working."),
        ):
            data = call("setDomainVerifier(bytes32,address)", int.from_bytes(domain, "big"), who)
            doc = document(data, SAFE, 1)
            body = f"{action}\nDomain 0x{domain.hex()}\nVerifier {who}\nSafe {SAFE}"
            self.assertEqual(self._signed(doc, 10)[1:-1], [("Action 1 of 1", body)])
            if who == OTHER:
                self.cancel_each(doc)
            # Only a Safe can set its own verifier.
            p = self._signed(document(data, OTHER, 1), 12)
            self.assertNotIn("verifier", str(p).lower())
            self.assertEqual(p[-2], ("Data hash", "Keccak256\n0x" + streaming._keccak(data).hex()))
        for bad in (data[:-1], data + word(0), data[:36] + b"\x01" + data[37:]):
            p = self._signed(document(bad, SAFE, 1), 12)
            self.assertNotIn("verifier", str(p).lower())
            self.assertEqual(p[-2], ("Data hash", "Keccak256\n0x" + streaming._keccak(bad).hex()))

    VAULTS = (
        ("deposit(uint256 assets,address receiver)", "Deposit", "assets", False),
        ("mint(uint256 shares,address receiver)", "Mint", "shares", False),
        ("withdraw(uint256 assets,address receiver,address owner)", "Withdraw", "assets", True),
        ("redeem(uint256 shares,address receiver,address owner)", "Redeem", "shares", True),
    )

    def test_unlisted_vault(self):
        for signature, verb, unit, from_owner in self.VAULTS:
            args = [MAX, PERSON] + ([SIGNER] if from_owner else [])
            fn = signature.split("(")[0]
            data = call(fn + "(uint256,address" + (",address)" if from_owner else ")"), *args)
            text = (f"{verb} {MAX} base units of {unit}\nTo {PERSON}"
                    + (f"\nOwner {SIGNER}" if from_owner else "")
                    + f"\nContract {OTHER}\nUnknown asset.\nUnknown contract. Its behavior is NOT verified.")
            for first in (4, 7, 1024):
                p = self._transaction(data, to=OTHER, first=first)
                self.assertEqual(p[:-1], [("Vault", text)])
                self.assertLessEqual(len(self.screens), 7)
            self.assertEqual(self._signed(document(data, OTHER), 11)[1:-1],
                             [("Action 1 of 1", text)])
            for bad in (data[:-1], data + word(0), data[:36] + b"\x01" + data[37:]):
                p = self._transaction(bad, to=OTHER)
                self.assertEqual([t for t, _ in p],
                                 ["Unknown action", "Data hash", "Transaction"])
                self.assertEqual(p[1][1], "Keccak256\n0x" + streaming._keccak(bad).hex())
        self._transaction(data, to=OTHER, first=7)
        self.cancel_call(data, to=OTHER, first=7)

    def definition_call(self, program, args, value=0, **kw):
        self._fixture_root(TEST_ROOT)
        target = word(OTHER)[12:]
        selector = program[38:42]
        envelope = certified_envelope(program, 1)
        definition = erc7730.Definition(envelope, 1, 1, target, selector)
        erc7730.preload(self.client, definition)
        self._drop_setup_screenshots()
        start = eth.EthereumSignTx(address_n=PATH, nonce=b"\x07", gas_limit=b"\x01\x00\x00",
                                   gas_price=b"\x05", to=target, value=word(value).lstrip(b"\x00"),
                                   chain_id=1, data_length=4+len(args), data_initial_chunk=selector)
        result, _, passes, _ = Erc7730Harness._walk(
            self, start, envelope=envelope, arguments=args, **kw)
        if isinstance(result, proto.Failure):
            return result, passes
        self.assertGreater(self.definition_requests, 0)
        digest = streaming._keccak(rlp([7, 5, 65536, target, value, selector + args, 1, 0, 0]))
        self.assertEqual(result.hash, digest)
        sig = self._signature(digest)
        self.assertEqual(result.signature_r + result.signature_s, sig[:64])
        self.assertEqual(result.signature_v, sig[-1] - 27 + 37)
        return self._first_pages(), passes

    def test_unlisted_vault_with_definition(self):
        for signature, verb, unit, from_owner in self.VAULTS:
            fields = [dict(path=unit, label=unit.title(), format="raw"),
                      dict(path="receiver", label="Receiver", format="addressName")]
            args = word(5) + word(PERSON)
            if from_owner:
                fields.append(dict(path="owner", label="Owner", format="addressName"))
                args += word(SIGNER)
            descriptor = {"display": {"formats": {signature: dict(intent=verb, fields=fields)}}}
            program = erc7730_compiler.compile_calldata(
                descriptor, signature, 1, word(OTHER)[12:], any_address=True)
            p, passes = self.definition_call(program, args, chunk_size=7)
            self.assertIsInstance(p, list, p)
            expected = [
                ("Runtime signer", "Coverage TEST ONLY (563A4F5C72088929)"),
                ("Unverified data", "Unknown contract. Its behavior is NOT verified."),
                ("Contract action", verb),
                ("Signer field", f"{unit.title()}:\n5"),
                ("Signer field", f"Receiver:\n{PERSON}"),
            ]
            if from_owner:
                expected.append(("Signer field", f"Owner:\n{SIGNER}\n(this wallet)"))
            self.assertEqual(p, expected + [
                ("Send", f"Send request to {OTHER}"),
                ("Transaction", "Send the request from your wallet, paying up to 327680 Wei for gas?"),
            ])
            self.assertLessEqual(len(self.screens), 13)
            result, _ = self.definition_call(program, args, altered=(passes, word(7) + args[32:]))
            self.assertIsInstance(result, proto.Failure)
        p, _ = self.definition_call(program, args)
        for page in range(1, len(self.screens) + 1):
            result, _ = self.definition_call(program, args, cancel_button=page)
            self.assertIsInstance(result, proto.Failure)
            self.assertEqual(result.code, types.Failure_ActionCancelled)
            self._transaction(b"", to=PERSON, value=1)

    def test_acting_safe_receives(self):
        pay = lambda account: call("transfer(address,uint256)", account, 5000000)
        for who in (SAFE, OTHER):
            p = self._review(document(pay(who), USDC, chain=1), 10)
            marker = "\n(this Safe)" if who == SAFE else ""
            self.assertEqual(p[1], ("Action 1 of 1",
                f"Transfer 5 USDC\nTo {who}{marker}\nToken {USDC}"))
        direct = document(b"", SAFE, chain=1, value=37)
        self.assertEqual(self._review(direct, 8)[1], (
            "Action 1 of 1", f"Send 37 Wei\nTo {SAFE}\n(this Safe)"))
        packed = batch((0, USDC, 0, pay(INNER)), (0, USDC, 0, pay(SAFE)))
        doc = document(execute(MULTI, packed, 1), INNER, chain=1)
        p = self._review(doc, 24, actions=2)
        self.assertIn(f"To {INNER}\n(this Safe)", p[1][1])
        self.assertNotIn("(this Safe)", p[2][1])
        self.cancel_each(doc)
        for method in ("execTransactionFromModule", "executeNextTx", "execTransactionWithRole"):
            role = method.endswith("Role")
            signature = method + "(address,uint256,bytes,uint8" + (",bytes32,bool)" if role else ")")
            data = call(signature, USDC, 0, 192 if role else 128, 0,
                        *((1, 0) if role else ())) + tail(pay(INNER))
            p = self._transaction(data, to=INNER, first=7)
            # A Delay or Roles module has these calls too. It is not a Safe.
            self.assertNotIn("(this Safe)", str(p))

    @staticmethod
    def operation(data, init=b"", sponsor=b""):
        doc = permit()
        doc["primaryType"] = "PackedUserOperation"
        doc["types"].pop("Permit")
        doc["domain"].update(name="ERC4337", version="1",
                             verifyingContract="0x4337084d9e255ff0702461cf8895ce9e3b5ff108")
        fields = [("sender", "address"), ("nonce", "uint256"), ("initCode", "bytes"),
                  ("callData", "bytes"), ("accountGasLimits", "bytes32"),
                  ("preVerificationGas", "uint256"), ("gasFees", "bytes32"),
                  ("paymasterAndData", "bytes")]
        doc["types"][doc["primaryType"]] = [dict(name=n, type=t) for n, t in fields]
        doc["message"] = dict(sender=SAFE, nonce=9, initCode="0x" + init.hex(),
                              callData="0x" + data.hex(),
                              accountGasLimits="0x" + word(21000 << 128 | 40000).hex(),
                              preVerificationGas=50000,
                              gasFees="0x" + word(10**9 << 128 | 2 * 10**9).hex(),
                              paymasterAndData="0x" + sponsor.hex())
        return doc

    @staticmethod
    def op_batch(items, tuples=True, empty_values=False):
        n = len(items)
        body = head = b""
        for to, value, data in items:
            head += word(n * 32 + len(body))
            if tuples:
                body += word(to) + word(value) + word(96)
            body += tail(data)
        if tuples:
            return call("executeBatch((address,uint256,bytes)[])", 32, n) + head + body
        m = 0 if empty_values else n
        return (call("executeBatch(address[],uint256[],bytes[])", 96, 128 + n * 32,
                     160 + (n + m) * 32, n) + b"".join(word(x[0]) for x in items)
                + word(m) + b"".join(word(x[1]) for x in items[:m]) + word(n) + head + body)

    def test_user_operation(self):
        pay = call("transfer(address,uint256)", PERSON, 5000000)
        for name, op in (("execute", False), ("executeUserOp", False),
                         ("executeUserOp", True), ("executeUserOpWithErrorString", True)):
            signature = name + "(address,uint256,bytes" + (",uint8)" if op else ")")
            data = call(signature, USDC, 0, 128 if op else 96, *((0,) if op else ())) + tail(pay)
            doc = self.operation(data)
            entry = checksum(doc["domain"]["verifyingContract"])
            self.assertEqual(self.typed(doc, "account action", 17), [
                ("Smart account", f"Account {SAFE}\nNonce 9\nEntry point {entry}\non Ethereum\n"
                                  "App calls it ERC4337\nVersion 1"),
                ("Action 1 of 1", f"Transfer 5 USDC\nTo {PERSON}\nToken {USDC}"),
                ("Network fee", "Max fee 0.000222 ETH\nVerification gas 21000\nCall gas 40000\n"
                                "Pre-verification gas 50000\nPriority fee per gas 1000000000 Wei\n"
                                "Max per gas 2000000000 Wei\nNo paymaster\nNo account creation"),
            ])
        self.cancel_each(doc)
        data = call("executeUserOp(address,uint256,bytes,uint8)", OTHER, 0, 128, 1) + tail(pay)
        p = self.typed(self.operation(data), "account action", 28)
        self.assertIn(("Delegatecall", f"Action 1 of 1 gives {OTHER} the account's full authority. Not checked."), p)
        self.assertIn(streaming._keccak(pay).hex(), str(p))

    def test_unknown_action_funds_at_risk(self):
        opaque = call("approveHash(bytes32)", 17) + b"\x01"
        digest = ("Data hash", "Keccak256\n0x" + streaming._keccak(opaque).hex())

        def expected(whose):
            return ("NOT VERIFIED. KeepKey cannot read this action. "
                    f"It can take {whose} funds.\nContract {OTHER}\nSelector "
                    "0xd4d9bdcd  37 bytes\nOperation 0\nValue 33 Wei")

        wallet = self._transaction(opaque, to=OTHER, value=33)
        self.assertEqual(wallet[:-1], [("Unknown action", expected("your")), digest])
        self.cancel_call(opaque, to=OTHER, value=33)
        doc = document(opaque, OTHER, 1, value=33)
        self.assertEqual(self._signed(doc, 14)[1:-1],
                         [("Action 1 of 1", expected("the Safe's")), digest])
        self.cancel_each(doc)
        account = self.operation(call("execute(address,uint256,bytes)", OTHER, 33, 96) + tail(opaque))
        self.assertEqual(self.typed(account, "account action", 24)[1:-1],
                         [("Action 1 of 1", expected("the account's")), digest])
        self.cancel_each(account)

    def test_user_operation_self(self):
        pay = call("transfer(address,uint256)", SAFE, 5000000)
        items = [(SAFE, 10**18, b""), (USDC, 0, pay), (OTHER, 2, b"")]
        for tuples in (True, False):
            doc = self.operation(self.op_batch(items, tuples))
            p = self.typed(doc, "account action", 26)
            self.assertEqual(p[1:-1], [
                ("Action 1 of 3", f"Send 1 ETH\nTo {SAFE}\n(this account)"),
                ("Action 2 of 3", f"Transfer 5 USDC\nTo {SAFE}\n(this account)\nToken {USDC}"),
                ("Action 3 of 3", f"Send 2 Wei\nTo {OTHER}")])
        self.cancel_each(doc)
        data = call("execute(address,uint256,bytes)", SAFE, 0, 96, 0)
        p = self.typed(self.operation(data), "account action", 17)
        self.assertEqual(p[1], ("Action 1 of 1", f"Send 0 Wei\nTo {SAFE}\n(this account)"))

    @staticmethod
    def unknown_account(data):
        return ("Unknown action", "NOT VERIFIED. KeepKey cannot read this action. "
                f"It can take the account's funds.\n{len(data)} bytes\nKeccak256\n0x" +
                streaming._keccak(data).hex())

    def test_user_operation_batches(self):
        pay = call("transfer(address,uint256)", PERSON, 5000000)
        items = [(PERSON, 10**18, b""), (USDC, 0, pay), (OTHER, 111, b"abc")]
        for tuples in (True, False):
            for n in (3, 8):
                calls = (items * 3)[:n]
                doc = self.operation(self.op_batch(calls, tuples))
                p = self.typed(doc, "account action", 65)
                expected = []
                for i, (who, value, data) in enumerate(calls):
                    title = f"Action {i + 1} of {n}"
                    if who == PERSON:
                        expected.append((title, f"Send 1 ETH\nTo {PERSON}"))
                    elif who == USDC:
                        expected.append((title, f"Transfer 5 USDC\nTo {PERSON}\nToken {USDC}"))
                    else:
                        expected.extend([(title, "NOT VERIFIED. KeepKey cannot read this action. "
                                               f"It can take the account's funds.\nContract {OTHER}\n"
                                               "Data 0x616263  3 bytes\nOperation 0\nValue 111 Wei"),
                                         ("Data hash", "Keccak256\n0x" + streaming._keccak(data).hex())])
                self.assertEqual(p[1:-1], expected)
            doc = self.operation(self.op_batch([(USDC, 0, pay)], tuples, True))
            self.assertIn("5 USDC", self.typed(doc, "account action", 22)[1][1])
        self.cancel_each(doc)

    def test_user_operation_fee_and_factory(self):
        data = call("execute(address,uint256,bytes)", PERSON, 10**18, 96, 0)
        pm = word(OTHER)[12:] + word(12000 << 128 | 13000) + b"note"
        init = word(INNER)[12:] + b"123"
        doc = self.operation(data, init, pm)
        p = self.typed(doc, "account action", 32)
        self.assertEqual(p[1], ("Action 1 of 1", f"Send 1 ETH\nTo {PERSON}"))
        body = p[2][1]
        for part in ("Max fee 0.000272 ETH", "Paymaster " + OTHER,
                     "Paymaster verification gas 12000", "Post-call gas 13000",
                     # EIP-7702: EntryPoint hashes the delegate here, not a factory.
                     "Account setup " + INNER, "Hash of all paymaster data 0x" + streaming._keccak(pm).hex(),
                     "Setup hash 0x" + streaming._keccak(init).hex()):
            self.assertIn(part, body)
        self.assertNotIn("creates", body)
        self.cancel_each(doc)
        doc["message"].update(preVerificationGas=MAX, gasFees="0x" + "ff"*32)
        body = self.typed(doc, "account action", 40)[2][1]
        self.assertIn("Max fee unknown", body)
        self.assertIn(str(MAX), body)
        self.assertIn(str((1 << 128) - 1), body)
        for raw in (b"x", b"a" * 37, b"a" * 2019):
            p = self.typed(self.operation(data, raw, raw), "account action", 40)
            self.assertIn(streaming._keccak(raw).hex(), p[2][1])

    def test_user_operation_chunks(self):
        # 3072 is the storage limit for a native review. Zero padding and
        # the length word both need to be checked in the last chunk.
        for n in (897, 2017, 2901):
            inner = b"note" + b"x" * n
            data = call("execute(address,uint256,bytes)", PERSON, 10**18, 96) + tail(inner)
            self.assertTrue(1024 < len(data) <= 3072)
            doc = self.operation(data)
            pages = self.typed(doc, "account action", 26)
            self.assertEqual([t for t, _ in pages],
                             ["Smart account", "Action 1 of 1", "Data hash", "Network fee"])
            self.assertIn("Value 1 ETH", pages[1][1])
            self.assertEqual(pages[2][1], "Keccak256\n0x" + streaming._keccak(inner).hex())
            if n == 2017:
                self.cancel_each(doc)
            for raw in (data[:-1] + b"!", data + bytes(1024)):
                pages = self.typed(self.operation(raw), "account action", 22)
                self.assertEqual(pages[1:-1], [self.unknown_account(raw)])
        data = self.op_batch([(PERSON, 1, b"")] * 22)
        self.assertGreater(len(data), 3072)
        p = self.typed(self.operation(data), "account action", 22)
        self.assertEqual(p[1:-1], [self.unknown_account(data)])
        self.cancel_each(self.operation(data))
        p = self.typed(self.operation(call("execute(address,uint256,bytes)", PERSON,
                                            10**18, 96, 0)), "account action", 17)
        self.assertEqual(p[1], ("Action 1 of 1", f"Send 1 ETH\nTo {PERSON}"))

    def test_user_operation_malformed(self):
        one = call("execute(address,uint256,bytes)", PERSON, 10**18, 96) + tail(b"abc")
        items = [(PERSON, 7, b"a"), (OTHER, 3, b"b")]
        candidates = [b"", b"abc", call("unrelated(address)", OTHER)]
        for data, mutations in [(one, [4, 68, 99, 100, 131, -1]),
                                (self.op_batch(items), [4, 36, 68, 100, 132, 196, 228, -1]),
                                (self.op_batch(items, False), [4, 36, 68, 100, 132, 196, 292, 324, -1])]:
            candidates.extend([data + bytes(32), data[:-1]])
            for i in mutations:
                b = bytearray(data)
                b[i] ^= 1
                candidates.append(bytes(b))
        for data in candidates:
            p = self.typed(self.operation(data), "account action", 22)
            self.assertEqual(p[1:-1], [self.unknown_account(data)])
        doc = self.operation(one)
        doc["types"][doc["primaryType"]][1]["type"] = "uint248"
        p = self.typed(doc, "PackedUserOperation", 45)
        self.assertNotIn("Smart account", str(p))
        self.assertEqual([t for t, _ in p[:4]], ["EIP-712 Domain"] * 4)
