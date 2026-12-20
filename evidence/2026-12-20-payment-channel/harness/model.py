#!/usr/bin/env python3
"""Offline payment-channel lifecycle model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Mechanisms modelled from src/xrpld/app/tx/detail/PayChan.cpp:
  closeChannel 116-167; PayChanCreate preflight 186-197, preclaim 201-255,
  doApply 259-327; PayChanFund preflight 346-351, doApply 355-425;
  PayChanClaim checkExtraFeatures/getFlagsMask 430-441, preflight 444-496,
  preclaim 498-510, doApply 512-616.
Authorization message: include/xrpl/protocol/PayChan.h:30-39
  (HashPrefix::paymentChannelClaim 'CLM' + 256-bit channel key + int64 drops);
  HashPrefix.h:87.
Reserve: include/xrpl/protocol/Fees.h:49-52 (reserve + ownerCount*increment).

Signature check here is a SHA-256 stand-in (modelled), NOT secp256k1/Ed25519
verification. Amounts are integer drops. No ledger, no funds.
"""
import hashlib
import json
import struct
import sys

RESERVE_BASE = 10_000_000       # modelled drops
RESERVE_INCREMENT = 2_000_000   # modelled drops


def account_reserve(owner_count):
    # Fees.h:49-52
    return RESERVE_BASE + owner_count * RESERVE_INCREMENT


def auth_message(channel_key_hex, amount_drops):
    # PayChan.h:30-39: 32-bit prefix, 256-bit key, 64-bit drops.
    # Prefix value modelled as the 'CLM\0' tag bytes (HashPrefix.h:87).
    return b"CLM\x00" + bytes.fromhex(channel_key_hex) + struct.pack(">q", amount_drops)


def sign(pubkey, channel_key_hex, amount_drops):
    # Modelled signature stand-in: SHA-256(pubkey || auth_message).
    return hashlib.sha256(pubkey + auth_message(channel_key_hex, amount_drops)).hexdigest()


class Channel:
    def __init__(self, src, dst, amount, settle_delay, pubkey, cancel_after=None):
        self.src, self.dst = src, dst
        self.amount = amount          # sfAmount: funds sequestered
        self.balance = 0              # sfBalance: already paid out
        self.settle_delay = settle_delay
        self.pubkey = pubkey
        self.cancel_after = cancel_after
        self.expiration = None
        self.key = hashlib.sha256(
            f"{src}|{dst}|{amount}|{settle_delay}".encode()).hexdigest()


class Ledger:
    def __init__(self):
        self.accounts = {}   # name -> {balance, owner_count, flags}
        self.channels = {}   # key -> Channel
        self.rules = {"fixPayChanCancelAfter": True,
                      "fixPayChanRecipientOwnerDir": True,
                      "featureDisallowIncoming": True,
                      "featureDepositAuth": True,
                      "featureCredentials": True,
                      "fix1543": True}

    def add_account(self, name, balance, owner_count=0, flags=()):
        self.accounts[name] = {"balance": balance,
                               "owner_count": owner_count,
                               "flags": set(flags)}

    # closeChannel, PayChan.cpp:116-167
    def close_channel(self, ch):
        src = self.accounts[ch.src]
        refund = ch.amount - ch.balance          # 158-161
        src["balance"] += refund
        src["owner_count"] -= 1                  # adjustOwnerCount(-1), 162
        del self.channels[ch.key]                # view.erase(slep), 165
        return "tesSUCCESS:closed:refund=%d:owner_count=%d" % (
            refund, src["owner_count"])

    def expired(self, ch, close_time):
        # Fund doApply 367-376 / Claim doApply 526-534
        return ((ch.cancel_after is not None and close_time >= ch.cancel_after)
                or (ch.expiration is not None and close_time >= ch.expiration))

    # PaymentChannelCreate: preflight 186-197, preclaim 201-255, doApply 259-327
    def create(self, src, dst, amount, settle_delay, pubkey,
               cancel_after=None, dest_tag=None, close_time=1000,
               pubkey_valid=True):
        if amount <= 0:
            return "temBAD_AMOUNT"                       # 188-189
        if src == dst:
            return "temDST_IS_SRC"                       # 191-192
        if not pubkey_valid:
            return "temMALFORMED"                        # 194-195
        # NOTE: no settle-delay range check exists in preflight 186-197.
        sle = self.accounts.get(src)
        if sle is None:
            return "terNO_ACCOUNT"                       # 204-206
        reserve = account_reserve(sle["owner_count"] + 1)  # 211-212
        if sle["balance"] < reserve:
            return "tecINSUFFICIENT_RESERVE"             # 214-215
        if sle["balance"] < reserve + amount:
            return "tecUNFUNDED"                         # 217-218
        sled = self.accounts.get(dst)
        if sled is None:
            return "tecNO_DST"                           # 225-227
        if (self.rules["featureDisallowIncoming"]
                and "lsfDisallowIncomingPayChan" in sled["flags"]):
            return "tecNO_PERMISSION"                    # 232-234
        if "lsfRequireDestTag" in sled["flags"] and dest_tag is None:
            return "tecDST_TAG_NEEDED"                   # 236-237
        if (self.rules["fixPayChanCancelAfter"] and cancel_after is not None
                and close_time > cancel_after):
            return "tecEXPIRED"                          # 266-270
        ch = Channel(src, dst, amount, settle_delay, pubkey, cancel_after)
        self.channels[ch.key] = ch                       # 284-300
        sle["balance"] -= amount                         # 323
        sle["owner_count"] += 1                          # 324
        return "tesSUCCESS:created"

    # PaymentChannelFund: preflight 346-351, doApply 355-425
    def fund(self, tx_account, key, amount, expiration=None, close_time=1000):
        if amount <= 0:
            return "temBAD_AMOUNT"                       # 348-349
        ch = self.channels.get(key)
        if ch is None:
            return "tecNO_ENTRY"                         # 359-360
        if self.expired(ch, close_time):
            return self.close_channel(ch)                # 367-376
        if ch.src != tx_account:
            return "tecNO_PERMISSION"                    # 378-379
        if expiration is not None:
            min_expiration = close_time + ch.settle_delay  # 382-384
            if ch.expiration is not None and ch.expiration < min_expiration:
                min_expiration = ch.expiration           # 385-386
            if expiration < min_expiration:
                return "temBAD_EXPIRATION"               # 388-389
            ch.expiration = expiration                   # 390
        sle = self.accounts[tx_account]
        reserve = account_reserve(sle["owner_count"])    # 401-402
        if sle["balance"] < reserve:
            return "tecINSUFFICIENT_RESERVE"             # 404-405
        if sle["balance"] < reserve + amount:
            return "tecUNFUNDED"                         # 407-408
        if ch.dst not in self.accounts:
            return "tecNO_DST"                           # 412-417
        ch.amount += amount                              # 418
        sle["balance"] -= amount                         # 421
        return "tesSUCCESS:funded:amount=%d" % ch.amount

    # PaymentChannelClaim: preflight 444-496, doApply 512-616
    def claim(self, tx_account, key, balance=None, amount=None,
              signature=None, pubkey=None, flags=(), close_time=1000,
              credential_ids=False):
        # checkExtraFeatures 430-434
        if credential_ids and not self.rules["featureCredentials"]:
            return "amendment-blocked:featureCredentials"
        # getFlagsMask 437-441 (fix1543): only tfRenew/tfClose allowed
        if self.rules["fix1543"] and set(flags) - {"tfRenew", "tfClose"}:
            return "temINVALID_FLAG"
        if balance is not None and balance <= 0:
            return "temBAD_AMOUNT"                       # 448-449
        if amount is not None and amount <= 0:
            return "temBAD_AMOUNT"                       # 452-453
        if balance is not None and amount is not None and balance > amount:
            return "temBAD_AMOUNT"                       # 455-456
        if "tfClose" in flags and "tfRenew" in flags:
            return "temMALFORMED"                        # 461-462
        if signature is not None:
            if pubkey is None or balance is None:
                return "temMALFORMED"                    # 466-467
            auth_amt = amount if amount is not None else balance
            if balance > auth_amt:
                return "temBAD_AMOUNT"                   # 476-477
            if sign(pubkey, key, auth_amt) != signature:
                return "temBAD_SIGNATURE"                # 486-487
        ch = self.channels.get(key)
        if ch is None:
            return "tecNO_TARGET"                        # 516-517
        if self.expired(ch, close_time):
            return self.close_channel(ch)                # 526-534
        if tx_account not in (ch.src, ch.dst):
            return "tecNO_PERMISSION"                    # 536-537
        if balance is not None:
            if tx_account == ch.dst and signature is None:
                return "temBAD_SIGNATURE"                # 545-546
            if signature is not None and pubkey != ch.pubkey:
                return "temBAD_SIGNER"                   # 548-552
            if balance > ch.amount:
                return "tecUNFUNDED_PAYMENT"             # 554-555
            if balance <= ch.balance:
                return "tecUNFUNDED_PAYMENT"             # 557-559
            if ch.dst not in self.accounts:
                return "tecNO_DST"                       # 561-563
            delta = balance - ch.balance                 # 578
            ch.balance = balance                         # 577
            self.accounts[ch.dst]["balance"] += delta    # 584
        if "tfRenew" in flags:
            if tx_account != ch.src:
                return "tecNO_PERMISSION"                # 591-592
            ch.expiration = None                         # 593
        if "tfClose" in flags:
            if tx_account == ch.dst or ch.balance == ch.amount:
                return self.close_channel(ch)            # 600-602
            settle_expiration = close_time + ch.settle_delay  # 604-606
            if ch.expiration is None or ch.expiration > settle_expiration:
                ch.expiration = settle_expiration        # 608-612
            return "tesSUCCESS:close-requested:expiration=%d" % ch.expiration
        return "tesSUCCESS:claimed:balance=%d" % ch.balance


def fresh():
    led = Ledger()
    led.add_account("alice", 100_000_000)
    led.add_account("bob", 50_000_000)
    led.add_account("carol", 50_000_000)
    return led


def run():
    cases = []

    def rec(name, expected, actual):
        cases.append({"case": name, "expected": expected,
                      "actual": actual, "pass": expected == actual})

    pub = b"alice-claim-pubkey"

    # --- Create ---
    led = fresh()
    rec("create_valid", "tesSUCCESS:created",
        led.create("alice", "bob", 20_000_000, 3600, pub))
    ch = next(iter(led.channels.values()))
    rec("create_owner_count_and_sequester", [1, 80_000_000, 0],
        [led.accounts["alice"]["owner_count"],
         led.accounts["alice"]["balance"], ch.balance])
    rec("create_bad_amount", "temBAD_AMOUNT",
        fresh().create("alice", "bob", 0, 3600, pub))
    rec("create_dst_is_src", "temDST_IS_SRC",
        fresh().create("alice", "alice", 1_000_000, 3600, pub))
    rec("create_bad_pubkey", "temMALFORMED",
        fresh().create("alice", "bob", 1_000_000, 3600, pub,
                       pubkey_valid=False))
    poor = Ledger(); poor.add_account("alice", 5_000_000)
    poor.add_account("bob", 0)
    rec("create_insufficient_reserve", "tecINSUFFICIENT_RESERVE",
        poor.create("alice", "bob", 1_000_000, 3600, pub))
    thin = Ledger(); thin.add_account("alice", 15_000_000)
    thin.add_account("bob", 0)
    rec("create_unfunded", "tecUNFUNDED",
        thin.create("alice", "bob", 10_000_000, 3600, pub))
    rec("create_no_dst", "tecNO_DST",
        fresh().create("alice", "ghost", 1_000_000, 3600, pub))
    dis = fresh(); dis.accounts["bob"]["flags"].add("lsfDisallowIncomingPayChan")
    rec("create_disallow_incoming", "tecNO_PERMISSION",
        dis.create("alice", "bob", 1_000_000, 3600, pub))
    tag = fresh(); tag.accounts["bob"]["flags"].add("lsfRequireDestTag")
    rec("create_dest_tag_needed", ["tecDST_TAG_NEEDED", "tesSUCCESS:created"],
        [tag.create("alice", "bob", 1_000_000, 3600, pub),
         tag.create("alice", "bob", 1_000_000, 3600, pub, dest_tag=7)])
    rec("create_expired_cancel_after", "tecEXPIRED",
        fresh().create("alice", "bob", 1_000_000, 3600, pub,
                       cancel_after=500, close_time=1000))
    # Finding: preflight 186-197 has no settle-delay range check.
    zero = fresh()
    rec("invalid_settle_delay_zero_not_rejected_in_preflight",
        "tesSUCCESS:created",
        zero.create("alice", "bob", 1_000_000, 0, pub))

    # --- Fund ---
    led = fresh(); led.create("alice", "bob", 20_000_000, 3600, pub)
    ch = next(iter(led.channels.values()))
    rec("fund_valid", "tesSUCCESS:funded:amount=25000000",
        led.fund("alice", ch.key, 5_000_000))
    rec("fund_non_owner", "tecNO_PERMISSION",
        led.fund("bob", ch.key, 1_000_000))
    rec("fund_no_entry", "tecNO_ENTRY",
        led.fund("alice", "00" * 32, 1_000_000))
    rec("fund_bad_expiration_below_settle_delay", "temBAD_EXPIRATION",
        led.fund("alice", ch.key, 1_000_000, expiration=2000, close_time=1000))
    rec("fund_expiration_at_minimum_ok", "tesSUCCESS:funded:amount=26000000",
        led.fund("alice", ch.key, 1_000_000, expiration=4600, close_time=1000))

    # --- Claim ---
    led = fresh(); led.create("alice", "bob", 20_000_000, 3600, pub)
    ch = next(iter(led.channels.values()))
    sig = sign(pub, ch.key, 8_000_000)
    rec("claim_valid_signed", "tesSUCCESS:claimed:balance=8000000",
        led.claim("bob", ch.key, balance=8_000_000, signature=sig, pubkey=pub))
    rec("claim_pays_delta_only", 58_000_000, led.accounts["bob"]["balance"])
    rec("claim_over_amount", "tecUNFUNDED_PAYMENT",
        led.claim("bob", ch.key, balance=21_000_000,
                  signature=sign(pub, ch.key, 21_000_000), pubkey=pub))
    rec("claim_wrong_signature", "temBAD_SIGNATURE",
        led.claim("bob", ch.key, balance=9_000_000,
                  signature=sign(pub, ch.key, 10_000_000), pubkey=pub))
    rec("claim_dst_without_signature", "temBAD_SIGNATURE",
        led.claim("bob", ch.key, balance=9_000_000))
    rec("claim_wrong_pubkey", "temBAD_SIGNER",
        led.claim("bob", ch.key, balance=9_000_000,
                  signature=sign(b"mallory", ch.key, 9_000_000),
                  pubkey=b"mallory"))
    rec("claim_not_above_paid_balance", "tecUNFUNDED_PAYMENT",
        led.claim("bob", ch.key, balance=8_000_000,
                  signature=sign(pub, ch.key, 8_000_000), pubkey=pub))
    rec("claim_third_party", "tecNO_PERMISSION",
        led.claim("carol", ch.key, balance=9_000_000,
                  signature=sign(pub, ch.key, 9_000_000), pubkey=pub))
    rec("claim_close_and_renew_both", "temMALFORMED",
        led.claim("alice", ch.key, flags=("tfClose", "tfRenew")))
    rec("claim_balance_above_authorized_amount", "temBAD_AMOUNT",
        led.claim("bob", ch.key, balance=9_000_000, amount=8_000_000,
                  signature=sign(pub, ch.key, 8_000_000), pubkey=pub))
    rec("claim_signature_without_pubkey", "temMALFORMED",
        led.claim("bob", ch.key, balance=9_000_000, signature=sig))

    # --- Close / expiry / duplicate ---
    led = fresh(); led.create("alice", "bob", 20_000_000, 3600, pub)
    ch = next(iter(led.channels.values()))
    led.claim("bob", ch.key, balance=8_000_000,
              signature=sign(pub, ch.key, 8_000_000), pubkey=pub)
    rec("close_by_src_sets_settle_expiration",
        "tesSUCCESS:close-requested:expiration=4600",
        led.claim("alice", ch.key, flags=("tfClose",), close_time=1000))
    rec("renew_by_dst_rejected", "tecNO_PERMISSION",
        led.claim("bob", ch.key, flags=("tfRenew",), close_time=1100))
    rec("renew_by_src_clears_expiration", "tesSUCCESS:claimed:balance=8000000",
        led.claim("alice", ch.key, flags=("tfRenew",), close_time=1100))
    rec("close_by_dst_immediate_refund_and_owner_count",
        "tesSUCCESS:closed:refund=12000000:owner_count=0",
        led.claim("bob", ch.key, flags=("tfClose",), close_time=1200))
    rec("duplicate_claim_on_closed_channel", "tecNO_TARGET",
        led.claim("bob", ch.key, balance=9_000_000,
                  signature=sign(pub, ch.key, 9_000_000), pubkey=pub))

    led = fresh()
    led.create("alice", "bob", 20_000_000, 3600, pub, cancel_after=2000)
    ch = next(iter(led.channels.values()))
    rec("post_expiry_claim_closes_and_refunds",
        "tesSUCCESS:closed:refund=20000000:owner_count=0",
        led.claim("bob", ch.key, balance=5_000_000,
                  signature=sign(pub, ch.key, 5_000_000), pubkey=pub,
                  close_time=2000))

    led = fresh(); led.create("alice", "bob", 20_000_000, 3600, pub)
    ch = next(iter(led.channels.values()))
    led.claim("bob", ch.key, balance=20_000_000,
              signature=sign(pub, ch.key, 20_000_000), pubkey=pub)
    rec("close_dry_channel_immediate",
        "tesSUCCESS:closed:refund=0:owner_count=0",
        led.claim("alice", ch.key, flags=("tfClose",), close_time=1000))

    # --- Amendment gates ---
    led = fresh(); led.create("alice", "bob", 20_000_000, 3600, pub)
    ch = next(iter(led.channels.values()))
    led.rules["featureCredentials"] = False
    rec("amendment_blocked_credentials", "amendment-blocked:featureCredentials",
        led.claim("bob", ch.key, balance=1_000_000,
                  signature=sign(pub, ch.key, 1_000_000), pubkey=pub,
                  credential_ids=True))
    rec("amendment_blocked_invalid_flag_fix1543", "temINVALID_FLAG",
        led.claim("alice", ch.key, flags=("tfBogus",)))

    # --- Authorization message digest (full SHA-256) ---
    msg = auth_message(ch.key, 8_000_000)
    rec("auth_message_sha256_full",
        hashlib.sha256(msg).hexdigest(),
        hashlib.sha256(b"CLM\x00" + bytes.fromhex(ch.key)
                       + struct.pack(">q", 8_000_000)).hexdigest())

    return {"pinned_commit": "0085a1ff885d6a446369cf73a4430f75af22be55",
            "auth_message_sha256": hashlib.sha256(msg).hexdigest(),
            "cases": cases,
            "overall_pass": all(c["pass"] for c in cases)}


def main():
    result = run()
    print(json.dumps(result, indent=2, sort_keys=True))
    if not result["overall_pass"]:
        print("HARNESS ABORT", file=sys.stderr)
        return 1
    print("HARNESS PASS: all %d cases passed" % len(result["cases"]),
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
