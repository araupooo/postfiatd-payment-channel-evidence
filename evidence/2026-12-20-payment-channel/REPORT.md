# Postfiatd payment-channel lifecycle evidence pack

Date: 2026-12-20. Pinned postfiatd commit
`0085a1ff885d6a446369cf73a4430f75af22be55`.
Labels: **verified** (pinned source text + runnable model case),
**documented-only** (source comment/header text, no model case),
**modelled** (stand-in mechanism, not the wire/ledger implementation),
**unproven** (not established by this pack).

All citations are `src/xrpld/app/tx/detail/PayChan.cpp` at the pinned
commit unless another path is given. Line numbers were read from a local
checkout of the pinned commit.

## Protocol map

### PaymentChannelCreate

| Area | Source | Rule | Label |
|---|---|---|---|
| amount validation | PayChan.cpp:188-189 | non-XRP or amount <= 0 -> `temBAD_AMOUNT` | verified |
| destination is source | PayChan.cpp:191-192 | account == destination -> `temDST_IS_SRC` | verified |
| public key type | PayChan.cpp:194-195 | unrecognized key type -> `temMALFORMED` | verified |
| settle delay | PayChan.cpp:186-197 | preflight contains **no settle-delay range check**; a zero settle delay passes preflight (finding F1) | verified |
| reserve | PayChan.cpp:211-218; `include/xrpl/protocol/Fees.h:49-52` | reserve = base + (ownerCount+1)*increment; balance < reserve -> `tecINSUFFICIENT_RESERVE`; balance < reserve+amount -> `tecUNFUNDED` | verified |
| destination checks | PayChan.cpp:225-255 | missing destination -> `tecNO_DST`; `lsfDisallowIncomingPayChan` under `featureDisallowIncoming` -> `tecNO_PERMISSION`; `lsfRequireDestTag` without tag -> `tecDST_TAG_NEEDED`; pseudo-account destination -> `tecNO_PERMISSION` | verified (pseudo-account branch documented-only in model) |
| expired CancelAfter | PayChan.cpp:266-270 | under `fixPayChanCancelAfter`, CancelAfter already passed -> `tecEXPIRED` | verified |
| ledger entry | PayChan.cpp:284-300 | amount sequestered, paid balance starts at zero, settle delay / public key / CancelAfter / tags stored | verified |
| owner directory + owner count | PayChan.cpp:302-325 | owner-dir insert (recipient dir under `fixPayChanRecipientOwnerDir`), owner balance debited, owner count +1 | verified |

### PaymentChannelFund

| Area | Source | Rule | Label |
|---|---|---|---|
| amount validation | PayChan.cpp:348-349 | amount <= 0 -> `temBAD_AMOUNT` | verified |
| missing channel | PayChan.cpp:359-360 | unknown channel -> `tecNO_ENTRY` | verified |
| expired channel | PayChan.cpp:367-376 | touching a channel at/after CancelAfter or Expiration closes it and refunds the remainder | verified (via claim path case) |
| owner only | PayChan.cpp:378-379 | non-owner funding -> `tecNO_PERMISSION` | verified |
| expiration extension | PayChan.cpp:380-391 | new expiration below closeTime+settleDelay (or below existing earlier expiration) -> `temBAD_EXPIRATION` | verified |
| reserve/funds | PayChan.cpp:401-408 | reserve at current owner count; `tecINSUFFICIENT_RESERVE` / `tecUNFUNDED` | verified (create path case) |
| top-up | PayChan.cpp:418-422 | channel amount increases, owner balance debited; no owner-count change | verified |

### PaymentChannelClaim

| Area | Source | Rule | Label |
|---|---|---|---|
| credential gate | PayChan.cpp:430-434 | CredentialIDs present without `featureCredentials` -> amendment-blocked | verified |
| flag mask | PayChan.cpp:437-441; `include/xrpl/protocol/TxFlags.h:134-136` | under `fix1543` only `tfRenew`/`tfClose` (+universal) allowed | verified |
| balance/amount validation | PayChan.cpp:448-456 | non-positive balance/amount, or balance > authorized amount -> `temBAD_AMOUNT` | verified |
| close+renew | PayChan.cpp:461-462 | both flags -> `temMALFORMED` | verified |
| signature preflight | PayChan.cpp:465-487 | signature without public key/balance -> `temMALFORMED`; authorization message is prefix + channel key + drops (`include/xrpl/protocol/PayChan.h:30-39`, prefix `HashPrefix.h:87`); bad signature -> `temBAD_SIGNATURE` | verified mechanism; signature primitive modelled |
| missing channel | PayChan.cpp:516-517 | unknown/closed channel -> `tecNO_TARGET` | verified |
| expired channel | PayChan.cpp:526-534 | claim at/after CancelAfter/Expiration closes channel, refunds remainder, claim itself not paid | verified |
| third party | PayChan.cpp:536-537 | claimant neither source nor destination -> `tecNO_PERMISSION` | verified |
| destination needs signature | PayChan.cpp:545-546 | destination claiming a balance without signature -> `temBAD_SIGNATURE` | verified |
| signer key match | PayChan.cpp:548-552 | supplied public key != channel public key -> `temBAD_SIGNER` | verified |
| over-amount / not-increasing | PayChan.cpp:554-559 | requested balance > channel amount, or <= already-paid balance -> `tecUNFUNDED_PAYMENT` | verified |
| delta payment | PayChan.cpp:577-585 | destination credited only requested-minus-already-paid delta; paid balance is monotonic | verified |
| renew | PayChan.cpp:589-595 | `tfRenew` owner-only (`tecNO_PERMISSION` otherwise), clears expiration | verified |
| close | PayChan.cpp:598-613 | destination close or fully-paid ("dry") channel closes immediately; source close sets expiration = closeTime+settleDelay if earlier than current | verified |
| closeChannel | PayChan.cpp:116-167 | removes owner-dir entries, refunds amount-minus-paid to source, owner count -1, erases ledger entry | verified |

## Findings

- **F1 (verified): no settle-delay floor in preflight.** `PayChanCreate::preflight`
  (186-197) checks amount, destination-is-source, and public-key type only.
  A zero settle delay is accepted by the model exactly as the pinned text
  reads, which makes a source-initiated close effectively immediate
  (expiration = closeTime + 0, PayChan.cpp:604-606) and removes the
  recipient's window to present a superior claim. The settle-delay
  constraint only bites later, on Fund expiration extension (380-391).
  Case: `invalid_settle_delay_zero_not_rejected_in_preflight`.
- **F2 (verified): expiry is lazy and claim-forfeiting.** Nothing closes a
  channel at CancelAfter/Expiration by itself; the next Fund/Claim touching
  it closes it and refunds the remainder instead of processing the claim
  (367-376, 526-534). A destination claim presented at/after expiry is not
  paid even with a valid signature. Case:
  `post_expiry_claim_closes_and_refunds`.
- **F3 (verified): paid balance is strictly monotonic.** A claim at or below
  the already-paid balance fails `tecUNFUNDED_PAYMENT` (557-559), so replay
  of an older authorization cannot double-pay; only the delta moves
  (577-585). Cases: `claim_not_above_paid_balance`, `claim_pays_delta_only`.
- **F4 (verified): reserve is charged on create, not on fund.** Create
  reserves for ownerCount+1 (211-212) and increments owner count (324);
  Fund reserves at the current owner count (401-402) and does not change
  it. Close refunds amount-minus-paid and decrements owner count (158-162).
  Cases: `create_owner_count_and_sequester`,
  `close_by_dst_immediate_refund_and_owner_count`.

## Negative cases covered by the harness

Invalid settle delay (zero, F1), over-amount claim, wrong signature,
destination claim without signature, wrong signer key, duplicate claim on a
closed channel, post-expiry claim, insufficient reserve, unfunded create,
amendment-blocked credential/flag cases, third-party claim, close+renew
flags, balance above authorized amount, non-owner fund, fund expiration
below settle-delay minimum, disallowed-incoming destination, missing
destination tag. Full list with expected/actual in `logs/harness.json`.

## What this does not prove

- Live ledger execution: no node was run, no transaction was submitted, no
  funds moved. **Unproven.**
- Real signature verification: the harness uses a SHA-256 stand-in for the
  secp256k1/Ed25519 check at PayChan.cpp:486; only the authorization-message
  construction (PayChan.h:30-39) is reproduced, and its full SHA-256 is
  printed in the harness output. **Modelled.**
- Exact reserve amounts: base/increment values in the harness are modelled
  drops; only the formula (Fees.h:49-52) is pinned. **Modelled.**
- Deposit-authorization and pseudo-account branches (PayChan.cpp:240-254,
  565-575) and credential validity (498-510) are read from pinned text but
  have no model case. **Documented-only.**
- Production timing/close-time behavior and amendment activation state on
  any live network. **Unproven.**

## Reproduction

```sh
python3 harness/model.py            # JSON on stdout, PASS line on stderr
sha256sum -c MANIFEST.sha256        # from this evidence directory
```

CI (`.github/workflows/ci.yml`) runs the harness, verifies the manifest,
checks one-byte tamper detection, and repeats both from a clean clone at
the exact commit. `.github/workflows/tamper-abort.yml` is the separate
expected-failure run: it tampers one byte and then runs manifest
verification, which must fail.
