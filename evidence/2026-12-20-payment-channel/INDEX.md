# Index — 2026-12-20 payment-channel

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Every claim in REPORT.md maps to a pinned citation or a harness case
(`harness/model.py`, output in `logs/harness.json` / `logs/harness.log`).

| Claim | Source / case | Label |
|---|---|---|
| create amount/dst-is-src/pubkey validation | PayChan.cpp:188-195; create_bad_amount, create_dst_is_src, create_bad_pubkey | verified |
| no settle-delay floor in preflight (F1) | PayChan.cpp:186-197; invalid_settle_delay_zero_not_rejected_in_preflight | verified |
| create reserve + owner count (F4) | PayChan.cpp:211-218, 323-324; Fees.h:49-52; create_insufficient_reserve, create_unfunded, create_owner_count_and_sequester | verified (amounts modelled) |
| destination checks | PayChan.cpp:225-237; create_no_dst, create_disallow_incoming, create_dest_tag_needed | verified |
| expired CancelAfter on create | PayChan.cpp:266-270; create_expired_cancel_after | verified |
| fund owner-only / missing channel | PayChan.cpp:359-360, 378-379; fund_no_entry, fund_non_owner | verified |
| fund expiration vs settle delay | PayChan.cpp:380-391; fund_bad_expiration_below_settle_delay, fund_expiration_at_minimum_ok | verified |
| fund top-up | PayChan.cpp:418-422; fund_valid | verified |
| credential amendment gate | PayChan.cpp:430-434; amendment_blocked_credentials | verified |
| flag mask fix1543 | PayChan.cpp:437-441; TxFlags.h:134-136; amendment_blocked_invalid_flag_fix1543 | verified |
| claim balance/amount/flags validation | PayChan.cpp:448-462; claim_balance_above_authorized_amount, claim_close_and_renew_both | verified |
| signature preflight + auth message | PayChan.cpp:465-487; PayChan.h:30-39; HashPrefix.h:87; claim_wrong_signature, claim_signature_without_pubkey, auth_message_sha256_full | verified mechanism, modelled primitive |
| closed-channel claim | PayChan.cpp:516-517; duplicate_claim_on_closed_channel | verified |
| lazy expiry forfeits claim (F2) | PayChan.cpp:526-534; post_expiry_claim_closes_and_refunds | verified |
| third-party claim | PayChan.cpp:536-537; claim_third_party | verified |
| dst signature / signer match | PayChan.cpp:545-552; claim_dst_without_signature, claim_wrong_pubkey | verified |
| over-amount / monotonic balance (F3) | PayChan.cpp:554-559; claim_over_amount, claim_not_above_paid_balance | verified |
| delta payment | PayChan.cpp:577-585; claim_valid_signed, claim_pays_delta_only | verified |
| renew owner-only | PayChan.cpp:589-595; renew_by_dst_rejected, renew_by_src_clears_expiration | verified |
| close semantics | PayChan.cpp:598-613; close_by_src_sets_settle_expiration, close_by_dst_immediate_refund_and_owner_count, close_dry_channel_immediate | verified |
| closeChannel refund/owner-count | PayChan.cpp:116-167; close_by_dst_immediate_refund_and_owner_count | verified |
| deposit-auth / pseudo-account / credential validity | PayChan.cpp:240-254, 498-510, 565-575 | documented-only |
| live execution, production timing | — | unproven |

Files: REPORT.md, INDEX.md, harness/model.py, logs/harness.json,
logs/harness.log, clean-clone-transcript.txt, MANIFEST.sha256.
CI: ../../.github/workflows/ci.yml and tamper-abort.yml.
