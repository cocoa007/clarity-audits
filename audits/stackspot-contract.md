# StackSpot Smart Contract Audit Report

**Repository:** https://github.com/Zeus-Adin/stackspot-contract/tree/main/mainnet  
**Date:** 2026-02-21  
**Auditor:** cocoa007 (AI-assisted)  
**Language:** Clarity (Stacks blockchain)

---

## Contract Overview

StackSpot is a pooled stacking (PoX) lottery platform on Stacks. Users join "pots" by depositing STX, which gets delegated to a stacking pool. After the stacking cycle, sBTC yield is distributed: a winner gets ~90%, with cuts to the pot starter, claimer, pot owner, and platform.

### Contracts Audited

| Contract | Purpose |
|---|---|
| **stackspot-admin** | Admin role management; controls who can deploy pots |
| **stackspot-audited-contracts** | Whitelist of audited pot contracts for delegation |
| **stackspot-distribute** | Handles STX refunds and sBTC reward distribution |
| **stackspot-registry** | Event logging for pot registrations |
| **stackspot-trait** | Trait definition for pot contracts |
| **stackspot-vrf** | Pseudo-random number generation for winner selection |
| **stackspot-winners** | Event logging for winners |
| **stackspots** | Main contract: NFT pot registry, minting, dispatch routing |
| **stackspot-jackpot** (published) | Pot instance: join, start, cancel, claim logic |

---

## Findings

### CRITICAL

#### C-1: VRF Winner Selection is Manipulable by Claimer

**File:** `stackspot-vrf.clar`, used in `stackspot-jackpot.clar:claim-pot-reward`

The VRF uses `tx-sender` as part of the randomness seed:

```clarity
(define-public (get-random-uint-at-block (blockHeight uint))
  (let (
      (stacks-block-hash (unwrap! (get-stacks-block-info? header-hash (- blockHeight u1)) ERR_NOT_FOUND))
      (senders-principal-hash (unwrap! (to-consensus-buff? tx-sender) ERR_NOT_FOUND))
      (merged-buff (concat stacks-block-hash senders-principal-hash))
      (merged-sha256 (sha256 merged-buff))
```

Anyone can call `claim-pot-reward`. The random index depends on `tx-sender` and `stacks-block-height`. An attacker can:
1. Pre-compute which `tx-sender` principal would win at a given block height
2. Call `claim-pot-reward` from the address that produces a favorable random index
3. Use multiple addresses to try different block heights until one wins

**Impact:** Complete bypass of fair winner selection. Attacker can guarantee winning.

**Recommendation:** Remove `tx-sender` from the VRF seed. Use only block hashes, or better yet, use a commit-reveal scheme or an external VRF oracle.

---

#### C-2: Winner Selection Uses `stacks-block-height` Known at Execution Time

**File:** `stackspot-jackpot.clar`

```clarity
(define-private (get-random-index (participant-count uint))
    (let (
            (vrf-random-digit (unwrap! (contract-call? ... get-random-uint-at-block stacks-block-height) ERR_NOT_FOUND))
        )
        (ok (mod vrf-random-digit participant-count))
    )
)
```

The VRF reads `header-hash` of `stacks-block-height - 1`, which is known when the transaction executes. A miner or sophisticated attacker can choose whether to include the claim transaction based on the outcome.

**Impact:** Miners can selectively include/exclude transactions to manipulate the winner.

**Recommendation:** Use a commit-reveal pattern: commit to claiming in block N, reveal/execute in block N+1 using block N's hash.

---

### HIGH

#### H-1: Off-by-One in Max Participants Check

**File:** `stackspot-jackpot.clar:delegate-to-pot`

```clarity
(asserts! (<= index-participants max-participants)
    ERR_MAX_PARTICIPANTS_REACHED
)
```

`index-participants` is 0-indexed (`last-participant` starts at 0). With `max-participants = 100` and `total-max-participants = 100`, this allows 101 participants (indices 0–100). The participant list in the trait is capped at `(list 100 ...)`, so the 101st participant would be silently dropped from `get-pot-participants`, making them unable to win but their STX is still locked.

**Impact:** 101st participant loses funds with no chance of winning.

**Recommendation:** Change to `(asserts! (< index-participants max-participants) ...)`.

---

#### H-2: Primary Admin Cannot Be Removed or Changed

**File:** `stackspot-admin.clar`

```clarity
(define-constant primary-admin tx-sender)
```

The `primary-admin` is hardcoded as the deployer and can never be changed. If the deployer key is compromised, the attacker permanently controls admin management. The `update-public-pot-deploy-status` function checks the `admins` map but not `primary-admin`, while `add-update-admin-status` only checks `primary-admin`.

**Impact:** No admin key rotation possible; single point of failure.

**Recommendation:** Use a `data-var` for the primary admin with a transfer function.

---

#### H-3: Rounding Errors Can Leave Dust in Treasury / Cause Underpayment

**File:** `stackspot-distribute.clar:dispatch-rewards`

```clarity
(pot-fee (/ (* pot-yield u5) u100))
(platform-royalty-reward (/ (* pot-yield u1) u100))
(pot-starter-reward (/ (* pot-yield u2) u100))
(claimer-reward (/ (* pot-yield u2) u100))
(winner-reward (- pot-yield platform-royalty-reward pot-fee pot-starter-reward claimer-reward))
```

Integer division truncates. For small `pot-yield` values, the winner gets more than intended because truncated fees are subtracted from the total. For example, if `pot-yield = 9`, all percentage-based values are 0, and the winner gets everything. This is minor but inconsistent with stated percentages.

More critically, the jackpot contract (`claim-pot-reward`) calculates rewards differently:
```clarity
(pot-starter-reward (if (> pot-yield u0) (* (/ pot-yield u100) u2) u0))
```
This uses `(* (/ pot-yield u100) u2)` which truncates MORE than `(/ (* pot-yield u2) u100)`. The two contracts compute different values for the same rewards, but only `dispatch-rewards` in `stackspot-distribute` does the actual transfers. The jackpot's local calculations are only used for printing, so this is cosmetic but confusing.

**Impact:** Misleading event logs; potential dust locked in treasury.

**Recommendation:** Centralize reward calculation; use consistent formulas.

---

#### H-4: No Re-entrancy Guard on `claim-pot-reward` State Changes

**File:** `stackspot-jackpot.clar:claim-pot-reward`

The function sets `pot-claimer-principal` and `winners-values` BEFORE calling external contracts (`dispatch-principals`, `dispatch-rewards`). If those external calls fail, the state is already modified. While Clarity's atomic transactions revert on error, the concern is that `winners-values` is set before the VRF result is used — and the same function can potentially be called again if the first attempt partially fails and state is left inconsistent.

More importantly: **there is no guard preventing `claim-pot-reward` from being called multiple times**. After successful execution, `locked` remains `true` and `validate-can-claim-pot` still returns `true`. A second call would attempt to transfer rewards again (which would fail due to zero balance, but wastes gas and emits confusing events).

**Impact:** Potential double-claim attempt; no explicit single-claim guard.

**Recommendation:** Add a `claimed` boolean that's checked and set in `claim-pot-reward`.

---

### MEDIUM

#### M-1: `cancel-pot` Allows Anyone to Cancel

**File:** `stackspot-jackpot.clar:cancel-pot`

```clarity
(define-public (cancel-pot (pot-contract <stackspot-trait>))
    (begin
      (asserts! (not (var-get locked)) ERR_POT_ALREADY_STARTED)
      (asserts! (> burn-block-height (+ (default-to burn-block-height (var-get first-user-joined)) MORE_THAN_ONE_CYCLE)) ERR_TOO_EARLY)
      (asserts! (is-eq (contract-of pot-contract) pot-treasury-address) ERR_ADMIN_ONLY)
```

There is no check on `tx-sender`. Anyone can cancel a pot after the timeout period, not just the admin. The error constant `ERR_ADMIN_ONLY` is misleading — it's only checking the contract argument, not the caller.

**Impact:** Griefing — anyone can cancel pots after the timeout, even if participants want to wait longer.

**Recommendation:** Add `(asserts! (is-eq tx-sender pot-admin) ERR_ADMIN_ONLY)` or allow only participants/admin.

---

#### M-2: `dispatch-principals` Refunds from `tx-sender` (Contract Principal)

**File:** `stackspot-distribute.clar:dispatch-principals`

```clarity
(try! (stx-transfer-memo? principal-amount tx-sender participant ...))
```

Here `tx-sender` is the pot treasury (the contract itself via `as-contract`). The function iterates through participants and transfers `principal-amount` (the amount each participant deposited). If the contract's STX balance is insufficient to cover all refunds (e.g., due to partial stacking unlock), earlier participants get refunded and later ones don't — the transaction reverts entirely due to `fold` + `try!`.

**Impact:** If treasury balance < total deposits (possible after stacking), the entire refund fails atomically. No partial refunds possible.

**Recommendation:** Consider handling partial refund scenarios; document that full balance must be available.

---

#### M-3: `mint` Function is Public and Callable Externally

**File:** `stackspots.clar:mint`

```clarity
(define-public (mint (recipient principal))
```

While `mint` checks that recipient is a contract and tx-sender isn't the platform treasury, it doesn't check that the caller is `register-pot`. Anyone can call `mint` directly, paying the fee to mint an NFT for any contract principal. This bypasses the `register-pot` validation flow (admin/deploy permission check).

**Impact:** Unauthorized pot NFT minting; bypasses `can-deploy-pot` check.

**Recommendation:** Make `mint` private or add `(asserts! (is-eq contract-caller (as-contract tx-sender)) ...)`.

---

#### M-4: `validate-can-claim-pot` in VRF Missing `true` Return

**File:** `stackspot-jackpot.clar`

```clarity
(define-read-only (validate-can-claim-pot)
    (let (...)
        (asserts! (> burn-block-height reward-release) false)
    )
)
```

This function returns `false` on failure but has no explicit `true` return. In Clarity, `asserts!` in a read-only returns the throw-value on failure; if it passes, the function returns the last expression's value, which is `true` (the result of the successful assert). This works but is fragile and unclear.

**Impact:** Low — works correctly but confusing code.

---

#### M-5: No Post-Conditions on sBTC Transfers

**File:** `stackspot-distribute.clar`

The contract transfers sBTC tokens via `dispatch-rewards-with-sbtc` but there are no post-conditions enforced at the contract level. Post-conditions are typically set by the transaction sender, but since these calls happen via `as-contract`, the contract itself is the sender. Without contract-level post-conditions, the exact amounts transferred rely entirely on the correctness of the arithmetic.

**Impact:** If arithmetic is wrong, more tokens than intended could be transferred.

**Recommendation:** Document expected post-conditions for front-end/caller to set.

---

### LOW

#### L-1: `update-public-pot-deploy-status` Excludes Primary Admin

**File:** `stackspot-admin.clar`

```clarity
(define-public (update-public-pot-deploy-status (enable bool)) 
    (begin
        (asserts! (default-to false (map-get? admins tx-sender)) ERR_UNAUTHORIZED)
```

This checks the `admins` map but `primary-admin` is not guaranteed to be in it at runtime if they remove themselves. However, the initialization at the bottom adds `tx-sender` to the map, so this is fine as deployed. But if the primary admin removes themselves via `add-update-admin-status`, they lose this capability.

**Impact:** Minor admin UX issue.

---

#### L-2: Hardcoded Platform/Pool Addresses

**Files:** Multiple contracts

Platform treasury (`SM2X6FPWK6746NDDAS21DVS17KQWWNFEK05V8SP20`), pool contract (`SPMPMA1V6P430M8C91QS1G9XJ95S59JS1TZFZ4Q4.pox4-multi-pool-v1`), and sBTC contract addresses are hardcoded as constants. If any of these need to change (e.g., sBTC contract upgrade), all contracts must be redeployed.

**Impact:** No upgradeability for external dependencies.

**Recommendation:** Consider using a registry pattern for external contract references.

---

#### L-3: NFT Transfer Permanently Disabled

**File:** `stackspots.clar`

```clarity
(define-public (transfer (token-id uint) (sender principal) (recipient principal))
    (begin
        (asserts! false ERR_NOT_PERMITTED)
        (nft-transfer? stackpot-pot token-id sender recipient)
    )
)
```

NFTs are non-transferable by design. This is intentional but means pot ownership can never be transferred. Noted for awareness.

---

#### L-4: `generate-list` Limited to 100 Elements

**File:** `stackspot-vrf.clar`

```clarity
(define-constant LIST_UINT (list u0 u1 ... u99))
(define-read-only (generate-list (start uint) (length uint))
  (slice? LIST_UINT start length)
)
```

This caps participant enumeration at 100, which matches `total-max-participants`. But if `max-participants` is ever increased, this would silently truncate the participant list.

---

### INFORMATIONAL

#### I-1: Unused Error Constants
Several error constants are defined but never used (e.g., `ERR_INVALID_ADDRESS`, `ERR_INVALID_POT`, `ERR_INSUFFICIENT_POT_BALANCE` in jackpot). Dead code increases surface area for confusion.

#### I-2: Inconsistent Error Code Scheme
Error codes overlap across contracts (e.g., `ERR_UNAUTHORIZED` is `u1101` in most but different semantics). Consider a unified error code registry.

#### I-3: Excessive `print` Statements
Many print statements include large data structures. On-chain events are useful for indexing but increase transaction costs. The VRF contract prints on every fold iteration (16 times per call), which is particularly wasteful.

#### I-4: `-e` Artifact at End of Files
All contract files end with `-e` which appears to be a shell artifact, not part of the Clarity code. If deployed with this, it would cause a parse error. Verify deployed versions don't include this.

#### I-5: `stackspot-jackpot` References Mainnet Addresses
The published jackpot contract references `SP7FSE31MWSJJFTQBEQ1TT6TF3G4J6GDKE81SWD9` for all platform contracts and `SP000000000000000000002Q6VF78.pox-4` for PoX — these are mainnet addresses. The `stackspot-distribute` contract references the same PoX contract. Ensure consistency between testnet and mainnet deployments.

#### I-6: Missing `pot-name`, `pot-type` etc. Constants in Jackpot Template
The `claim-pot-reward` print statement references `pot-name`, `pot-type`, `pot-cycle`, `pot-min-amount`, `pot-max-participants`, and `origin-contract-sha-hash` as if they're constants, but they're not visible in the published file. These must be injected during pot deployment (template contract). If missing, deployment would fail.

---

## Summary & Risk Assessment

| Severity | Count |
|---|---|
| Critical | 2 |
| High | 4 |
| Medium | 5 |
| Low | 4 |
| Informational | 6 |

### Overall Risk: **HIGH**

The most significant risk is the **manipulable VRF** (C-1, C-2). The winner selection mechanism is fundamentally broken — an attacker with multiple addresses can compute which one wins at any given block and call `claim-pot-reward` from that address. This defeats the entire purpose of the lottery.

The **off-by-one participant bug** (H-1) can cause the 101st participant to lose funds. The **lack of a re-claim guard** (H-4) and **publicly callable mint** (M-3) are additional significant concerns.

The overall architecture is reasonable — separation of concerns between admin, distribution, registry, and pot instances is good. Access control patterns are mostly correct (checking `contract-caller` and `tx-sender` appropriately). The use of `as-contract` for treasury operations is correct.

### Recommendations Priority

1. **Fix VRF immediately** — remove `tx-sender` from seed, implement commit-reveal
2. **Fix off-by-one** — change `<=` to `<` in participant check
3. **Add claimed guard** — prevent double `claim-pot-reward` calls
4. **Make `mint` private** or add caller restriction
5. **Restrict `cancel-pot`** to admin/participants only
6. **Add primary admin rotation** capability
