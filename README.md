# Menese Shielded Ledger; Hivemind

A shielded token pool that runs entirely on the Internet Computer. Groth16 proofs are verified
inside the canister, in Motoko; notes and keys never leave the user's browser; private lookups
are answered by a ledger that never learns the question.

The whole system is **open source under the MIT licence** — the coordinator, the contributor
client, the circuits, the in-canister verifier, and every gate that checks them.

## The shielded ledger is live

The ledger runs on Internet Computer mainnet, with ICP as its token:

| Canister | ID |
|---|---|
| shielded ledger (ICP) | `3pwrb-oiaaa-aaaao-bbqba-cai` |
| shielded ledger (ckBTC) | `g5hy5-3yaaa-aaaao-bbsea-cai` |
| shielded directory | `3gv25-yaaaa-aaaao-bbqaq-cai` |

- **Shield** ICP into a private balance, **send** privately to anyone who has turned on a private
  balance, or send a **claimable payment** the recipient picks up later. **Unshield** back to any
  ICP account.
- **Fees**, enforced by the ledger itself for every app that uses it: shielding is free (only the
  ICP ledger's own fees apply); a private send costs 0.1 ICP; an unshield costs the ICP network fee
  plus 0.3% of the amount.
- **The verifying keys are frozen.** They are the keys produced by the ceremony below, and the
  ledger can never switch to other keys. `ceremony-launch-p14/final/README.md` shows how to check
  this against the chain yourself.

### The source of each module

Each tag below holds the source that builds one module; `dfx canister info <id> --network ic`
reports the live hash. Build with `mops install`, then the command shown.

| Tag | Module | sha256 | Build |
|---|---|---|---|
| `3pwrb-live-f8c99f92` | ICP ledger, as live | `f8c99f927f8441835ce96be532a469cb3123a243cf5e3460f2ab0ca3b9d67560` | `moc $(mops sources) src/Main.mo --public-metadata candid:service --public-metadata candid:args` |
| `3pwrb-patched-df8453a9` | ICP ledger, fee recipient collects and administrator binds to SNS governance | `df8453a91cda7dc894024219ecfcabdbc1dc6660b37138d551eca4a24e52be6e` | the same |
| `g5hy5-live-961ac2e1` | ckBTC ledger, as live | `961ac2e1eaa3df23c9e952f6c3530e672718f5ecec1b75efcae7d014e76d52b8` | `moc $(mops sources) src/Main.mo --public-metadata candid:service` |
| `g5hy5-patched-4c26e066` | ckBTC ledger, the same two changes | `4c26e0669b33f03679fc9fa11e8aa06e760b4b8beccf54edf601022d8a08014b` | the same |
| `3gv25-live-d65580bc` | shielded directory, as live | `d65580bc55b337f5c5d0ae8cf277e4e3307c7e53eab5006f0790afb06a753dd7` | `moc $(mops sources) src/ShieldedDirectory.mo --public-metadata candid:service` |
| `3gv25-patched-b052e46a` | shielded directory, administrator binds to SNS governance | `b052e46a1c54043a985e4f92352f04684f123622ad86232764d4ae4a9c4f0771` | the same |

The ICP ledger's tags are on the `icp-pool` branch; the ckBTC ledger's and the directory's are on `main`.

Both ledgers have since been upgraded by DAO proposal: to the hardening release (MPV proposals 8
and 9), then to the receive release (MPV proposals 12 and 13), then to the tree checkpoint release
(MPV proposals 18 and 19), which they run today. MPV proposals 21 and 22 propose the anchor release,
which requires a withdrawal to be proven against the ledger's current root. The source of every
release, and the build that reproduces each module, is in
[Menese-Protocol/Menese-Private-Swaps](https://github.com/Menese-Protocol/Menese-Private-Swaps) at
`96c2f4e` (`build.sh`, checked by `verify-build.sh` against `MODULE-HASHES.txt`):

| Module | Release | sha256 (`.wasm.gz`, as installed) |
|---|---|---|
| ICP ledger | hardening | `96eaf303ad2eefb3ddee0c0eabeadf2a49af6ddcf00688ca351f0af4d6d6252e` |
| ICP ledger | receive | `01691ae556383f03f0a664cc1be850536f6bac64fa42f64a22677051b97c904a` |
| ICP ledger | tree checkpoints (live) | `c90ee2069df11d1749dfb66607d28a69c24cedf03976c147747ea1d7e6412f50` |
| ICP ledger | anchor (MPV 21) | `4cd9f5277d21d34d8eed498d93e23dc2b4199463b4a2cc36e6b35599e79c170e` |
| ckBTC ledger | hardening | `a608cb5545c23dfc2818bdf5aed163d7029496d9c92044c0cc58110b12d8622b` |
| ckBTC ledger | receive | `e0af3bc35a3e29ec8abef45fddb5e88e1fdbd17b969ee2c267c3bfd507881d18` |
| ckBTC ledger | tree checkpoints (live) | `ce665aca7e540a10e46b9b5a64fa6aa195da01719d3382d01898a0545d7d4300` |
| ckBTC ledger | anchor (MPV 22) | `d7f0c4ceb936b26f9d91f6334bcc7adcaa86209eb99c2f4a8b15a2b0f3fcdacc` |

Once the SNS that controls them exists, each ledger and the directory hands its administrator
role to that SNS's governance canister by itself, once and for good: a timer checks that SNS
root is the sole controller, that root lists the canister, and that NNS SNS-W lists that SNS.
From then on fees, pools and limits change only by DAO proposal.

## The trusted-setup ceremony is complete

The Phase-2 ceremony closed with **25 honest contributions** and was finalized with a beacon named
in public before the window closed (an ICP ledger block chosen by timestamp, `ceremony-launch-p14/BEACON.md`).
Each contributor sampled a secret in their browser that never left the tab. The final trapdoor is
the product of every contributor's secret, so recovering it would require every one of them:
**a single honest participant makes forgery impossible forever.**

The full record is published in [`ceremony-launch-p14/final/`](ceremony-launch-p14/final/): the
Phase-1 parameters, the complete transcript, the resulting keys, and the finalize log, with the
commands to verify each step.

Nothing here rests on trust that cannot be checked:

- The coordinator receiving contributions is **blackholed** — its controller list is empty, so
  nobody, us included, can upgrade it and rewrite the transcript afterwards.
  Check it: `dfx canister info osqjo-zyaaa-aaaad-agxua-cai --network ic`
- Its binary is **reproducible from this repository**: `coordinator/verify-build.sh` rebuilds it
  from source and matches the deployed module hash.
- The page serves exactly this repository, and nothing extra:
  `scripts/verify-published-page.py` compares every asset the canister publishes against these
  files, in both directions, so a page with one script added fails rather than passing on a subset.
- **So is the client that samples your secret**, which is the one that matters most.
  `demo-frontend/contributor-wasm/verify-build.sh` rebuilds it from source in two checkouts at
  different paths and requires both to match what the page serves.

Every one of those checks, with the exact command and the output you should get, is in
[`docs/REPRODUCING.md`](docs/REPRODUCING.md).

Worth doing anyway, because it is the claim a hash cannot make for you:
`demo-frontend/contributor-wasm/src/lib.rs` is 133 lines, and neither of its two exports returns
your secret. No code on that page can send it anywhere, whatever the surrounding JavaScript does.

Start with [`docs/CEREMONY.md`](docs/CEREMONY.md): the trust model is section 3, the live addresses
and the four checks are section 4, the reproducible builds are section 7, and what this ceremony
does *not* give you is section 8, which is worth reading before the rest.

*The ceremony comes before the money.*

## Try it locally

The repository also runs end to end on a local replica with a test token (`## Running it
yourself`): two browsers, two users, a private transfer, and a live panel showing exactly what a
node provider can and cannot see. `node demo-frontend/verify.mjs` drives that whole story
headless and screenshots every step.

*Privacy you can watch.*

## A note on this repository's history

This repository is the public showcase of the shielded ledger, not its working tree. The
system was built in private repositories whose combined history runs to over 1,200
commits, interleaved with internal infrastructure, review tooling, and audit logs that
are not part of the product. When work lands here it is squashed and committed per
subsystem (circuit, verifier, ledger, ceremony, tests, docs), so the public log reads
as a map of the system rather than a diary of its construction. The commit count here
understates the work behind it, not the verification: every public state passes the
full security gate before it is pushed.

## Why this exists

Every public ledger publishes who paid whom, how much, forever. That is not an acceptable
property for money. A shielded pool changes what gets written: amounts, balances, and the
sender-to-recipient link do not exist in any readable form. Not encrypted and held by someone;
never written at all.

Building this on the Internet Computer carries one constraint most chains do not have: there is
no native pairing precompile. A zero-knowledge verifier has to be written in the canister
language itself, and a full verification has to fit inside a single message's instruction
ceiling. This repository is that verifier, the ledger built around it, the client that proves in
the browser, and a local demo that lets anyone watch it work.

## What is in this repository

- **`src/`**: the shielded ledger canister (Motoko). Verified shield deposits, 2-in/2-out
  confidential transfers, nullifier replay protection, recipient-bound withdrawals reconciled
  against the exact ICRC-1 payout block, certified root publication, opaque `zknote1` ICRC-3
  blocks, a packed per-note detection stream for light-client scanning, and an LWE PIR query
  endpoint.
- **`src/groth16/`**: a complete Groth16 verifier over BLS12-381, written in Motoko. Field
  tower, curve operations, subgroup validation, compressed-point decoding, an inversion-free
  multi-Miller loop, and a cyclotomic final exponentiation. No FFI, no precompile, no host
  function; it runs in-process, inside the ledger's own message.
- **`circuit/`**: the transfer and deposit circuits (arkworks 0.5, Rust), the deterministic
  test-vector generator, and the frozen public fixtures.
- **`verifier-lab/`**: the verifier's independent test batteries; differential tests against a
  pure-`Nat` reference implementation, pinned arkworks oracle vectors, and forgery batteries.
- **`demo-frontend/`**: the reference client and the local demo. All privacy-critical cryptography runs client-side in
  WebAssembly: note secrets, commitment and nullifier derivation, the Merkle tree rebuilt from
  the public commitment log, Groth16 proving, and the PIR client. Shielded keys derive from
  Internet Identity through vetKeys and live only in memory.
- **`soak/`**: the randomized, model-checked PocketIC soak harness. Seeded random operation
  streams over thousands of accounts, an independent block replayer, adversarial injection
  classes, upgrades under load, and a battery of solvency, certification, and leakage audits.
- **`ceremony/`, `coordinator/`**: the multi-party trusted-setup tooling; a coordinator
  canister that never holds a secret, the contributor client, a reproducible contributor
  build, and the transcript verifier.
- **`scripts/security-gate.sh`**: one command that re-runs the full offline security battery.
- **`nns_adapter/`, `tree_oracle/`, `icrc3_oracle/`, `cert_oracle/`, `cross_oracle/`**: the
  certified NNS-to-ICRC-3 adapter and the native Rust oracles the tests compare against,
  including the blst second-implementation Groth16 oracle.

## How the pool works

Value enters the pool as notes. A note is a Poseidon commitment to an amount and its owner's
keys. The ledger publishes commitments and nullifiers; nothing else. A transfer is a Groth16
proof of one statement: two notes I own and have not spent exist in the tree, and the two new
commitments conserve their value. The canister checks the proof with its in-process verifier,
records the nullifiers, appends the new commitments, and learns nothing about amounts, owners,
or which notes were spent.

Withdrawals are bound to their recipient inside the proof. The transfer statement carries eight
public inputs (`anchor, nf1, nf2, cm_out1, cm_out2, fee, v_pub_out, recipient_binding`), so a
withdrawal proof is valid only for the exact ICRC account it names. The canister pays that
account, verifies the exact payout block on the token ledger, and only then finalizes. Change
one byte of any public input, or any of the 192 proof bytes, and verification fails; the
security gate mutates every one of them to prove it.

The transfer statement is hardened to be independently sound: all four conservation terms —
both note values, the fee, and the public output — are range-bound inside the circuit, and the
two input nullifiers are constrained distinct, so a field-wrapped fee/withdrawal amount or the
same note loaded into both input slots is rejected by the R1CS itself, not merely by the
canister's input validation. The pre-hardening statement remains reproducible byte-for-byte in
the circuit crate (`legacy_statement`) because a deployed verifying key of that lineage keeps
verifying it until rotated; the two statements have distinct verifying keys and their proofs
do not cross-verify (proven both ways by the statement-binding battery). The wallet prover
detects which statement a supplied proving key belongs to and assembles the matching witness,
so it works unchanged on either side of a key rotation.

The deposit statement carries one obligation the circuit does not enforce, stated here because
an integrator must uphold it: there is no in-circuit range on the deposit's public amount
`v_pub`. That a shield cannot mint a note worth 2^64 or more rests on the interface — the
ledger types the amount `Nat64` in candid and embeds it with `nat64Field`, so an
out-of-range public input is unrepresentable — and on the transparent leg, which moves
exactly that many ICRC-2 tokens into custody before the note finalizes. Feed the deposit
verifier an amount from a wider type, or skip the paid transparent leg, and the field-wrap
over-issuance the hardened transfer statement closes in-circuit reopens for deposits. The
enforcing seam (`src/Main.mo` `shield`, the `nat64Field(args.value)` embedding) is marked
consensus-critical in source and structurally pinned by `scripts/consensus-seam-guard.sh`,
with the decode behavior exercised by `scripts/consensus-decode-regression.mjs`.

*The proving key never touches a server.*

Proofs are produced in the user's browser. The hardened transfer circuit is 35,637 constraints
(35,506 in the legacy statement, both grown by the domain-tagged Merkle compression) and
proves in seconds in browser WebAssembly; a deposit proves in well under a second.

## Per-transfer fees without a public trail

A visible per-transfer fee payment would put one public token-ledger block next to every
shielded transfer — a timing side channel that partially rebuilds the transfer graph the pool
exists to hide. The ledger instead supports a prepaid fee balance, disabled by default behind
a single admin switch: deposit transparent tokens once into a dedicated fee subaccount over
the same verified ICRC-2 rail the shield leg uses (idempotency intent, memo-tagged block,
crash recovery independent of the ledger's dedup window), and every accepted shielded transfer
then debits the configured rate from the caller's balance as pure canister state — no token
call, no public block, no per-transfer trail. Rejections for insufficient balance happen
before the verifier runs and change nothing. The remainder is withdrawable at any time —
including while the mechanism is disabled, so no funds can ever be stranded — and fee custody
is never commingled with pool custody, keeping the pool's three-way solvency identity intact.
The mechanism's edge battery (zero-rate, exact-boundary, interleaved-race, upgrade,
crash-recovery, flag-off equivalence) is teeth-first: every check is first demonstrated RED
against a planted-defect build.

## Where the keys live

Shielded keys are never written to browser storage.

Sign in with Internet Identity and the shielded keys are derived through the IC's vetKeys: the
directory canister issues a deterministic, principal-bound vetKey, encrypted to a fresh one-use
transport key the browser generates for that session. The browser verifies the encrypted key
and derives the spend and note-opening keys in memory. Close the tab and the keys are gone;
sign in with the same Internet Identity on any device and the identical keys derive again, and
a scan of the public commitment log recovers every note you own; starting from your wallet's
sealed birthday, not from block zero. Instant trial identities are memory-only by design and
vanish with the tab.

## Trusting the keys you prove with

Everything above is about the keys you own. One more key decides whether a proof is worth
anything: the proving key the browser downloads over the network, like any other asset.

Checking each key file against a manifest proves less than it appears to. The manifest is served
from the same origin as the files it describes, so an attacker who controls the served assets
replaces all five together and every hash still agrees. That catches corruption. It never
catches substitution.

So the browser checks the keys against the ledger instead. The canister publishes a certified
**verifying-key anchor** over the keys it will actually verify against. The browser reads that
anchor from the canister, recomputes the digest from the key text itself rather than trusting
the digest field of the reply it is checking, and refuses to load a keyset that disagrees. The
comparison crosses a trust boundary: the anchor comes from consensus, the keys come from a web
server, and only the canister can move the anchor.

The refusal is mandatory rather than advisory. The loader will not return a keyset without an
anchor, so no caller can quietly fall back to the weaker check, and a mismatch names which half
failed instead of surfacing later as an unexplained verification error.

## Finding your notes; the read path

A shielded pool has no balance table to consult, so every wallet must recognize its own notes
in the public log. Done naively that is the second privacy leak: the fetch pattern of a wallet
looking for its money can reveal which notes it found. This read path is built so it cannot.

The ledger exposes a packed **detection stream**: 48 bytes per note; the note's position, its
ephemeral key, and an 8-byte view tag in the style of Zcash's Orchard view tags. One shared-key
derivation per note replaces a full trial decryption, and only tag matches are fetched further,
always as whole 512-note pages, so two wallets with different keys produce byte-identical fetch
transcripts on the same ledger. Between sessions the wallet keeps an encrypted, principal-bound
cache, so a warm open scans only the tail past its cursor.

The last gap is the first sync on a new device: with no local state, a wallet would have to
scan from genesis. Instead, at registration the wallet seals its **birthday**, the height below
which it can own nothing, into a fixed 113-byte ciphertext under a vetKey-derived key the
directory canister never holds, bound to the ledger's identity and anchored to its chain. A
fresh device recovers it with one certified call and scans `[birthday, tip]`; at a hundred
million notes that is the difference between seconds and hours. The record is publish-floored
so no correct client can ever overstate it, every malformed or stale record fails safe to a
full genesis scan, and the ciphertext's size is the same at every height, so the directory
learns nothing; not even roughly how old a wallet is. The wire formats, the privacy
assertions, and the stated boundaries are in [`docs/READ-PATH-SPEC.md`](docs/READ-PATH-SPEC.md).

*Your wallet remembers where it was born; nobody else can read the certificate.*

A wallet restored from seed phrase alone (no birthday metadata) uses the certified
detection stream: a per-entry hash chain with Merkle anchors served by any untrusted
mirror, scanned by a parallel verify-before-scan client — 10^8 notes in minutes, with
zero false negatives across the complete 100-million-record acceptance corpus and all
published test variants — full-history restore without trusting a server. What that
costs on constrained devices (4-core caps, 10/50 Mbps links, background throttling,
kill-and-resume) is measured in [`docs/RESTORE-BENCHMARKS.md`](docs/RESTORE-BENCHMARKS.md).

## What the node provider sees

Most ledgers answer this question with a privacy policy. This one answers it with a panel.

Query the live ledger's state yourself, or open the local demo and watch it change:
commitments, nullifiers, opaque ciphertext.
There is no amount field, no balance table, no sender and no recipient anywhere in state. After
a private transfer the demo stamps the public record plainly: nothing was written here.

## Private lookups; PIR

Reading your own money can leak as much as spending it. A wallet that asks the ledger for
record 217 has told the ledger which record it cares about. This wallet does not ask.

The ledger exposes an LWE-based private information retrieval endpoint, `pir_query_lwe`. The
client encrypts its selector, so no index travels on the wire; the ledger performs the same
uniform scan over every record regardless of the target; the client decrypts the answer
locally. Every response reports `records_scanned` (always all of them) and
`target_dependent_branches` (always zero), and the security gate asserts both.

The deployed parameter set (n = 1152, q = 2³², σ = 12.8, uniform secret, fresh per query) is
pinned by a direct lattice-estimator run against the deployment's exact exposure model: the
cheapest known lattice attack costs ≈ 2¹⁴⁷·⁷ classical operations, comfortably above the
128-bit bar, while the worst-case decode margin stays at 19σ. Frozen-shard hints are public, immutable, and
Merkle-certified against the ledger's certified tree, so wallets fetch them from any
untrusted mirror or CDN and verify locally — the chain certifies; it does not have to
serve. In production the expensive stripe computation runs as caller-paid metered calls
behind boundary rate limiting; the open unmetered query mode is for demos. The full
parameter table, the estimate, the cost model, and the stated scaling boundaries are in
[`docs/PIR-V2-SPEC.md`](docs/PIR-V2-SPEC.md).

*The ledger answers without knowing the question.*

The PIR index is served through a decoupled derived index with a certified
`pir2_boundary` anchor leaf: query cost is proven content-independent (exact
instruction-count equality across all query targets), and the index can be repaired
independently of the hot path. Flag-off, the certified tree and state hash are
byte-identical to the pre-feature ledger.

## The verifier, and what it costs

The verifier is built in two layers. **L1** is a pure-`Nat` reference: every field and curve
operation written the plainest way and validated against arkworks oracle vectors. **L2** is the
optimized layer: Montgomery (REDC) field arithmetic, Jacobian scalar multiplication, an
inversion-free projective Miller loop with reusable G2 preparation, and one shared cyclotomic
final exponentiation across all four pairings. Every L2 module is differentially tested against
L1 on the same inputs, with live formula mutants that must turn the tests red before the
optimization is accepted. Optimizations earn their place by measurement, not by argument.

On top of L2 sits a zero-allocation engine: in-place Montgomery field, tower, curve, and
pairing arithmetic over preallocated scratch buffers, differentially tested byte-identical
against L2 at every layer. Verification allocation drops from 462.5 MB to 9.3 MB of garbage
per proof, the ledger's memory high-water at startup falls from 960 MB to 256 MB, and
verification runs 13% faster.

Verdicts are anchored to two reference implementations with unrelated lineages. Every frozen
fixture must produce the identical accept or reject decision in arkworks, in blst
(`cross_oracle/`), and in the Motoko verifier; a specification misreading has to be shared by
two independent pairing libraries before it can hide from the gate.

Measured on the Internet Computer, per verification, garbage collection included:

| statement | instructions | share of the 40B message ceiling |
|---|---|---|
| assembled Groth16 verify (bare statement) | 9.24B | 23.1% |
| pool transfer / withdraw verify (8 public inputs) | 12.57B | 31.4% |
| pool deposit (shield) verify | 10.12B | 25.3% |

A complete Groth16 verification runs in Motoko inside a single message.

## The security gate

```bash
mops install
./scripts/security-gate.sh
```

One command, offline, no canister installs. It re-verifies: SHA-256 integrity of every frozen
fixture; byte-identity of the vendored circuit source; deterministic regeneration of every
public test vector for BOTH transfer statements (legacy and hardened, each byte-compared
against its frozen fixture set); the circuit semantic-completeness audit (twelve properties,
adversarial-witness UNSAT + mutation-kill per row) and the statement shape pins and
legacy/hardened verifying-key binding proofs; randomized circuit-property batteries and the Groth16 mutation battery
(all eight public inputs and every one of the 192 compressed proof bytes); the blst
second-oracle verdict agreement; the independent Motoko curve, pairing, and wire oracles;
ICRC-3 official hash vectors and exact-block matching;
the canister compile gates and the DEMO token API boundary; key provenance with negative
controls; and a production frontend build booted in a real browser. `--with-replica-e2e`
additionally runs the stateful local-replica suite.

## The verification fortress

`scripts/fortress.sh` (add `--fast` for a smoke pass) runs a deterministic, offline,
teeth-first gate over the hand-rolled cryptography: a 1,017-case three-verifier taxonomy
(the production Motoko verifier, arkworks, and blst must agree on every verdict), per-op
arithmetic differentials across the BLS12-381 field/curve/pairing tower, an independent
stdlib-Python reference model that reproduces every Poseidon and circuit value from spec,
under-constrained-circuit detection over all 20,213 witness variables, metamorphic proof
transforms, coverage-guided fuzzing of every wire decoder, a 2,000,000-operation
financial-invariant model with seam-fault injection plus live in-canister seam batteries,
and a differential side-channel gate. Every detector ships with a teeth proof — a planted
bug demonstrated to turn it RED — so no green is trusted untested. Full map:
[`docs/VERIFICATION-FORTRESS.md`](docs/VERIFICATION-FORTRESS.md).

## Testing

Six surfaces cover this system: the verification fortress above, the offline security gate, the stateful replica suite
(`e2e.py`), a randomized model-checked PocketIC soak (`soak/`) that drives tens of thousands of
seeded random operations across thousands of accounts and verifies every account balance, block
link, and solvency invariant with an independent replayer, the wallet read-path battery
(`cd demo-frontend && npm run test:readpath`; 75 checks over pagination, view tags, the
encrypted cache, birthday recovery, and the fetch-transcript privacy oracles, with real
envelope cryptography against a byte-faithful mock ledger and an adversary-capable mock
directory), and the Motoko unit tests. What each one asserts and how to run it, including the
soak tiers and how to change the seed or scale, is mapped in [`TESTING.md`](TESTING.md). The soak's results, including the full 10,000-account /
100,000-operation run, are in [`docs/SOAK-RESULT.md`](docs/SOAK-RESULT.md).

## Trusted setup

Groth16 requires a trusted setup, and this repository does not hide that behind small print.
A setup produces toxic waste: whoever holds it can forge proofs and mint value out of thin air,
undetectably. Three kinds of keyset exist here, and only one of them is live:

- The checked-in fixtures use a **deterministic test setup with public randomness**: labelled,
  deployment-forbidden, rejected by the frontend.
- The earlier public demo used a **single-party OS-CSPRNG setup** with a valueless DEMO token; its
  manifest says `real_value_eligible: false`.
- **The live ledger uses the keys from the multi-party ceremony**: 25 honest contributions,
  finalized with a beacon named in public before the window closed. The ledger's verifying keys
  are frozen to them, so a single honest participant makes forgery impossible forever. The
  acceptance checklist the keyset had to meet is in
  [`docs/TRUSTED-SETUP-POLICY.md`](docs/TRUSTED-SETUP-POLICY.md).

### Check the live keys yourself

The whole ceremony record is in [`ceremony-launch-p14/final/`](ceremony-launch-p14/final/), and
its README walks through four checks anyone can run: the checksums, the transcript (it reports
25 honest contributions), the mainnet ledger serving exactly these verifying keys, and the
beacon. The repository's production key gate verifies the transcript itself and binds the keys
to it; it passes on the published keyset:

```bash
(cd ceremony && cargo build --release --bin verify-transcript)
node demo-frontend/scripts/verify-keyset.mjs ceremony-launch-p14/final --require-real-value
```

### The ceremony

The Phase-2 ceremony ran on mainnet at
**[ovrp2-uaaaa-aaaad-agxuq-cai.icp0.io](https://ovrp2-uaaaa-aaaad-agxuq-cai.icp0.io)**.
[`docs/CEREMONY.md`](docs/CEREMONY.md) is the spec and the trust model.

```
coordinator canister    osqjo-zyaaa-aaaad-agxua-cai
  module SHA-256        ce34f578fa583f9ff785f3a9c235d801b7fd36dde50e1db985c7e6cefc6fe616
  controllers           none
contributor page        ovrp2-uaaaa-aaaad-agxuq-cai
  module SHA-256        04e565b3425fe7510ee16b02adcfe3f01abc9a2725c82a21cb08969241debd62
API host                https://icp-api.io
```

Both hashes are published so they can be checked rather than believed, and they establish
different things. The coordinator's is the reproducible build in `coordinator/BUILD-HASH.txt`, so
the canister receiving contributions is provably this source; its controller list is **empty**,
so nobody can upgrade it and rewrite the transcript afterwards. The page's is dfx's stock asset
canister, so the site cannot serve one script to an auditor and another to a contributor — and
`scripts/verify-published-page.py` proves the files it serves are exactly this repository, with
nothing extra. The commands for all four checks are in `docs/CEREMONY.md` section 4.

Neither hash covers the wasm inside the page, which is the code that actually samples and destroys
your secret, so it gets its own pair of checks. The compiled client is intentionally not committed
— you should build it with `demo-frontend/contributor-wasm/build.sh --canonical` rather than
receive a binary from us — and its hashes are recorded in
`demo-frontend/contributor-wasm/PKG-HASHES.txt`.

One detail is worth knowing before you build: the path is part of the hash. Cargo derives each
crate's `-C metadata`, which seeds every symbol name, from the package's absolute path, so the same
source compiled in a different directory yields a different binary. `--canonical` stages the
sources to a fixed location so your result is comparable with everyone else's; the Dockerfile does
the same thing with a fixed `WORKDIR`.

That establishes the page has not changed since those hashes were published;
`demo-frontend/contributor-wasm/verify-build.sh` establishes that the hashes follow from the
source. Run both — neither is sufficient alone. See [`docs/REPRODUCING.md`](docs/REPRODUCING.md).

*The ceremony comes before the money.*

## Running it yourself

Prerequisites: `dfx`, Rust with the `wasm32-unknown-unknown` target, `wasm-pack`, `node`,
[`mops`](https://mops.one), `didc`, Python 3, and a Motoko compiler at
`/opt/moc-1.4.1/moc` (`e2e.py` invokes that absolute path; adjust to your install).

The conditions the replica suite needs — the replica port, the oracle binaries, a detached
start, and the host's process ceiling — are in [`TESTING.md`](TESTING.md) §2. Each fails as
something other than itself if it is not met.

```bash
# ledger + tests
mops install
sha256sum -c fixtures/SHA256SUMS
./scripts/security-gate.sh  # the offline battery: no replica, no installs

# the replica suite expects these binaries to exist; it does not build them
cargo build -p icrc3_oracle -p cert_oracle --bins
cargo build --manifest-path nns_adapter/Cargo.toml --bin nns-adapter-oracle
cargo build --manifest-path nns_adapter/Cargo.toml --lib \
  --target wasm32-unknown-unknown --release

dfx start --clean --background

# every canister EXCEPT scale_fixture_layout1, whose generated source comes from
# scripts/build-layout1-fixture.sh and which aborts on its frozen hash pin by design.
# e2e.py does not reference it.
for c in $(python3 -c "import json;print(' '.join(k for k in \
    json.load(open('dfx.json'))['canisters'] if k != 'scale_fixture_layout1'))"); do
  dfx deploy "$c"
done

# prints one assertion table; every key must be True
ZK_LEDGER_REPLICA_URL=http://127.0.0.1:41403 python3 e2e.py

# demo frontend (full walkthrough in demo-frontend/README.md)
cd demo-frontend
cd prover-wasm && wasm-pack build --target web --release --out-dir ../src/prover-pkg && cd ..
npm install && npm run dev
```

`node demo-frontend/verify.mjs` drives the entire two-user story headless: faucet, shields,
private transfer, PIR lookup, recipient-bound withdrawal; it screenshots every step.

The ceremony contributor client is built separately from the pool demo, because its bytes are what
a participant is trusting:

```bash
demo-frontend/contributor-wasm/build.sh   # -> demo-frontend/contributor-client/pkg
scripts/verify-published-page.py          # the live page must serve exactly the recorded bytes
```

## Status

The shielded ledger is live on Internet Computer mainnet and holds real ICP. Its verifying keys
come from the completed multi-party ceremony and are frozen; the ceremony record and the commands
to check it are published in this repository. The local demo and its test token remain for
anyone who wants to run the whole system on their own machine.

*The machinery came first, then the ceremony, then the money.*

## License

MIT. Built by the Menese DeFi Team, Mercatura Forum; part of the Menese Protocol's
privacy research on the Internet Computer.
