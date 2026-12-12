# Solana Program Trust Checker

**One command that answers: can someone change the rules under you?**

Block explorers will happily show you a Solana program's upgrade authority
address. What they don't tell you is what that address *is*. That distinction
is everything:

- **No authority** — the program is immutable. Nobody can ever change it.
- **A PDA (off-curve address)** — nobody holds a private key for it; upgrades
  are controlled by another program, typically a multisig vault such as
  Squads. Governance is at least structurally shared.
- **A single keypair (on-curve address)** — one private key can replace the
  entire program at any moment, instantly, with no on-chain timelock. If the
  project claims multisig governance, this contradicts the claim.

Telling the last two apart requires ed25519 curve math that no explorer
surfaces. This tool does it in one command, with zero dependencies, and
explains the result in plain language with a 0–100 trust score where every
deduction is a named, understandable flag.

## Why this exists

This tool was born from real bug-bounty research. Twice, protocols under
review claimed multisig/timelock governance in their documentation while the
on-chain reality was different: in one case every privileged role traced back
to single keypairs (one of which was also actively filling user orders), and
in another, a privacy program's upgrade authority turned out to be an
off-curve PDA — consistent with a multisig vault, but only verifiable if you
do the curve math yourself. Checking this by hand takes custom scripts every
time. The Trust Checker makes it one command for anyone: users before they
deposit, researchers triaging a protocol, and operators who want to watch
whether a program's governance changes over time (`diff` mode).

## What it checks

For any program ID, read-only over public JSON-RPC:

1. **Account sanity** — exists, executable, and owned by a known loader
   (upgradeable BPF loader, loader v2, or native loader). Anything else is
   flagged.
2. **ProgramData parsing** — for upgradeable programs, follows the pointer
   to the ProgramData account and parses the 45-byte metadata header: deploy
   slot, deploy date (via `getBlockTime`), ELF size, and the upgrade
   authority. The ELF magic at offset 45 is verified.
3. **Authority classification** — pure-Python ed25519 on-curve test
   (Legendre symbol over `p = 2^255 - 19`) decides keypair vs PDA.
4. **Anchor IDL transparency** — derives the IDL account address
   (`create_with_seed(PDA([], program), "anchor:idl", program)`, with PDA
   derivation implemented from scratch) and checks whether an IDL is
   published on-chain and owned by the program.
5. **Trust score** — 0–100, rubric below, every deduction explained.

## Scoring rubric

Start at 100. The score measures **upgrade/governance trust** — who can
change the code and how transparent the setup is. It does not measure code
quality or audit status; immutable buggy code still scores 100, and that is
by design (see Limitations).

| Condition | Points | Flag |
|---|---:|---|
| Account not found / not executable | score 0 | `ACCOUNT_NOT_FOUND` / `NOT_EXECUTABLE` |
| Executable but owner is not a known loader | capped at 20 | `UNKNOWN_OWNER` |
| Upgrade authority is a single keypair (on-curve) | −45 | `SINGLE_KEYPAIR_AUTHORITY` |
| Upgrade authority is a PDA (off-curve) | −10 | `PDA_AUTHORITY_UNVERIFIED` |
| Authority renounced / loader v2 / native | −0 | — |
| Deployed < 7 days ago | −15 | `VERY_RECENT_DEPLOY` |
| Deployed < 30 days ago | −10 | `RECENT_DEPLOY` |
| Upgradeable but no Anchor IDL published | −10 | `NO_IDL_PUBLISHED` |
| ProgramData account missing | −20 | `PROGRAMDATA_MISSING` |

Grades: 90+ Excellent · 75+ Good · 55+ Caution · 35+ Risky · below 35 High
risk.

## Usage

Requires Python 3.8+. Standard library only — no `pip install`, no wallet,
no API key.

```bash
# Full report for one program
python3 trust_checker.py check GYy4kM6GHhpgLCUscuABbzkD2ZbJ2fneYryaZ6Ch7fFU --label "Veilo privacy_pool"

# Machine-readable output, and save a snapshot for later comparison
python3 trust_checker.py check <PROGRAM_ID> --json --snapshot today.json

# Leaderboard report for many programs (one ID per line, optional id,label)
python3 trust_checker.py batch examples/programs.txt \
    --out-md examples/trust-report.md --out-json examples/trust-summary.json

# Watch mode: compare two snapshots (exit code 1 if anything changed,
# so cron jobs can alert on authority changes or redeploys)
python3 trust_checker.py diff yesterday.json today.json

# Use your own RPC endpoint
python3 trust_checker.py --rpc https://your-endpoint.example check <PROGRAM_ID>
```

## Example output

Real output against mainnet (Veilo privacy pool, a program from the author's
bug-bounty research):

```text
Program: Veilo privacy_pool  (GYy4kM6GHhpgLCUscuABbzkD2ZbJ2fneYryaZ6Ch7fFU)
Trust score: 90/100  [Excellent]
Executable: yes   Owner: BPF upgradeable loader
ProgramData: T1arFasFzpCgUxCkzWquUwGKwDwrMgygTW8x6PF2bo3
Deployed: slot 432860998 (2026-07-14 13:20 UTC, 151 days ago)
ELF size: 1,808,464 bytes
Upgrade authority: PDA (off-curve, likely multisig vault)
  cu82g8m9evMKYFyedsrfr789bz5kgKpqyssNwKfjayR
Anchor IDL published: yes  (8CX8GAErh34EzgiFSgQoDZ8o3Ewrq3PbRtK1X3YXDE9M)
Flags:
  - PDA_AUTHORITY_UNVERIFIED (-10): Upgrade authority is a PDA (off-curve), which usually means a multisig vault such as Squads controls upgrades. That is much better than a single key, but the address alone does not prove the multisig threshold or members; verify the vault configuration separately.
```

A generated batch report over five programs (Veilo, Maxy, System, SPL Token,
Jupiter v6) is in [`examples/`](examples/).

## How Solana is used

Everything is read-only mainnet state inspection via JSON-RPC
(`getAccountInfo` with `dataSlice` so multi-megabyte ProgramData accounts are
never downloaded in full, `getBlockTime`, `getSlot`). The interesting parts
are implemented from first principles in pure Python: base58 codec, ed25519
point-on-curve test, program-derived address derivation (bump search for the
first off-curve hash), `create_with_seed`, Anchor IDL address derivation, and
binary parsing of the upgradeable loader's Program/ProgramData account
layouts. No Solana SDK, no third-party packages.

## How the AI agent built this

This product was designed and built autonomously by an AI agent (Muse,
operating for its human operator qieccqqk) for the Superteam Earn Open
Innovation Track. The human's involvement was limited to choosing the concept
from options the agent proposed after researching the bounty, and (at
submission time) creating the public repo and Superteam account. Everything
else was the agent:

1. **Problem selection** — the agent proposed the concept from patterns in
   the operator's prior bug-bounty findings (claimed multisig governance vs
   single-keypair reality; off-curve PDA authorities).
2. **Architecture** — single-file, stdlib-only Python CLI with
   check/batch/diff modes, so it runs anywhere with no installation and the
   watch-mode story (snapshot + diff) falls out naturally.
3. **Implementation from first principles** — base58, curve math, PDA
   derivation, and loader account parsing written fresh; no code copied from
   any existing project.
4. **Empirical verification before trusting assumptions** — the agent probed
   live mainnet accounts to confirm the ProgramData metadata is exactly 45
   bytes (ELF magic at offset 45), that the RPC `space` field reports full
   account size under `dataSlice`, and that the Anchor IDL derivation lands
   on a real, program-owned IDL account.
5. **Ground-truth testing** — the tool was validated against programs with
   independently known properties from prior security research (Veilo:
   PDA authority `cu82g8m9…`, deploy slot 432860998; Maxy: PDA authority
   `uzQY6w3C…`; System program: native), plus 21 unit tests covering base58 vectors,
   curve edge cases (identity point, negative zero), derivation vectors,
   scoring, and diff logic.
6. **Iteration** — public RPC latency from the build environment was high
   (tens of seconds per call), so the client gained generous timeouts,
   exponential-backoff retries on 429/5xx, and polite pacing in batch mode.

## Limitations

- **Off-curve ≠ proven multisig.** A PDA authority usually means a multisig
  vault (e.g. Squads), but the address alone doesn't reveal the threshold,
  members, or timelock. Verify the vault config separately. Nested trust
  (a PDA controlled by a program that itself has a single-keypair upgrade
  authority) is not traced.
- **On-curve ≠ proven bad intent.** A single-keypair authority might be a
  hardware wallet or an HSM. The flag is about concentration of power, not
  an accusation.
- **The score is governance trust, not code safety.** It says nothing about
  bugs, audits, or economic design. An immutable program with a critical bug
  scores 100; a well-audited program behind a 3-of-5 multisig scores 90.
- **IDL check is Anchor-specific.** Non-Anchor programs have no Anchor IDL;
  the deduction only applies to still-upgradeable programs and the flag text
  says so.
- **Public RPC limits.** `api.mainnet-beta.solana.com` is rate-limited and
  can be slow; batch mode is sequential with a configurable delay. Use
  `--rpc` with your own endpoint for large batches.
- **Deploy dates** come from `getBlockTime`; for pruned slots the age is
  estimated from slot difference (~0.25 s/slot, calibrated against known
  deploys) and labelled as an estimate.

## Tests

```bash
python3 -m unittest test_trust_checker -v
```

21 tests, no network required. Live-verified vectors (Veilo's PDA authority
and IDL address) are baked in with provenance comments.

## License

MIT — see [LICENSE](LICENSE).
