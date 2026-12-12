# Solana Program Trust Report

Generated 2026-12-12T07:51:37Z by solana-trust-checker v1.0.0 (read-only RPC: https://solana-rpc.publicnode.com).

| # | Program | Score | Grade | Upgrade authority | Deployed | IDL |
|---|---------|------:|-------|-------------------|----------|-----|
| 1 | System program<br>`11111111111111111111111111111111` | 100 | Excellent | n/a (native program) | - | n/a |
| 2 | SPL Token program<br>`TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA` | 100 | Excellent | none (immutable) | slot 419472000 | no |
| 3 | Veilo privacy_pool<br>`GYy4kM6GHhpgLCUscuABbzkD2ZbJ2fneYryaZ6Ch7fFU` | 90 | Excellent | PDA (off-curve, likely multisig vault)<br>`cu82g8m9evMKYFyedsrfr789bz5kgKpqyssNwKfjayR` | slot 432860998 | yes |
| 4 | Maxy settlement program<br>`97CyZ9qdv7tec4LBM9d459mWLcZDv5CDcEH7Pw15QBHN` | 80 | Good | PDA (off-curve, likely multisig vault)<br>`uzQY6w3CUEbRtZaaCUqMRMExAGmg5qL6L15nzC4JUNR` | slot 452531334 | no |
| 5 | Jupiter v6<br>`JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4` | 75 | Good | PDA (off-curve, likely multisig vault)<br>`CvQZZ23qYDWF2RUpxYJ8y9K4skmuvYEEjH7fK58jtipQ` | slot 479821452 | yes |

## Details

### System program — 100/100 [Excellent]

```text
Program: System program  (11111111111111111111111111111111)
Trust score: 100/100  [Excellent]
Executable: yes   Owner: native loader
Upgrade authority: n/a (native program)
Notes:
  - Native (built-in) program. It is part of the validator itself and cannot be upgraded by any key.
```

### SPL Token program — 100/100 [Excellent]

```text
Program: SPL Token program  (TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA)
Trust score: 100/100  [Excellent]
Executable: yes   Owner: BPF upgradeable loader
ProgramData: 3gvYRKWyXRR9xKWe1ZjPhLY5ZJRN7KDB4rFZFGoJfFk2
Deployed: slot 419472000 (date unavailable, 177 days ago)
ELF size: 108,600 bytes
Upgrade authority: none (immutable)
Anchor IDL published: no  (4nmzuuebvZ9EVghi2khvz9SyxUNvuXXdAzWtG5N7avYf)
Notes:
  - Deploy block time unavailable from RPC; age estimated from slot difference.
  - Upgrade authority has been renounced. The program is immutable: nobody can change this code, ever.
```

### Veilo privacy_pool — 90/100 [Excellent]

```text
Program: Veilo privacy_pool  (GYy4kM6GHhpgLCUscuABbzkD2ZbJ2fneYryaZ6Ch7fFU)
Trust score: 90/100  [Excellent]
Executable: yes   Owner: BPF upgradeable loader
ProgramData: T1arFasFzpCgUxCkzWquUwGKwDwrMgygTW8x6PF2bo3
Deployed: slot 432860998 (date unavailable, 138 days ago)
ELF size: 1,808,464 bytes
Upgrade authority: PDA (off-curve, likely multisig vault)
  cu82g8m9evMKYFyedsrfr789bz5kgKpqyssNwKfjayR
Anchor IDL published: yes  (8CX8GAErh34EzgiFSgQoDZ8o3Ewrq3PbRtK1X3YXDE9M)
Flags:
  - PDA_AUTHORITY_UNVERIFIED (-10): Upgrade authority is a PDA (off-curve), which usually means a multisig vault such as Squads controls upgrades. That is much better than a single key, but the address alone does not prove the multisig threshold or members; verify the vault configuration separately.
Notes:
  - Deploy block time unavailable from RPC; age estimated from slot difference.
```

### Maxy settlement program — 80/100 [Good]

```text
Program: Maxy settlement program  (97CyZ9qdv7tec4LBM9d459mWLcZDv5CDcEH7Pw15QBHN)
Trust score: 80/100  [Good]
Executable: yes   Owner: BPF upgradeable loader
ProgramData: DQqiESPYXTh6tgXtu5Thqfesfg4fjsXzYt61TzoLRJcT
Deployed: slot 452531334 (date unavailable, 81 days ago)
ELF size: 1,548,784 bytes
Upgrade authority: PDA (off-curve, likely multisig vault)
  uzQY6w3CUEbRtZaaCUqMRMExAGmg5qL6L15nzC4JUNR
Anchor IDL published: no  (48VGVf4hMWDqW4ePH5urrAKkjJXockNgb4x7r9rjzwU3)
Flags:
  - PDA_AUTHORITY_UNVERIFIED (-10): Upgrade authority is a PDA (off-curve), which usually means a multisig vault such as Squads controls upgrades. That is much better than a single key, but the address alone does not prove the multisig threshold or members; verify the vault configuration separately.
  - NO_IDL_PUBLISHED (-10): No Anchor IDL is published on-chain, so users cannot easily verify the program's interface. (Only applies to Anchor programs; a non-Anchor program would also show this.)
Notes:
  - Deploy block time unavailable from RPC; age estimated from slot difference.
```

### Jupiter v6 — 75/100 [Good]

```text
Program: Jupiter v6  (JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4)
Trust score: 75/100  [Good]
Executable: yes   Owner: BPF upgradeable loader
ProgramData: 4Ec7ZxZS6Sbdg5UGSLHbAnM7GQHp2eFd4KYWRexAipQT
Deployed: slot 479821452 (date unavailable, 2 days ago)
ELF size: 2,892,224 bytes
Upgrade authority: PDA (off-curve, likely multisig vault)
  CvQZZ23qYDWF2RUpxYJ8y9K4skmuvYEEjH7fK58jtipQ
Anchor IDL published: yes  (C88XWfp26heEmDkmfSzeXP7Fd7GQJ2j9dDTUsyiZbUTa)
Flags:
  - PDA_AUTHORITY_UNVERIFIED (-10): Upgrade authority is a PDA (off-curve), which usually means a multisig vault such as Squads controls upgrades. That is much better than a single key, but the address alone does not prove the multisig threshold or members; verify the vault configuration separately.
  - VERY_RECENT_DEPLOY (-15): Deployed 2.0 days ago. Brand-new code has had little time to be tested in production.
Notes:
  - Deploy block time unavailable from RPC; age estimated from slot difference.
```
