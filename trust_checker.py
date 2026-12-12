#!/usr/bin/env python3
"""Solana Program Trust Checker.

Answers one question about any Solana program: *can someone change the rules
under you, and how much should you trust the setup?*

For a given program ID it inspects, read-only over public JSON-RPC:

  * whether the account exists, is executable, and who owns it
    (upgradeable BPF loader / loader v2 / native loader / something else),
  * for upgradeable programs, the ProgramData account: deploy slot and date,
    ELF size, and the upgrade authority,
  * what kind of authority that is: none (immutable), a single keypair
    (on the ed25519 curve -- one key can upgrade the program), or a PDA
    (off-curve -- typically a multisig vault such as Squads, though that is
    not proof by itself),
  * whether an Anchor IDL is published on-chain (transparency signal),
  * and rolls all of that into a 0-100 trust score where every deduction is
    a named flag with a plain-language reason.

Modes:
  check <PROGRAM_ID>   full report for one program
  batch <file>         leaderboard-style report for many programs
  diff <old> <new>     compare two snapshots (watch mode: alert on change)

Python 3 standard library only. No wallet, no transactions, read-only RPC.

License: MIT.
"""

import argparse
import base64
import datetime
import hashlib
import json
import struct
import sys
import time
import urllib.error
import urllib.request

VERSION = "1.0.0"
DEFAULT_RPC = "https://api.mainnet-beta.solana.com"

UPGRADEABLE_LOADER = "BPFLoaderUpgradeab1e11111111111111111111111"
LOADER_V2 = "BPFLoader2111111111111111111111111111111111"
NATIVE_LOADER = "NativeLoader1111111111111111111111111111111"

# ProgramData metadata is a fixed 45 bytes (u32 enum + u64 slot +
# 1-byte authority option tag + 32-byte authority pubkey, zero-padded when
# the authority is None); the ELF binary starts at offset 45. Verified
# empirically against live mainnet accounts (ELF magic at byte 45).
PROGRAMDATA_METADATA_SIZE = 45

# --------------------------------------------------------------------------
# Base58
# --------------------------------------------------------------------------

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


def b58encode(data: bytes) -> str:
    if not data:
        return ""
    zeros = len(data) - len(data.lstrip(b"\x00"))
    n = int.from_bytes(data, "big")
    chars = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(_B58_ALPHABET[rem])
    return "1" * zeros + "".join(reversed(chars))


def b58decode(text: str) -> bytes:
    if not text:
        return b""
    n = 0
    for c in text:
        if c not in _B58_INDEX:
            raise ValueError(f"invalid base58 character: {c!r}")
        n = n * 58 + _B58_INDEX[c]
    zeros = len(text) - len(text.lstrip("1"))
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    return b"\x00" * zeros + body


def parse_pubkey(text: str) -> bytes:
    """Decode a base58 public key, requiring exactly 32 bytes."""
    raw = b58decode(text.strip())
    if len(raw) != 32:
        raise ValueError(
            f"{text!r} decodes to {len(raw)} bytes, expected a 32-byte public key"
        )
    return raw


# --------------------------------------------------------------------------
# ed25519 on-curve check (pure Python)
#
# A compressed ed25519 point is 32 bytes: little-endian y with the top bit
# holding the sign of x. The point is on the curve iff x^2 = (y^2 - 1) /
# (d*y^2 + 1) has a solution mod p, where p = 2^255 - 19 and
# d = -121665/121666 mod p. A normal keypair public key is on-curve by
# construction; a PDA is deliberately derived to be off-curve, so nobody
# holds a private key for it.
# --------------------------------------------------------------------------

_P = 2**255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P


def is_on_curve(pubkey: bytes) -> bool:
    if len(pubkey) != 32:
        raise ValueError("public key must be 32 bytes")
    y = int.from_bytes(pubkey, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    y %= _P  # match dalek's field-element reduction of non-canonical y
    y2 = (y * y) % _P
    numerator = (y2 - 1) % _P
    denominator = (_D * y2 + 1) % _P
    if denominator == 0:
        return False
    x2 = numerator * pow(denominator, _P - 2, _P) % _P
    if x2 == 0:
        # x = 0 with the sign bit set is the invalid "negative zero".
        return sign == 0
    # Legendre symbol: x2 is a quadratic residue iff x2^((p-1)/2) == 1.
    return pow(x2, (_P - 1) // 2, _P) == 1


# --------------------------------------------------------------------------
# Program-derived addresses
# --------------------------------------------------------------------------

_PDA_MARKER = b"ProgramDerivedAddress"


def find_program_address(seeds, program_id: bytes):
    """Return (address_bytes, bump) for the first off-curve derivation."""
    for bump in range(255, -1, -1):
        h = hashlib.sha256()
        for seed in seeds:
            h.update(seed)
        h.update(bytes([bump]))
        h.update(program_id)
        h.update(_PDA_MARKER)
        candidate = h.digest()
        if not is_on_curve(candidate):
            return candidate, bump
    raise ValueError("no viable program-derived address bump found")


def create_with_seed(base: bytes, seed: str, owner: bytes) -> bytes:
    return hashlib.sha256(base + seed.encode() + owner).digest()


def anchor_idl_address(program_id: bytes) -> bytes:
    """Derive the Anchor IDL account address for a program.

    Anchor stores the IDL in an account derived as:
        base = PDA with empty seeds under the program
        idl  = create_with_seed(base, "anchor:idl", program_id)
    Verified empirically against live mainnet Anchor programs (see README).
    """
    base, _bump = find_program_address([], program_id)
    return create_with_seed(base, "anchor:idl", program_id)


# --------------------------------------------------------------------------
# JSON-RPC client (read-only, with retry/backoff)
# --------------------------------------------------------------------------


class RpcError(Exception):
    pass


class RpcClient:
    def __init__(self, url=DEFAULT_RPC, timeout=60, max_attempts=4):
        self.url = url
        self.timeout = timeout
        self.max_attempts = max_attempts
        self._slot_cache = None

    def call(self, method, params):
        body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
        ).encode()
        last_error = None
        for attempt in range(self.max_attempts):
            if attempt:
                time.sleep(min(2 ** (attempt - 1), 8))  # 1s, 2s, 4s
            req = urllib.request.Request(
                self.url,
                data=body,
                headers={"Content-Type": "application/json"},
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    payload = json.load(resp)
            except urllib.error.HTTPError as e:
                last_error = RpcError(f"HTTP {e.code} from {self.url}")
                if e.code == 429 or e.code >= 500:
                    continue  # retryable
                raise last_error
            except (urllib.error.URLError, TimeoutError, OSError) as e:
                last_error = RpcError(f"connection error talking to {self.url}: {e}")
                continue
            except json.JSONDecodeError as e:
                raise RpcError(f"invalid JSON response from {self.url}: {e}")
            if "error" in payload:
                err = payload["error"]
                raise RpcError(
                    f"RPC error {err.get('code')}: {err.get('message')}"
                )
            return payload.get("result")
        raise RpcError(
            f"{method} failed after {self.max_attempts} attempts: {last_error}"
        )

    def get_account(self, address: str, slice_length=128):
        """Fetch an account's metadata plus the first slice_length data bytes.

        Uses dataSlice so multi-megabyte ProgramData accounts are not
        downloaded in full; the response's `space` field still reports the
        full account size.
        """
        result = self.call(
            "getAccountInfo",
            [
                address,
                {
                    "encoding": "base64",
                    "commitment": "confirmed",
                    "dataSlice": {"offset": 0, "length": slice_length},
                },
            ],
        )
        if result is None:
            return None
        value = result.get("value")
        if value is None:
            return None
        raw = base64.b64decode(value["data"][0]) if value.get("data") else b""
        return {
            "owner": value.get("owner"),
            "executable": bool(value.get("executable")),
            "lamports": value.get("lamports"),
            "space": value.get("space", len(raw)),
            "data_prefix": raw,
        }

    def get_block_time(self, slot: int):
        try:
            return self.call("getBlockTime", [slot])
        except RpcError:
            return None  # pruned/unavailable block time is not fatal

    def get_slot(self):
        if self._slot_cache is None:
            self._slot_cache = self.call("getSlot", [{"commitment": "confirmed"}])
        return self._slot_cache


# --------------------------------------------------------------------------
# Program inspection
# --------------------------------------------------------------------------


def _flag(code, points, message):
    return {"code": code, "points": points, "message": message}


def grade_for(score):
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Good"
    if score >= 55:
        return "Caution"
    if score >= 35:
        return "Risky"
    if score > 0:
        return "High risk"
    return "Not a live program"


def inspect_program(rpc: RpcClient, program_id: str, label=None) -> dict:
    """Build the full trust report dict for one program ID."""
    program_bytes = parse_pubkey(program_id)
    report = {
        "program_id": program_id,
        "label": label,
        "exists": False,
        "executable": False,
        "owner": None,
        "owner_kind": None,
        "lamports": None,
        "space": None,
        "programdata_address": None,
        "deploy_slot": None,
        "deploy_time": None,
        "deploy_date": None,
        "deploy_age_days": None,
        "authority": None,
        "authority_class": None,  # "none" | "keypair" | "pda" | "n/a"
        "elf_size": None,
        "elf_magic_verified": None,
        "idl_address": None,
        "idl_published": None,
        "score": 0,
        "grade": grade_for(0),
        "flags": [],
        "notes": [],
    }

    account = rpc.get_account(program_id)
    if account is None:
        report["flags"].append(
            _flag("ACCOUNT_NOT_FOUND", 0,
                  "No account exists at this address on this cluster.")
        )
        return report

    report["exists"] = True
    report["executable"] = account["executable"]
    report["owner"] = account["owner"]
    report["lamports"] = account["lamports"]
    report["space"] = account["space"]

    owner = account["owner"]
    if owner == UPGRADEABLE_LOADER:
        report["owner_kind"] = "upgradeable_loader"
    elif owner == LOADER_V2:
        report["owner_kind"] = "loader_v2"
    elif owner == NATIVE_LOADER:
        report["owner_kind"] = "native"
    else:
        report["owner_kind"] = "unknown"

    if not account["executable"]:
        report["flags"].append(
            _flag("NOT_EXECUTABLE", 0,
                  "Account exists but is not marked executable; it is not a "
                  "runnable program.")
        )
        return report

    if report["owner_kind"] == "unknown":
        report["score"] = 20
        report["grade"] = grade_for(20)
        report["flags"].append(
            _flag("UNKNOWN_OWNER", 0,
                  f"Account is executable but owned by {owner}, which is not "
                  "a known Solana BPF loader. Treat with suspicion.")
        )
        return report

    score = 100
    flags = report["flags"]
    notes = report["notes"]

    if report["owner_kind"] == "native":
        report["authority_class"] = "n/a"
        notes.append(
            "Native (built-in) program. It is part of the validator itself "
            "and cannot be upgraded by any key."
        )
    elif report["owner_kind"] == "loader_v2":
        report["authority_class"] = "none"
        report["elf_size"] = account["space"]
        notes.append(
            "Deployed with the non-upgradeable BPF loader v2. The code can "
            "never be changed."
        )
    else:  # upgradeable loader: parse Program -> ProgramData
        data = account["data_prefix"]
        variant = struct.unpack("<I", data[:4])[0] if len(data) >= 4 else None
        if variant != 2 or len(data) < 36:
            report["score"] = 20
            report["grade"] = grade_for(20)
            flags.append(
                _flag("NOT_A_PROGRAM_ACCOUNT", 0,
                      "Account is owned by the upgradeable loader but is not "
                      "a Program account (it may be a buffer or ProgramData "
                      "account). Pass the program ID instead.")
            )
            return report

        programdata_bytes = data[4:36]
        programdata_address = b58encode(programdata_bytes)
        report["programdata_address"] = programdata_address

        pd = rpc.get_account(programdata_address)
        if pd is None:
            score -= 20
            flags.append(
                _flag("PROGRAMDATA_MISSING", -20,
                      "The program points at a ProgramData account that does "
                      "not exist. The program cannot be inspected and is "
                      "probably broken or closed.")
            )
        else:
            _parse_programdata(rpc, report, pd)
            score, flags = _score_upgradeable(report, score, flags)

        # Anchor IDL transparency check (upgradeable-loader programs only).
        idl_addr = anchor_idl_address(program_bytes)
        report["idl_address"] = b58encode(idl_addr)
        idl_account = rpc.get_account(report["idl_address"], slice_length=64)
        report["idl_published"] = idl_account is not None
        if idl_account is not None and idl_account["owner"] != program_id:
            notes.append(
                "An account exists at the Anchor IDL address but is not owned "
                "by the program; it may not be a genuine IDL."
            )
            report["idl_published"] = False
        if report["authority_class"] in ("keypair", "pda") \
                and not report["idl_published"]:
            score -= 10
            flags.append(
                _flag("NO_IDL_PUBLISHED", -10,
                      "No Anchor IDL is published on-chain, so users cannot "
                      "easily verify the program's interface. (Only applies "
                      "to Anchor programs; a non-Anchor program would also "
                      "show this.)")
            )

    # Deploy recency (only when a deploy slot is known).
    age = report["deploy_age_days"]
    if age is not None:
        if age < 7:
            score -= 15
            flags.append(
                _flag("VERY_RECENT_DEPLOY", -15,
                      f"Deployed {age:.1f} days ago. Brand-new code has had "
                      "little time to be tested in production.")
            )
        elif age < 30:
            score -= 10
            flags.append(
                _flag("RECENT_DEPLOY", -10,
                      f"Deployed {age:.1f} days ago. Recently changed code "
                      "deserves extra caution.")
            )

    report["score"] = max(0, min(100, score))
    report["grade"] = grade_for(report["score"])
    return report


def _parse_programdata(rpc, report, pd):
    data = pd["data_prefix"]
    if len(data) < PROGRAMDATA_METADATA_SIZE:
        report["flags"].append(
            _flag("PROGRAMDATA_MALFORMED", 0,
                  "ProgramData account is shorter than the 45-byte metadata "
                  "header; cannot parse deploy info.")
        )
        return
    variant = struct.unpack("<I", data[:4])[0]
    if variant != 3:
        report["flags"].append(
            _flag("PROGRAMDATA_MALFORMED", 0,
                  f"ProgramData account has unexpected variant {variant} "
                  "(expected 3).")
        )
        return
    deploy_slot = struct.unpack("<Q", data[4:12])[0]
    report["deploy_slot"] = deploy_slot
    authority_option = data[12]
    if authority_option == 1:
        authority_bytes = data[13:45]
        report["authority"] = b58encode(authority_bytes)
        report["authority_class"] = (
            "keypair" if is_on_curve(authority_bytes) else "pda"
        )
    elif authority_option == 0:
        report["authority"] = None
        report["authority_class"] = "none"
    else:
        report["flags"].append(
            _flag("PROGRAMDATA_MALFORMED", 0,
                  f"Authority option tag is {authority_option} (expected 0 "
                  "or 1); cannot classify the upgrade authority.")
        )

    total_space = pd["space"]
    if total_space is not None and total_space >= PROGRAMDATA_METADATA_SIZE:
        report["elf_size"] = total_space - PROGRAMDATA_METADATA_SIZE
    if len(data) >= PROGRAMDATA_METADATA_SIZE + 4:
        report["elf_magic_verified"] = (
            data[PROGRAMDATA_METADATA_SIZE:PROGRAMDATA_METADATA_SIZE + 4]
            == b"\x7fELF"
        )

    deploy_time = rpc.get_block_time(deploy_slot)
    now = time.time()
    if deploy_time:
        report["deploy_time"] = deploy_time
        report["deploy_date"] = datetime.datetime.fromtimestamp(
            deploy_time, datetime.timezone.utc
        ).strftime("%Y-%m-%d %H:%M UTC")
        report["deploy_age_days"] = max(0.0, (now - deploy_time) / 86400.0)
    else:
        # Fall back to slot arithmetic. Wall-clock time per slot number has
        # averaged roughly 0.22-0.27s over recent mainnet history (measured
        # against two known deploys: 47.7M slots/151 days and 28.0M
        # slots/71 days), so 0.25s/slot is a reasonable middle estimate;
        # it is labelled as an estimate.
        try:
            current_slot = rpc.get_slot()
            report["deploy_age_days"] = max(
                0.0, (current_slot - deploy_slot) * 0.25 / 86400.0
            )
            report["notes"].append(
                "Deploy block time unavailable from RPC; age estimated from "
                "slot difference."
            )
        except RpcError:
            pass


def _score_upgradeable(report, score, flags):
    cls = report["authority_class"]
    if cls == "keypair":
        score -= 45
        flags.append(
            _flag("SINGLE_KEYPAIR_AUTHORITY", -45,
                  "Upgrade authority is a single keypair (on-curve). Whoever "
                  "holds that one private key can replace the program code "
                  "at any time, with no timelock enforced on-chain. If the "
                  "project claims multisig governance, this contradicts it.")
        )
    elif cls == "pda":
        score -= 10
        flags.append(
            _flag("PDA_AUTHORITY_UNVERIFIED", -10,
                  "Upgrade authority is a PDA (off-curve), which usually "
                  "means a multisig vault such as Squads controls upgrades. "
                  "That is much better than a single key, but the address "
                  "alone does not prove the multisig threshold or members; "
                  "verify the vault configuration separately.")
        )
    elif cls == "none":
        report["notes"].append(
            "Upgrade authority has been renounced. The program is immutable: "
            "nobody can change this code, ever."
        )
    return score, flags


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------

_AUTHORITY_LABEL = {
    "none": "none (immutable)",
    "keypair": "single keypair (on-curve)",
    "pda": "PDA (off-curve, likely multisig vault)",
    "n/a": "n/a (native program)",
    None: "unknown",
}

_OWNER_LABEL = {
    "upgradeable_loader": "BPF upgradeable loader",
    "loader_v2": "BPF loader v2 (non-upgradeable)",
    "native": "native loader",
    "unknown": "unknown owner",
    None: "-",
}


def render_text(report) -> str:
    lines = []
    title = report["program_id"]
    if report.get("label"):
        title = f"{report['label']}  ({report['program_id']})"
    lines.append(f"Program: {title}")
    lines.append(f"Trust score: {report['score']}/100  [{report['grade']}]")
    if not report["exists"]:
        lines.append("Status: account not found")
    else:
        lines.append(
            f"Executable: {'yes' if report['executable'] else 'no'}   "
            f"Owner: {_OWNER_LABEL.get(report['owner_kind'], report['owner'])}"
        )
    if report["programdata_address"]:
        lines.append(f"ProgramData: {report['programdata_address']}")
    if report["deploy_slot"] is not None:
        when = report["deploy_date"] or "date unavailable"
        age = report["deploy_age_days"]
        age_text = f", {age:.0f} days ago" if age is not None else ""
        lines.append(
            f"Deployed: slot {report['deploy_slot']} ({when}{age_text})"
        )
    if report["elf_size"] is not None:
        lines.append(f"ELF size: {report['elf_size']:,} bytes")
    if report["authority_class"] is not None:
        lines.append(
            "Upgrade authority: "
            + _AUTHORITY_LABEL.get(report["authority_class"], "unknown")
        )
        if report["authority"]:
            lines.append(f"  {report['authority']}")
    if report["idl_published"] is not None:
        lines.append(
            "Anchor IDL published: "
            + ("yes" if report["idl_published"] else "no")
            + f"  ({report['idl_address']})"
        )
    if report["flags"]:
        lines.append("Flags:")
        for f in report["flags"]:
            points = f" ({f['points']:+d})" if f["points"] else ""
            lines.append(f"  - {f['code']}{points}: {f['message']}")
    if report["notes"]:
        lines.append("Notes:")
        for note in report["notes"]:
            lines.append(f"  - {note}")
    return "\n".join(lines)


def render_markdown(reports, generated_at, rpc_url=DEFAULT_RPC) -> str:
    lines = [
        "# Solana Program Trust Report",
        "",
        f"Generated {generated_at} by solana-trust-checker v{VERSION} "
        f"(read-only RPC: {rpc_url}).",
        "",
        "| # | Program | Score | Grade | Upgrade authority | Deployed | IDL |",
        "|---|---------|------:|-------|-------------------|----------|-----|",
    ]
    ordered = sorted(reports, key=lambda r: -r["score"])
    for i, r in enumerate(ordered, 1):
        name = r["label"] or r["program_id"]
        if r["label"]:
            name = f"{r['label']}<br>`{r['program_id']}`"
        else:
            name = f"`{r['program_id']}`"
        authority = _AUTHORITY_LABEL.get(r["authority_class"], "unknown")
        if r["authority"]:
            authority += f"<br>`{r['authority']}`"
        deployed = "-"
        if r["deploy_slot"] is not None:
            deployed = f"slot {r['deploy_slot']}"
            if r["deploy_date"]:
                deployed += f"<br>{r['deploy_date']}"
        idl = {True: "yes", False: "no", None: "n/a"}[r["idl_published"]]
        lines.append(
            f"| {i} | {name} | {r['score']} | {r['grade']} | {authority} "
            f"| {deployed} | {idl} |"
        )
    lines.append("")
    lines.append("## Details")
    for r in ordered:
        lines.append("")
        lines.append(f"### {r['label'] or r['program_id']} — {r['score']}/100 "
                     f"[{r['grade']}]")
        lines.append("")
        lines.append("```text")
        lines.append(render_text(r))
        lines.append("```")
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Snapshots and diff (watch mode)
# --------------------------------------------------------------------------


def make_snapshot(reports, rpc_url) -> dict:
    return {
        "tool": "solana-trust-checker",
        "version": VERSION,
        "generated_at": datetime.datetime.now(datetime.timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rpc": rpc_url,
        "programs": {r["program_id"]: r for r in reports},
    }


def diff_snapshots(old: dict, new: dict):
    """Return a list of human-readable change lines (empty = no change)."""
    changes = []
    old_programs = old.get("programs", {})
    new_programs = new.get("programs", {})
    for pid in sorted(set(old_programs) | set(new_programs)):
        label = (new_programs.get(pid) or old_programs.get(pid) or {}).get(
            "label"
        )
        name = f"{label} ({pid})" if label else pid
        if pid not in old_programs:
            changes.append(f"ADDED    {name}: score "
                           f"{new_programs[pid]['score']}/100")
            continue
        if pid not in new_programs:
            changes.append(f"REMOVED  {name}: was score "
                           f"{old_programs[pid]['score']}/100")
            continue
        o, n = old_programs[pid], new_programs[pid]
        if o.get("authority") != n.get("authority") or \
                o.get("authority_class") != n.get("authority_class"):
            changes.append(
                f"ALERT    {name}: upgrade authority changed "
                f"{o.get('authority')} ({o.get('authority_class')}) -> "
                f"{n.get('authority')} ({n.get('authority_class')})"
            )
        if o.get("deploy_slot") != n.get("deploy_slot"):
            changes.append(
                f"REDEPLOY {name}: deploy slot {o.get('deploy_slot')} -> "
                f"{n.get('deploy_slot')} ({n.get('deploy_date') or '?'})"
            )
        if o.get("idl_published") != n.get("idl_published"):
            changes.append(
                f"IDL      {name}: IDL published "
                f"{o.get('idl_published')} -> {n.get('idl_published')}"
            )
        if o.get("score") != n.get("score"):
            changes.append(
                f"SCORE    {name}: {o.get('score')} -> {n.get('score')} "
                f"({n.get('grade')})"
            )
        if o.get("exists") != n.get("exists"):
            changes.append(
                f"EXISTS   {name}: exists {o.get('exists')} -> "
                f"{n.get('exists')}"
            )
    return changes


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def _load_snapshot(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if "programs" not in data:
        raise ValueError(f"{path} is not a trust-checker snapshot "
                         "(missing 'programs')")
    return data


def cmd_check(args, rpc) -> int:
    report = inspect_program(rpc, args.program_id, label=args.label)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(render_text(report))
    if args.snapshot:
        snapshot = make_snapshot([report], rpc.url)
        with open(args.snapshot, "w", encoding="utf-8") as fh:
            json.dump(snapshot, fh, indent=2)
        print(f"Snapshot saved to {args.snapshot}", file=sys.stderr)
    return 0


def cmd_batch(args, rpc) -> int:
    entries = []
    with open(args.file, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "," in line:
                pid, label = line.split(",", 1)
                entries.append((pid.strip(), label.strip() or None))
            else:
                entries.append((line, None))
    if not entries:
        print(f"No program IDs found in {args.file}", file=sys.stderr)
        return 2

    reports = []
    for i, (pid, label) in enumerate(entries):
        if i:
            time.sleep(args.delay)  # be polite to public RPC
        print(f"[{i + 1}/{len(entries)}] checking {label or pid}...",
              file=sys.stderr)
        try:
            reports.append(inspect_program(rpc, pid, label=label))
        except ValueError as e:
            print(f"  skipped: {e}", file=sys.stderr)

    snapshot = make_snapshot(reports, rpc.url)
    markdown = render_markdown(reports, snapshot["generated_at"], rpc.url)
    with open(args.out_md, "w", encoding="utf-8") as fh:
        fh.write(markdown)
    with open(args.out_json, "w", encoding="utf-8") as fh:
        json.dump(snapshot, fh, indent=2)

    for r in sorted(reports, key=lambda r: -r["score"]):
        print(f"{r['score']:>3}/100 [{r['grade']:<18}] "
              f"{r['label'] or r['program_id']}")
    print(f"\nMarkdown report: {args.out_md}", file=sys.stderr)
    print(f"JSON summary:    {args.out_json}", file=sys.stderr)
    return 0


def cmd_diff(args, rpc) -> int:
    old = _load_snapshot(args.old)
    new = _load_snapshot(args.new)
    changes = diff_snapshots(old, new)
    if not changes:
        print("No changes detected.")
        return 0
    print(f"{len(changes)} change(s) detected:")
    for change in changes:
        print(f"  {change}")
    return 1  # nonzero so cron/watch scripts can alert on change


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="trust_checker.py",
        description="Solana Program Trust Checker: who can change the rules "
                    "under you? Read-only RPC inspection, 0-100 trust score.",
    )
    parser.add_argument("--rpc", default=DEFAULT_RPC,
                        help=f"JSON-RPC endpoint (default {DEFAULT_RPC})")
    parser.add_argument("--version", action="version",
                        version=f"solana-trust-checker {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="full trust report for one program")
    p_check.add_argument("program_id")
    p_check.add_argument("--label", help="human-readable name for the program")
    p_check.add_argument("--json", action="store_true",
                         help="machine-readable JSON output")
    p_check.add_argument("--snapshot", metavar="FILE",
                         help="also save a snapshot JSON (for diff/watch mode)")

    p_batch = sub.add_parser(
        "batch", help="report for many programs (one ID per line, "
                      "optional 'id,label')")
    p_batch.add_argument("file")
    p_batch.add_argument("--out-md", default="trust-report.md",
                         help="Markdown report path (default trust-report.md)")
    p_batch.add_argument("--out-json", default="trust-summary.json",
                         help="JSON summary path (default trust-summary.json)")
    p_batch.add_argument("--delay", type=float, default=0.3,
                         help="seconds between programs (default 0.3)")

    p_diff = sub.add_parser(
        "diff", help="compare two snapshots; exit 1 if anything changed")
    p_diff.add_argument("old")
    p_diff.add_argument("new")

    args = parser.parse_args(argv)
    rpc = RpcClient(args.rpc)
    handler = {"check": cmd_check, "batch": cmd_batch, "diff": cmd_diff}[
        args.command
    ]
    try:
        return handler(args, rpc)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except RpcError as e:
        print(f"RPC error: {e}", file=sys.stderr)
        return 1
    except OSError as e:
        print(f"file error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
