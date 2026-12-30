#!/usr/bin/env python3
"""adblock-cli: Agent-friendly hosts-based ad-domain blocker with remote sync and allowlist."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEFAULT_RULES_FILE = SCRIPT_DIR / "rules.txt"
DEFAULT_ALLOWLIST_FILE = SCRIPT_DIR / "allowlist.txt"
DEFAULT_HOSTS_FILE = (
    Path(os.environ.get("SystemRoot", r"C:\Windows"))
    / "System32"
    / "drivers"
    / "etc"
    / "hosts"
    if os.name == "nt"
    else Path("/etc/hosts")
)

BLOCK_START = "# >>> adblock-cli start (managed by adblock.py)"
BLOCK_END = "# <<< adblock-cli end"

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
BLOCKED_RESERVED = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
}

PRESETS: dict[str, dict[str, str]] = {
    "stevenblack": {
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "description": "StevenBlack unified hosts (global adware + malware)",
    },
    "anti-ad": {
        "url": "https://anti-ad.net/domains.txt",
        "description": "anti-AD domain list (Chinese + global ads and trackers)",
    },
}


class ActionableParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        sys.stderr.write(f"Error: {message}\n")
        sys.stderr.write(f"  Run `{self.prog} --help` for options and examples.\n")
        raise SystemExit(2)


def fail(message: str, examples: list[str] | None = None, code: int = 2) -> None:
    sys.stderr.write(f"Error: {message}\n")
    for ex in examples or []:
        sys.stderr.write(f"  {ex}\n")
    raise SystemExit(code)


def emit(data: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(data, ensure_ascii=False, indent=2))
        return
    for key, val in data.items():
        if isinstance(val, list):
            print(f"{key}: {', '.join(str(v) for v in val) if val else '(none)'}")
        elif isinstance(val, bool):
            print(f"{key}: {'true' if val else 'false'}")
        else:
            print(f"{key}: {val}")


def parse_domain_candidate(raw: str) -> str | None:
    """Extract a valid domain from a hosts line, plain domain, or ||domain^ rule."""
    line = raw.split("#", 1)[0].split("!", 1)[0].strip().lower()
    if not line:
        return None
    if line.startswith("||") and "^" in line:
        candidate = line[2:].split("^", 1)[0].strip()
    else:
        parts = line.split()
        if len(parts) >= 2 and parts[0] in {"0.0.0.0", "127.0.0.1", "::", "::1"}:
            candidate = parts[1]
        elif len(parts) == 1:
            candidate = parts[0]
        else:
            return None
    candidate = candidate.rstrip(".")
    if candidate in BLOCKED_RESERVED or not DOMAIN_RE.match(candidate):
        return None
    return candidate


def normalize_domain_strict(raw: str) -> str | None:
    line = raw.split("#", 1)[0].strip()
    if not line:
        return None
    parsed = parse_domain_candidate(line)
    if not parsed:
        fail(
            f"Invalid or reserved domain: {line!r}",
            ["python adblock.py add --domain doubleclick.net"],
        )
    return parsed


def load_domain_file(path: Path) -> list[str]:
    if not path.exists():
        return []
    domains: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        d = parse_domain_candidate(line)
        if d:
            domains.add(d)
    return sorted(domains)


def save_domain_file(path: Path, domains: list[str], header: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "".join(f"{d}\n" for d in sorted(set(domains)))
    path.write_text(f"{header}\n{body}", encoding="utf-8")


def get_effective_rules(rules_file: Path, allowlist_file: Path) -> tuple[list[str], list[str], list[str]]:
    rules = load_domain_file(rules_file)
    allowlist = load_domain_file(allowlist_file)
    allow_set = set(allowlist)
    effective = [d for d in rules if d not in allow_set]
    return rules, allowlist, effective


def read_hosts(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return b""


def parse_managed_block(hosts_text: str) -> tuple[str, list[str], bool]:
    lines = hosts_text.splitlines(keepends=True)
    start_idx = end_idx = None
    for i, line in enumerate(lines):
        if line.strip() == BLOCK_START and start_idx is None:
            start_idx = i
        elif line.strip() == BLOCK_END and start_idx is not None:
            end_idx = i
            break
    if start_idx is None or end_idx is None:
        return hosts_text, [], False

    applied: list[str] = []
    for line in lines[start_idx + 1 : end_idx]:
        parts = line.strip().split()
        if len(parts) >= 2 and parts[0] in {"0.0.0.0", "127.0.0.1"}:
            applied.append(parts[1].lower())

    # Drop the separator inserted by build_hosts_with_block without rewriting
    # unrelated entries, their line endings, or a final line without a newline.
    # Older Windows releases translated CRLF twice, producing CR CR LF.
    if lines[end_idx].endswith("\r") and lines[end_idx + 1 : end_idx + 2] == ["\r\n"]:
        end_idx += 1
    if start_idx and lines[start_idx - 1] in ("\r\n", "\n"):
        start_idx -= 1
        if start_idx and lines[start_idx - 1] == "\r":
            start_idx -= 1
    cleaned = "".join(lines[:start_idx] + lines[end_idx + 1 :])
    return cleaned, sorted(set(applied)), True


def build_hosts_with_block(base_text: str, domains: list[str]) -> str:
    sep = "\r\n" if "\r\n" in base_text else ("\r\n" if os.name == "nt" else "\n")
    base = base_text.rstrip("\r\n")
    block_lines = [BLOCK_START, *(f"0.0.0.0 {d}" for d in sorted(set(domains))), BLOCK_END]
    block = sep.join(block_lines) + sep
    if not base:
        return block
    return base + sep + sep + block


def write_hosts_safely(hosts_file: Path, content: str, cmd_hint: str) -> Path | None:
    backup_path = hosts_file.with_name(hosts_file.name + ".adblock.bak")
    try:
        if hosts_file.exists() and not backup_path.exists():
            shutil.copy2(hosts_file, backup_path)
        hosts_file.parent.mkdir(parents=True, exist_ok=True)
        hosts_file.write_bytes(content.encode("utf-8", errors="surrogateescape"))
        return backup_path if backup_path.exists() else None
    except PermissionError:
        fail(
            f"Permission denied writing to {hosts_file}. Run PowerShell as Administrator (or use sudo on Linux/macOS).",
            [f"python {Path(__file__).resolve()} {cmd_hint}"],
            code=1,
        )


def windows_system_hosts(path: Path) -> bool:
    # Never register a reboot operation for a custom --hosts-file.
    return os.name == "nt" and path == DEFAULT_HOSTS_FILE and not path.is_symlink()


def pending_disable(path: Path) -> bool:
    """Check the actual boot queue. A leftover staging file alone proves nothing."""
    if not windows_system_hosts(path):
        return False
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager") as key:
            entries, _ = winreg.QueryValueEx(key, "PendingFileRenameOperations")
    except FileNotFoundError:
        return False
    target = ("\\??\\" + str(path)).casefold()
    for src, dst in zip(entries, entries[1:]):
        if dst.lstrip("!").casefold() == target and src.casefold().startswith(target + ".adblock-"):
            return True
    return False


def open_windows_hosts(path: Path):
    """Open without truncating. The CRT can map both sharing violations and access denied to EACCES."""
    import ctypes
    import msvcrt
    from ctypes import wintypes as w

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID, w.DWORD, w.DWORD, w.HANDLE]
    create.restype = w.HANDLE
    # GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, OPEN_EXISTING
    handle = create(str(path), 0xC0000000, 1, None, 3, 0, None)
    if handle == w.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        fd = msvcrt.open_osfhandle(handle, os.O_RDWR | os.O_BINARY)
    except OSError:
        kernel.CloseHandle(w.HANDLE(handle))
        raise
    return os.fdopen(fd, "r+b")


def replace_on_reboot(source: Path, target: Path) -> None:
    import ctypes

    move = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
    move.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    move.restype = ctypes.c_int
    # MOVEFILE_REPLACE_EXISTING | MOVEFILE_DELAY_UNTIL_REBOOT
    if not move(str(source), str(target), 0x1 | 0x4):
        raise ctypes.WinError(ctypes.get_last_error())


def stage_disable(path: Path, original: bytes, cleaned: bytes) -> Path:
    """Keep a fresh backup and stage a verified snapshot next to the system hosts file."""
    import uuid

    stem = path.name + ".adblock-" + uuid.uuid4().hex
    backup = path.with_name(stem + ".bak")
    staged = path.with_name(stem + ".new")
    with backup.open("xb") as out:
        out.write(original)
    if backup.read_bytes() != original:
        raise OSError("Could not verify hosts backup")
    out = staged.open("xb")
    try:
        with out:
            out.write(cleaned)
            out.flush()
            os.fsync(out.fileno())
        if staged.read_bytes() != cleaned or path.read_bytes() != original:
            raise OSError("Staged copy failed verification or hosts changed; retry disable")
        replace_on_reboot(staged, path)
    except OSError:
        staged.unlink()
        raise
    return backup


def disable_windows(path: Path, original: bytes, cleaned: bytes, allow_reboot: bool) -> tuple[Path, bool]:
    try:
        stream = open_windows_hosts(path)
    except OSError as exc:
        if getattr(exc, "winerror", None) != 32:
            raise
        if not allow_reboot:
            fail("Hosts is in use. Omit --no-reboot-fallback to schedule removal at restart.", code=1)
        return stage_disable(path, original, cleaned), True

    with stream:
        if stream.read() != original:
            raise OSError("Hosts changed; retry disable")
        backup = path.with_name(path.name + ".adblock.bak")
        if not backup.exists():
            with backup.open("xb") as out:
                out.write(original)
        stream.seek(0)
        stream.write(cleaned)
        stream.truncate()
    return backup, False


def report_pending(args: argparse.Namespace, count: int, backup: Path | None = None) -> None:
    data = {
        "status": "pending_reboot",
        "reboot_required": True,
        "removed_count": 0,
        "applied_count": count,
        "hosts_file": str(args.hosts_file),
        "dns_flushed": False,
        "next_step": "Restart Windows, then run 'python adblock.py status'. Do not edit hosts before restarting.",
    }
    if backup:
        data["backup_file"] = str(backup)
    emit(data, args.json)


def collect_input_domains(args: argparse.Namespace, cmd: str) -> list[str]:
    raw_items: list[str] = list(args.domain or [])
    if args.stdin:
        raw_items.extend(sys.stdin.read().splitlines())
    if not raw_items:
        fail(
            f"No domain specified for `{cmd}`.",
            [
                f"python adblock.py {cmd} --domain ads.example.com",
                f"echo ads.example.com | python adblock.py {cmd} --stdin",
            ],
        )
    parsed = [d for item in raw_items if (d := normalize_domain_strict(item))]
    if not parsed:
        fail(
            "Input contained no valid domains.",
            [f"python adblock.py {cmd} --domain ads.example.com"],
        )
    return sorted(set(parsed))


def cmd_status(args: argparse.Namespace) -> None:
    rules, allowlist, effective = get_effective_rules(args.rules_file, args.allowlist_file)
    hosts_text = read_hosts(args.hosts_file).decode("utf-8", errors="surrogateescape")
    _, applied, has_block = parse_managed_block(hosts_text)
    pending = pending_disable(args.hosts_file)
    emit(
        {
            "status": "pending_reboot" if pending else ("applied" if has_block else "disabled"),
            "reboot_required": pending,
            "applied": has_block,
            "in_sync": has_block and (applied == effective),
            "rules_count": len(rules),
            "allowlist_count": len(allowlist),
            "effective_count": len(effective),
            "applied_count": len(applied),
            "rules_file": str(args.rules_file),
            "allowlist_file": str(args.allowlist_file),
            "hosts_file": str(args.hosts_file),
        },
        args.json,
    )


def cmd_list(args: argparse.Namespace) -> None:
    rules, allowlist, effective = get_effective_rules(args.rules_file, args.allowlist_file)
    target = effective if args.effective else rules
    if args.json:
        print(
            json.dumps(
                {
                    "rules_count": len(rules),
                    "allowlist_count": len(allowlist),
                    "effective_count": len(effective),
                    "domains": target,
                },
                indent=2,
            )
        )
        return
    if not target:
        print("(no rules)")
        return
    for d in target:
        print(d)


def cmd_add(args: argparse.Namespace) -> None:
    incoming = collect_input_domains(args, "add")
    existing = set(load_domain_file(args.rules_file))
    added = sorted(d for d in incoming if d not in existing)
    if added:
        save_domain_file(
            args.rules_file,
            sorted(existing | set(added)),
            "# adblock-cli domain list (one domain per line)",
        )
    emit(
        {
            "status": "added" if added else "unchanged",
            "added_count": len(added),
            "total_rules": len(existing | set(added)),
            "rules_file": str(args.rules_file),
        },
        args.json,
    )


def cmd_remove(args: argparse.Namespace) -> None:
    targets = set(collect_input_domains(args, "remove"))
    existing = set(load_domain_file(args.rules_file))
    removed = sorted(existing & targets)
    if removed:
        save_domain_file(
            args.rules_file,
            sorted(existing - targets),
            "# adblock-cli domain list (one domain per line)",
        )
    emit(
        {
            "status": "removed" if removed else "unchanged",
            "removed_count": len(removed),
            "total_rules": len(existing - targets),
            "rules_file": str(args.rules_file),
        },
        args.json,
    )


def cmd_allow(args: argparse.Namespace) -> None:
    if args.list:
        allowed = load_domain_file(args.allowlist_file)
        if args.json:
            print(json.dumps({"allowlist_count": len(allowed), "domains": allowed}, indent=2))
            return
        if not allowed:
            print("(empty allowlist)")
            return
        for d in allowed:
            print(d)
        return

    targets = set(collect_input_domains(args, "allow"))
    existing = set(load_domain_file(args.allowlist_file))
    if args.remove:
        changed = sorted(existing & targets)
        updated = sorted(existing - targets)
        status = "removed" if changed else "unchanged"
    else:
        changed = sorted(targets - existing)
        updated = sorted(existing | targets)
        status = "allowed" if changed else "unchanged"

    if changed:
        save_domain_file(
            args.allowlist_file,
            updated,
            "# adblock-cli allowlist (domains here are never blocked by apply)",
        )
    emit(
        {
            "status": status,
            "changed_count": len(changed),
            "allowlist_count": len(updated),
            "allowlist_file": str(args.allowlist_file),
        },
        args.json,
    )


def fetch_url_text(url: str, timeout: int) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "adblock-cli/1.1"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="ignore")
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        fail(
            f"Failed to fetch {url}: {exc}",
            [
                "python adblock.py sync --list-presets",
                "python adblock.py sync --preset stevenblack --dry-run",
            ],
            code=1,
        )


def cmd_sync(args: argparse.Namespace) -> None:
    if args.list_presets:
        if args.json:
            print(json.dumps({"presets": PRESETS}, indent=2))
            return
        for name, meta in PRESETS.items():
            print(f"{name}: {meta['url']} ({meta['description']})")
        return

    urls: list[str] = []
    for preset in args.preset or []:
        if preset not in PRESETS:
            fail(
                f"Unknown preset: {preset!r}. Available: {', '.join(PRESETS)}",
                ["python adblock.py sync --list-presets"],
            )
        urls.append(PRESETS[preset]["url"])
    urls.extend(args.url or [])

    if not urls:
        fail(
            "No source specified for `sync`. Pass --preset or --url.",
            [
                "python adblock.py sync --list-presets",
                "python adblock.py sync --preset stevenblack --dry-run",
                "python adblock.py sync --preset anti-ad",
            ],
        )

    fetched: set[str] = set()
    for url in urls:
        text = fetch_url_text(url, args.timeout)
        for line in text.splitlines():
            d = parse_domain_candidate(line)
            if d:
                fetched.add(d)

    if not fetched:
        fail(
            "Fetched sources contained 0 valid domains.",
            ["python adblock.py sync --preset stevenblack --dry-run"],
            code=1,
        )

    existing = set(load_domain_file(args.rules_file))
    merged = fetched if args.replace else (existing | fetched)
    added_count = len(merged - existing)

    if args.dry_run:
        emit(
            {
                "status": "dry_run",
                "sources_count": len(urls),
                "fetched_count": len(fetched),
                "would_add_count": added_count,
                "would_total_rules": len(merged),
                "rules_file": str(args.rules_file),
            },
            args.json,
        )
        return

    if merged != existing:
        save_domain_file(
            args.rules_file,
            sorted(merged),
            "# adblock-cli domain list (one domain per line)",
        )
        status = "synced"
    else:
        status = "unchanged"

    emit(
        {
            "status": status,
            "sources_count": len(urls),
            "fetched_count": len(fetched),
            "added_count": added_count,
            "total_rules": len(merged),
            "rules_file": str(args.rules_file),
        },
        args.json,
    )


def cmd_apply(args: argparse.Namespace) -> None:
    if not args.dry_run and not args.yes:
        fail(
            "`apply` modifies the hosts file; pass --dry-run to preview or --yes to apply.",
            [
                "python adblock.py apply --dry-run",
                "python adblock.py apply --yes --flush-dns",
            ],
        )
    rules, allowlist, effective = get_effective_rules(args.rules_file, args.allowlist_file)
    if not args.dry_run and pending_disable(args.hosts_file):
        fail("Disable is pending. Restart Windows before running apply.", code=1)
    if not effective:
        fail(
            f"No effective domains to block (rules={len(rules)}, allowlist={len(allowlist)}).",
            ["python adblock.py add --domain doubleclick.net"],
        )
    hosts_text = read_hosts(args.hosts_file).decode("utf-8", errors="surrogateescape")
    cleaned, applied, has_block = parse_managed_block(hosts_text)
    if has_block and applied == effective:
        emit(
            {
                "status": "unchanged",
                "applied_count": len(effective),
                "allowlist_skipped": len(rules) - len(effective),
                "hosts_file": str(args.hosts_file),
            },
            args.json,
        )
        return

    new_text = build_hosts_with_block(cleaned, effective)
    if args.dry_run:
        emit(
            {
                "status": "dry_run",
                "would_apply_count": len(effective),
                "allowlist_skipped": len(rules) - len(effective),
                "hosts_file": str(args.hosts_file),
            },
            args.json,
        )
        return

    backup = write_hosts_safely(args.hosts_file, new_text, "apply --yes --flush-dns")
    dns_flushed = False
    if args.flush_dns and os.name == "nt":
        res = subprocess.run(["ipconfig", "/flushdns"], capture_output=True)
        dns_flushed = res.returncode == 0
    emit(
        {
            "status": "applied",
            "applied_count": len(effective),
            "allowlist_skipped": len(rules) - len(effective),
            "hosts_file": str(args.hosts_file),
            "backup_file": str(backup) if backup else "(none)",
            "dns_flushed": dns_flushed,
        },
        args.json,
    )


def cmd_disable(args: argparse.Namespace) -> None:
    if not args.dry_run and not args.yes:
        fail(
            "`disable` modifies the hosts file; pass --dry-run to preview or --yes to remove rules.",
            [
                "python adblock.py disable --dry-run",
                "python adblock.py disable --yes --flush-dns",
            ],
        )
    original = read_hosts(args.hosts_file)
    hosts_text = original.decode("utf-8", errors="surrogateescape")
    cleaned, applied, has_block = parse_managed_block(hosts_text)
    markers = [line.strip() for line in hosts_text.splitlines() if line.strip() in (BLOCK_START, BLOCK_END)]
    if markers and markers != [BLOCK_START, BLOCK_END]:
        fail("Incomplete or duplicate adblock-cli markers. Check hosts before disabling.", code=1)
    if not args.dry_run and pending_disable(args.hosts_file):
        report_pending(args, len(applied))
        return
    if not has_block:
        emit(
            {
                "status": "unchanged",
                "reboot_required": False,
                "removed_count": 0,
                "hosts_file": str(args.hosts_file),
            },
            args.json,
        )
        return
    if args.dry_run:
        emit(
            {
                "status": "dry_run",
                "would_remove_count": len(applied),
                "hosts_file": str(args.hosts_file),
            },
            args.json,
        )
        return

    if windows_system_hosts(args.hosts_file):
        backup, pending = disable_windows(
            args.hosts_file, original, cleaned.encode("utf-8", errors="surrogateescape"), not args.no_reboot_fallback
        )
        if pending:
            report_pending(args, len(applied), backup)
            return
    else:
        backup = write_hosts_safely(args.hosts_file, cleaned, "disable --yes --flush-dns")
    dns_flushed = False
    if args.flush_dns and os.name == "nt":
        res = subprocess.run(["ipconfig", "/flushdns"], capture_output=True)
        dns_flushed = res.returncode == 0
    emit(
        {
            "status": "disabled",
            "reboot_required": False,
            "removed_count": len(applied),
            "hosts_file": str(args.hosts_file),
            "backup_file": str(backup) if backup else "(none)",
            "dns_flushed": dns_flushed,
        },
        args.json,
    )


def build_parser() -> ActionableParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument(
        "--rules-file",
        type=Path,
        default=DEFAULT_RULES_FILE,
        help=f"Path to domain rules file (default: {DEFAULT_RULES_FILE})",
    )
    common.add_argument(
        "--allowlist-file",
        type=Path,
        default=DEFAULT_ALLOWLIST_FILE,
        help=f"Path to allowlist file (default: {DEFAULT_ALLOWLIST_FILE})",
    )
    common.add_argument(
        "--hosts-file",
        type=Path,
        default=DEFAULT_HOSTS_FILE,
        help=f"Path to hosts file (default: {DEFAULT_HOSTS_FILE})",
    )
    common.add_argument("--json", action="store_true", help="Output machine-readable JSON")

    parser = ActionableParser(
        prog="adblock.py",
        description="Manage hosts-based ad-domain blocking rules safely and idempotently.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python adblock.py status\n"
            "  python adblock.py sync --preset anti-ad --dry-run\n"
            "  python adblock.py allow --domain good.example.com\n"
            "  python adblock.py apply --dry-run\n"
            "  python adblock.py apply --yes --flush-dns\n"
            "  python adblock.py disable --yes --flush-dns"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser(
        "status",
        parents=[common],
        help="Show rule counts, allowlist count, and hosts sync status",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n  python adblock.py status\n  python adblock.py status --json",
    )
    p_status.set_defaults(func=cmd_status)

    p_list = sub.add_parser(
        "list",
        parents=[common],
        help="List domains in the local rules file",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python adblock.py list\n"
            "  python adblock.py list --effective --json"
        ),
    )
    p_list.add_argument("--effective", action="store_true", help="Exclude allowlisted domains")
    p_list.set_defaults(func=cmd_list)

    p_add = sub.add_parser(
        "add",
        parents=[common],
        help="Add one or more ad domains (idempotent)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python adblock.py add --domain doubleclick.net\n"
            "  python adblock.py add --domain a.ads.test --domain b.ads.test\n"
            "  type more-ads.txt | python adblock.py add --stdin"
        ),
    )
    p_add.add_argument("--domain", action="append", help="Domain to block (repeatable)")
    p_add.add_argument("--stdin", action="store_true", help="Read domains from stdin (one per line)")
    p_add.set_defaults(func=cmd_add)

    p_rm = sub.add_parser(
        "remove",
        parents=[common],
        help="Remove one or more domains from rules (idempotent)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python adblock.py remove --domain doubleclick.net\n"
            "  echo doubleclick.net | python adblock.py remove --stdin"
        ),
    )
    p_rm.add_argument("--domain", action="append", help="Domain to remove (repeatable)")
    p_rm.add_argument("--stdin", action="store_true", help="Read domains from stdin")
    p_rm.set_defaults(func=cmd_remove)

    p_allow = sub.add_parser(
        "allow",
        parents=[common],
        help="Manage allowlist domains that are never blocked by apply",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python adblock.py allow --domain good.example.com\n"
            "  python adblock.py allow --remove --domain good.example.com\n"
            "  python adblock.py allow --list"
        ),
    )
    p_allow.add_argument("--domain", action="append", help="Domain to allowlist (repeatable)")
    p_allow.add_argument("--stdin", action="store_true", help="Read domains from stdin")
    p_allow.add_argument("--remove", action="store_true", help="Remove domains from allowlist")
    p_allow.add_argument("--list", action="store_true", help="List allowlisted domains")
    p_allow.set_defaults(func=cmd_allow)

    p_sync = sub.add_parser(
        "sync",
        parents=[common],
        help="Fetch and merge remote open-source adblock rule lists",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python adblock.py sync --list-presets\n"
            "  python adblock.py sync --preset anti-ad --dry-run\n"
            "  python adblock.py sync --preset stevenblack\n"
            "  python adblock.py sync --url https://example.com/hosts.txt --replace"
        ),
    )
    p_sync.add_argument(
        "--preset",
        action="append",
        help=f"Built-in rule preset ({', '.join(PRESETS)}; repeatable)",
    )
    p_sync.add_argument("--url", action="append", help="Custom rule list URL (repeatable)")
    p_sync.add_argument("--replace", action="store_true", help="Replace local rules instead of merging")
    p_sync.add_argument("--dry-run", action="store_true", help="Preview fetched counts without saving")
    p_sync.add_argument("--timeout", type=int, default=20, help="HTTP timeout in seconds (default: 20)")
    p_sync.add_argument("--list-presets", action="store_true", help="List built-in rule presets")
    p_sync.set_defaults(func=cmd_sync)

    p_apply = sub.add_parser(
        "apply",
        parents=[common],
        help="Apply effective rules to hosts file inside a managed block (idempotent)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python adblock.py apply --dry-run\n"
            "  python adblock.py apply --yes --flush-dns\n"
            "  python adblock.py apply --hosts-file test_hosts --yes"
        ),
    )
    p_apply.add_argument("--dry-run", action="store_true", help="Preview changes without writing")
    p_apply.add_argument("--yes", "--force", dest="yes", action="store_true", help="Write changes without prompting")
    p_apply.add_argument("--flush-dns", action="store_true", help="Run ipconfig /flushdns after writing (Windows)")
    p_apply.set_defaults(func=cmd_apply)

    p_disable = sub.add_parser(
        "disable",
        parents=[common],
        help="Remove the managed block from hosts file (idempotent)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python adblock.py disable --dry-run\n"
            "  python adblock.py disable --yes --flush-dns"
        ),
    )
    p_disable.add_argument("--dry-run", action="store_true", help="Preview removal without writing")
    p_disable.add_argument("--yes", "--force", dest="yes", action="store_true", help="Write changes without prompting")
    p_disable.add_argument("--flush-dns", action="store_true", help="Run ipconfig /flushdns after writing (Windows)")
    p_disable.add_argument(
        "--no-reboot-fallback",
        action="store_true",
        help="Fail if Windows locks the system hosts file. By default disable schedules removal at next restart.",
    )
    p_disable.set_defaults(func=cmd_disable)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except OSError as exc:
        if getattr(exc, "winerror", None) == 32:
            fail(f"{exc}. File is in use. No reboot operation was scheduled.", code=1)
        if isinstance(exc, PermissionError):
            fail(f"{exc}. Run PowerShell as Administrator on Windows or use sudo on Linux/macOS.", code=1)
        fail(str(exc), code=1)


if __name__ == "__main__":
    main()
