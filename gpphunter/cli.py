"""GPPHunter — Group Policy Preferences passwords (MS14-025) and credentials in logon scripts on SYSVOL / NETLOGON."""
from __future__ import annotations

import functools
import re
import struct

from . import __version__
from . import _core as core
from . import _smb as smb
from . import gpp

ALL_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)
SCRIPT_EXT = (".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".js", ".kix", ".wsf", ".au3", ".sh", ".ini", ".xml", ".txt")
SCRIPT_RULES = [
    ("net-use-password", re.compile(r"net\s+use\s+\S+.*?/user:\s*(\S+)\s+(?!/)([^\s/]{3,})", re.I)),
    ("runas-savecred", re.compile(r"runas\s+.*?/savecred", re.I)),
    ("securestring-plaintext", re.compile(r"ConvertTo-SecureString\s+(?:-String\s+)?['\"]([^'\"]{3,})['\"]\s+-AsPlainText", re.I)),
    ("password-assignment", re.compile(r"(?<![a-zA-Z0-9-])(?:password|passwd|pwd|kennwort|sifre|parola)\s*[:=]\s*['\"]?([^\s'\";,<>$%{]{4,})", re.I)),
    ("autologon-registry", re.compile(r"DefaultPassword[\"']?\s*[,=]?\s*(?:/d\s+)?[\"']?([^\s\"']{3,})", re.I)),
]


def mask(s: str) -> str:
    return s if len(s) <= 2 else s[:2] + "*" * min(len(s) - 3, 12) + s[-1:]


def connect(host: str, args, label: str):
    c = smb.SMB2(host, args.smb_port, args.timeout)
    try:
        c.negotiate(ALL_DIALECTS)
        if label == "user":
            nthash = bytes.fromhex(args.hashes.split(":")[-1]) if args.hashes else b""
            c.login(args.user, args.password or "", args.domain or "", nthash)
        else:
            c.login("guest" if label == "guest" else "", "")
        c.enable_signing()
        return c
    except (smb.SMBError, OSError, ConnectionError, struct.error, ValueError):
        c.close()
        return None


def walk(c, tid: int, path: str, depth: int, budget: list):
    """Yields (path, entry) for every file under path."""
    if depth > 12 or budget[0] <= 0:
        return
    try:
        entries = c.list_dir(tid, path)
    except (smb.SMBError, OSError, ConnectionError, struct.error):
        return
    for e in entries:
        full = (path + "\\" + e["name"]).lstrip("\\")
        if e["is_dir"]:
            yield from walk(c, tid, full, depth + 1, budget)
        else:
            budget[0] -= 1
            yield full, e


def gpo_of(path: str) -> str:
    m = re.search(r"Policies\\(\{[0-9A-Fa-f-]{36}\})", path)
    return m.group(1) if m else ""


def hunt_host(host: str, args) -> list[dict]:
    order = (["user"] if args.user is not None else []) + ([] if args.no_anonymous else ["anonymous", "guest"])
    for label in order:
        c = connect(host, args, label)
        if not c:
            continue
        try:
            rows = []
            for share in args.shares:
                try:
                    t = c.tree_connect(share)
                except (smb.SMBError, OSError, ConnectionError, struct.error):
                    continue
                try:
                    budget = [args.max_files]
                    names: dict = {}
                    for path, e in walk(c, t.tree_id, "", 0, budget):
                        low = path.lower()
                        base = low.rsplit("\\", 1)[-1]
                        if base == "gpt.ini":
                            try:
                                txt = c.read_file(t.tree_id, path, 4096).decode("latin-1", "replace")
                                m = re.search(r"displayName=(.+)", txt)
                                if m:
                                    names[gpo_of(path)] = m.group(1).strip()
                            except (smb.SMBError, OSError, ConnectionError, struct.error):
                                pass
                            continue
                        is_gpp = base in gpp.GPP_FILES and "\\preferences\\" in low
                        is_script = low.endswith(SCRIPT_EXT) and ("\\scripts\\" in low or share.upper() == "NETLOGON" or "\\scripts" in low)
                        if not (is_gpp or is_script) or e["size"] > 2 << 20:
                            continue
                        try:
                            data = c.read_file(t.tree_id, path, 1 << 20)
                        except (smb.SMBError, OSError, ConnectionError, struct.error):
                            continue
                        text = data.decode("utf-16") if data[:2] in (b"\xff\xfe", b"\xfe\xff") else data.decode("utf-8", "replace")
                        where = "\\\\%s\\%s\\%s" % (host, share, path)
                        if is_gpp:
                            for item in gpp.parse_gpp(text):
                                pw = item["password"]
                                rows.append({"host": host, "file": where, "gpo": gpo_of(path), "type": gpp.GPP_FILES[base], "kind": "gpp-cpassword",
                                             "account": item["user"] or item["name"], "changed": item["changed"][:10],
                                             "password": (pw if args.show_secrets else mask(pw)) if pw is not None else "(could not decrypt)",
                                             "cpassword": item["cpassword"], "session": label, "disabled": item.get("disabled", False)})
                        if is_script:
                            for rid, rx in SCRIPT_RULES:
                                for m in rx.finditer(text):
                                    secret = m.group(m.lastindex) if m.lastindex else ""
                                    if secret and re.match(r"^(\*+|x+|true|false|null|password)$", secret, re.I):
                                        continue
                                    line = text.count("\n", 0, m.start()) + 1
                                    acct = m.group(1) if rid == "net-use-password" else ""
                                    rows.append({"host": host, "file": "%s:%d" % (where, line), "gpo": gpo_of(path), "type": "logon / startup script",
                                                 "kind": rid, "account": acct, "changed": "",
                                                 "password": (secret if args.show_secrets else mask(secret)) if secret else "",
                                                 "session": label})
                    for r in rows:
                        r["gpo_name"] = names.get(r["gpo"], "")
                finally:
                    c.tree_disconnect(t.tree_id)
            return rows
        finally:
            c.close()
    return []


def findings_for(rows: list[dict]) -> list[core.Finding]:
    out = []
    for r in rows:
        if r["kind"] == "gpp-cpassword":
            out.append(core.Finding(r["host"], 445, "gpp-cpassword", "GPP password for '%s' in %s" % (r["account"], r["file"].rsplit("\\", 1)[-1]),
                                    "critical",
                                    "Group Policy Preferences file %s (GPO %s %s, %s) stores a cpassword for %s. The AES key is public "
                                    "(MS-GPPREF), so every domain user can decrypt it. Changed %s; check whether the password is still "
                                    "in use — it is typically a local administrator password shared by every machine the GPO applies to."
                                    % (r["file"], r["gpo"], r["gpo_name"], r["type"], r["account"], r["changed"] or "unknown"),
                                    {"file": r["file"], "gpo": r["gpo"], "gpo_name": r["gpo_name"], "account": r["account"], "password": r["password"],
                                     "session": r["session"]},
                                    "Delete the preference item (and the XML) from SYSVOL, install MS14-025 so the GPMC no longer accepts "
                                    "passwords, rotate the password everywhere it was deployed, and use LAPS for local admin passwords."))
        else:
            out.append(core.Finding(r["host"], 445, "sysvol-script-" + r["kind"], "Credential in a domain script: %s" % r["file"].rsplit("\\", 1)[-1],
                                    "high", "%s readable by %s sessions contains %s%s." % (r["file"], r["session"], r["kind"].replace("-", " "),
                                                                                           " for " + r["account"] if r["account"] else ""),
                                    {"file": r["file"], "account": r["account"], "password": r["password"]},
                                    "Remove the credential from the script, rotate it, and use gMSA / scheduled tasks with stored credentials instead."))
    return out


async def run(args) -> int:
    args.shares = args.share or ["SYSVOL", "NETLOGON"]
    targets = core.build_targets(args, services=("ldap", "kerberos", "smb", "microsoft-ds"), ports=(88, 389, 445))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("gpphunter", __version__, targets=len(hosts))
    core.info("gpphunter: %d host(s), shares %s%s" % (len(hosts), ", ".join(args.shares), "" if args.show_secrets else " (passwords masked; --show-secrets)"),
              args.quiet)
    res = await core.run_all(hosts, functools.partial(hunt_host, args=args), args.concurrency, args.rate, not args.quiet, "dcs")
    rows = [r for rs in res for r in (rs or [])]
    seen = set()
    uniq = []
    for r in rows:  # SYSVOL and NETLOGON expose the same scripts folder: keep one copy
        k = (r["host"], r["kind"], r["account"], r["password"], r["file"].split("\\", 4)[-1].lower().replace("sysvol\\", ""))
        key2 = (r["host"], r["kind"], r["account"], r["password"], r["file"].rsplit("\\", 1)[-1].lower())
        if k in seen or key2 in seen:
            continue
        seen.update((k, key2))
        uniq.append(r)
    report.findings = findings_for(uniq)
    report.results = uniq
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "DC"), ("kind", "TYPE"), ("account", "ACCOUNT"), ("password", "PASSWORD"), ("changed", "CHANGED"),
           ("gpo_name", "GPO"), ("file", "FILE")]


def parser():
    p = core.base_parser("gpphunter", "Find Group Policy Preferences passwords (cpassword, MS14-025) and credentials in logon / "
                         "startup scripts on SYSVOL and NETLOGON, and decrypt them.", __version__,
                         epilog="examples:\n  gpphunter 10.0.0.10 -u alice -p 'Summer2026!' -d CORP\n"
                                "  gpphunter --from hosts.json -u alice -H <NT hash> --show-secrets -o gpp.json")
    g = p.add_argument_group("options")
    g.add_argument("--share", action="append", help="shares to search (default SYSVOL and NETLOGON)")
    g.add_argument("--max-files", type=int, default=50000, help="files per share (default %(default)s)")
    g.add_argument("--show-secrets", action="store_true", help="print decrypted passwords in clear (default masked)")
    g.add_argument("--smb-port", type=int, default=445)
    a = p.add_argument_group("credentials (any domain user can read SYSVOL)")
    a.add_argument("-u", "--user")
    a.add_argument("-p", "--password")
    a.add_argument("-d", "--domain", default="")
    a.add_argument("-H", "--hashes", help="NT hash (LM:NT or NT)")
    a.add_argument("--no-anonymous", action="store_true", help="do not try anonymous / guest when -u is missing or fails")
    p.set_defaults(concurrency=4, timeout=10.0)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
