# GPPHunter

[![CI](https://github.com/BegdeBekir/GPPHunter/actions/workflows/ci.yml/badge.svg)](https://github.com/BegdeBekir/GPPHunter/actions/workflows/ci.yml) ![Python](https://img.shields.io/badge/python-3.10%2B-blue) ![License](https://img.shields.io/badge/license-MIT-green) ![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)

**Find and decrypt Group Policy Preferences passwords (cpassword, MS14-025) and credentials in logon / startup scripts on SYSVOL and NETLOGON.**

Before MS14-025, the Group Policy editor let administrators set local account, service and scheduled-task passwords
through Group Policy Preferences. The password is stored in SYSVOL as `cpassword`, AES-256 encrypted with a key that
Microsoft published in the protocol documentation, so any domain user can decrypt it. The patch stopped new ones from
being created but never deleted the old XML files: they are still found in many domains, usually holding the local
administrator password of every workstation or server the GPO applied to.

GPPHunter reads SYSVOL and NETLOGON over SMB as any domain user, finds every preference file with a cpassword
(Groups, Services, ScheduledTasks, DataSources, Drives, Printers), decrypts it, and also scans logon / startup scripts
for `net use` passwords, `ConvertTo-SecureString -AsPlainText`, AutoLogon `DefaultPassword` and similar.

Step **8** of the internal network pentest toolkit — see [the full list](#the-toolkit).

## What it finds

| Check | Severity | What it means |
|---|---|---|
| `gpp-cpassword` | critical | A preference XML stores a decryptable password (account, GPO, last-changed date reported) |
| `sysvol-script-net-use-password` | high | `net use … /user:X password` in a domain script |
| `sysvol-script-securestring-plaintext` | high | `ConvertTo-SecureString 'pw' -AsPlainText` in a domain script |
| `sysvol-script-autologon-registry` | high | AutoLogon DefaultPassword written by a script |
| `sysvol-script-password-assignment / runas-savecred` | high | Other passwords and saved run-as credentials in scripts |

## How it works

1. SMB session as the account from `-u` (any domain user; NT hash accepted), falling back to anonymous / guest.
2. Walk `SYSVOL` and `NETLOGON` (or `--share`), reading `GPT.INI` for GPO display names.
3. Parse every `Preferences\*.xml` and decrypt `cpassword` with the published AES-256-CBC key (pure-Python AES,
   no dependencies).
4. Scan `.bat .cmd .ps1 .vbs .kix …` under `scripts` folders for credentials.
5. The same scripts folder is exposed as both SYSVOL and NETLOGON: duplicates are merged.

## Install

Python 3.10 or newer.

```bash
pip install git+https://github.com/BegdeBekir/GPPHunter
```

Or download the wheel from the [latest release](https://github.com/BegdeBekir/GPPHunter/releases/latest) and `pip install` it. Without installing: `python -m gpphunter …` from a checkout.

## Usage

```bash
# as any domain user
gpphunter 10.0.0.10 -u alice -p 'Summer2026!' -d CORP

# every DC, pass-the-hash, passwords in clear for the report
gpphunter --from dcs.json -u alice -H 8846f7eaee8fb117ad06bdd830b7586c -d CORP --show-secrets -o gpp.json
```

Example output (from the [test lab](#tested-against)):

```text
DC          TYPE              ACCOUNT                   PASSWORD         CHANGED     FILE
----------  ----------------  ------------------------  ---------------  ----------  ------------------------------------------------------------
10.77.0.10  gpp-cpassword     Administrator (built-in)  Lo************!  2019-03-14  \\10.77.0.10\SYSVOL\lab.local\Policies\{31B2F340-016D-11D2-…
10.77.0.10  net-use-password  LAB\svc_map               Ma*****!                     \\10.77.0.10\SYSVOL\lab.local\scripts\logon.bat:2

SEVERITY  TARGET          FINDING
--------  --------------  ---------------------------------------------------------
CRITICAL  10.77.0.10:445  GPP password for 'Administrator (built-in)' in Groups.xml
HIGH      10.77.0.10:445  Credential in a domain script: logon.bat:2
```

### Tool options

| Option | Meaning |
|---|---|
| `-u / -p / -d / -H` | domain account (any user can read SYSVOL) |
| `--show-secrets` | print decrypted passwords (default masked) |
| `--share NAME` | search other shares instead of SYSVOL / NETLOGON |
| `--max-files N` | files per share (default 50000) |
| `--no-anonymous` | do not fall back to anonymous / guest |

### Common options

Every tool in the toolkit shares these.

| Option | Meaning |
|---|---|
| `TARGET …` | IPs, hostnames, CIDR (`10.0.0.0/24`), ranges (`10.0.0.1-50`) or `host:port` |
| `-iL FILE` | read targets from a file, one per line (`-` = stdin) |
| `--from JSON` | take targets from another tool's `-o results.json` (HostSweep, PortProbe, …) |
| `--exclude LIST` | IPs / networks / names never to touch |
| `--max-hosts N` | refuse to run on more hosts than this (default 65536) |
| `-c N` / `--rate N` / `-t SEC` | parallelism, new connections per second, network timeout |
| `-o FILE` | write `.json`, `.jsonl`, `.csv` or `.md` (repeatable) |
| `--format json\|jsonl\|csv` | machine output on stdout instead of the table |
| `--min-severity LEVEL` / `--findings-only` | filter what is shown |
| `-q` / `--debug` / `--no-color` | quiet, per-host errors, plain output |

## Output

The table goes to stdout and progress to stderr, so `> file` keeps only results. With `-o` you get:

- **`.json`** — everything: results, findings (check id, severity, evidence, remediation) and a severity summary. Other tools read it with `--from`.
- **`.csv`** — the results table, safe to open in Excel (cells starting with `= + - @` are escaped).
- **`.md`** — findings and results as Markdown tables, ready to paste into a report.
- **`.jsonl`** — one result per line, for `jq` and log pipelines.

## Chaining

```bash
hostsweep 10.0.0.0/24 -o hosts.json          # DCs are marked
gpphunter --from hosts.json -u alice -p 'Summer2026!' -d CORP -o gpp.json
```

## Safety

Read-only SMB access to SYSVOL / NETLOGON with the account you supply. Decryption happens locally. Passwords are masked in every output unless `--show-secrets`.

- Scope is explicit: nothing is scanned that is not on the command line, in `-iL` or in `--from`, and `--exclude` always wins.
- `--rate`, `-c` and `-t` keep the load predictable on fragile networks.
- Use it only on networks you are authorised to test.

## Tested against

A Docker lab (`10.77.0.0/24`) with a Samba AD domain controller, Samba file servers (SMB1 with signing off, and SMB3 with signing required), Redis, MongoDB, PostgreSQL, MySQL, Memcached, Apache 2.4.49, nginx 1.18 with TLS 1.0, Tomcat 8.5, a legacy host with vsftpd, telnet, SNMP and weak SSH, and xrdp — plus a real Windows 11 24H2 host. A preference file and a logon script were added to the Samba DC's SYSVOL; GPPHunter decrypted the cpassword and found the script password, reporting the shared scripts folder once.

## The toolkit

One tool per step of an internal network penetration test. Each one does one job, reads the previous one's JSON with `--from`, and writes findings with severity, evidence and remediation.

| # | Tool | Finds |
|---|---|---|
| 1 | [HostSweep](https://github.com/BegdeBekir/HostSweep) | Live hosts, NetBIOS names, domain controllers, MAC vendors |
| 2 | [PortProbe](https://github.com/BegdeBekir/PortProbe) | Open TCP/UDP ports with service, product and version |
| 4 | [LegacyWindows](https://github.com/BegdeBekir/LegacyWindows) | End-of-life Windows (2000 … 2012 R2, old 10/11), SMBv1, MS17-010 |
| 5 | [VersionHunter](https://github.com/BegdeBekir/VersionHunter) | End-of-life software and versions with known critical CVEs |
| 6 | [SMBAudit](https://github.com/BegdeBekir/SMBAudit) | SMB signing, SMB1, null sessions, guest access, readable / writable shares |
| 7 | [ShareSecrets](https://github.com/BegdeBekir/ShareSecrets) | Passwords, keys, vaults, unattend files and backups inside readable shares |
| 8 | **GPPHunter** | GPP cpassword (MS14-025) and passwords in logon scripts on SYSVOL / NETLOGON |
| 9 | [LDAPAudit](https://github.com/BegdeBekir/LDAPAudit) | LDAP signing, LDAPS channel binding, anonymous search, cleartext binds |
| 10 | [ADPosture](https://github.com/BegdeBekir/ADPosture) | AD password policy, krbtgt age, privileged groups, risky account flags, stale and EOL objects |
| 11 | [KerberosAudit](https://github.com/BegdeBekir/KerberosAudit) | AS-REP roastable and Kerberoastable accounts, DES / RC4 on the KDC, accounts without AES keys |
| 12 | [DelegationAudit](https://github.com/BegdeBekir/DelegationAudit) | Unconstrained, constrained (protocol transition) and resource-based delegation paths |
| 13 | [ADCSAudit](https://github.com/BegdeBekir/ADCSAudit) | AD CS: ESC1, ESC2, ESC3, ESC4, ESC5, ESC8, ESC9, ESC13, ESC15 |
| 14 | [LAPSAudit](https://github.com/BegdeBekir/LAPSAudit) | LAPS coverage, stopped rotation, who can read local admin passwords |
| 15 | [MAQCheck](https://github.com/BegdeBekir/MAQCheck) | MachineAccountQuota, SeMachineAccountPrivilege, CreateChild ACEs, user-created computers |
| 16 | [CoercionSurface](https://github.com/BegdeBekir/CoercionSurface) | PrinterBug, PetitPotam, DFSCoerce, ShadowCoerce, MS-EVEN, WebClient — detected, never triggered |
| 17 | [ZeroLogonCheck](https://github.com/BegdeBekir/ZeroLogonCheck) | Non-destructive CVE-2020-1472 (ZeroLogon) test |
| 18 | [RPCMap](https://github.com/BegdeBekir/RPCMap) | Anonymous RPC endpoint-mapper inventory with interface names, roles and attack surface |
| 19 | [RelaySurface](https://github.com/BegdeBekir/RelaySurface) | NTLM relay targets: SMB signing, DC LDAP signing / LDAPS channel binding, HTTP(S) NTLM endpoints |
| 20 | [RDPAudit](https://github.com/BegdeBekir/RDPAudit) | NLA, Standard RDP Security, TLS and certificate, OS build, BlueKeep-era hosts |
| 21 | [WinRMAudit](https://github.com/BegdeBekir/WinRMAudit) | WinRM / OMI listeners: Basic and CredSSP auth, unauthenticated Identify, OMIGOD, OS build, certificate |
| 22 | [WSUSAudit](https://github.com/BegdeBekir/WSUSAudit) | WSUS over HTTP, client update policy in Group Policy, user-proxy detection, CVE-2025-59287 surface |
| 23 | [NameResAudit](https://github.com/BegdeBekir/NameResAudit) | LLMNR / NBT-NS / mDNS: passive capture of poisonable queries, responders per host, GPO check |
| 24 | [WPADCheck](https://github.com/BegdeBekir/WPADCheck) | WPAD: wpad.<domain> in DNS and what it serves, PAC servers, LLMNR fall-through, DisableWpad policy |
| 25 | [IPv6Audit](https://github.com/BegdeBekir/IPv6Audit) | Unmanaged IPv6: DHCPv6 clients with no DHCPv6 server (mitm6), router advertisements, DHCPv6 servers, IPv6 GPO |
| 26 | [DNSAudit](https://github.com/BegdeBekir/DNSAudit) | DNS servers: zone transfer (AXFR), unsigned dynamic updates, open recursion, version / end-of-life BIND |
| 27 | [DHCPAudit](https://github.com/BegdeBekir/DHCPAudit) | DHCP servers on the segment (rogue / multiple) and what they hand out: WPAD, DNS, WINS / node type, PXE |
| 28 | [SNMPAudit](https://github.com/BegdeBekir/SNMPAudit) | Vendor-default SNMP communities, what they expose (Windows users, process command lines), writable communities, SNMPv3 engine |
| 29 | [InfraAudit](https://github.com/BegdeBekir/InfraAudit) | Cisco Smart Install, device configs on TFTP, HSRP / VRRP without real authentication |
| 30 | [IPMIAudit](https://github.com/BegdeBekir/IPMIAudit) | BMC / IPMI on UDP 623: cipher suite 0, IPMI 2.0 RAKP hash exposure, anonymous login, IPMI 1.5 weak auth |

## License

MIT — see [LICENSE](LICENSE).
