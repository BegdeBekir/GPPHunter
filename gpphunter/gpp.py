"""Group Policy Preferences parsing and cpassword decryption (MS14-025).

Microsoft published the AES-256 key used for every cpassword in [MS-GPPREF] 2.2.1.1.4, so any domain user who can read
SYSVOL can decrypt them."""
from __future__ import annotations

import base64
import re
import xml.etree.ElementTree as ET
from typing import Optional

from . import _aes as aes

GPP_KEY = bytes.fromhex("4e9906e8fcb66cc9faf49310620ffee8f496e806cc057990209b09a433b66c1b")

# Preference files that can carry a cpassword, and the element whose attributes describe the account.
GPP_FILES = {"groups.xml": "Groups (local users / groups)", "services.xml": "Services (service logon account)",
             "scheduledtasks.xml": "Scheduled tasks (run-as account)", "datasources.xml": "ODBC data sources",
             "drives.xml": "Mapped drives", "printers.xml": "Printers"}


def decrypt_cpassword(cpassword: str) -> Optional[str]:
    if not cpassword:
        return None
    s = cpassword.strip()
    s += "=" * ((4 - len(s) % 4) % 4)
    try:
        data = base64.b64decode(s)
    except ValueError:
        return None
    if not data or len(data) % 16:
        return None
    plain = aes.cbc_decrypt(GPP_KEY, b"\x00" * 16, data)
    pad = plain[-1]
    if 1 <= pad <= 16 and plain.endswith(bytes([pad]) * pad):
        plain = plain[:-pad]
    try:
        return plain.decode("utf-16-le")
    except UnicodeDecodeError:
        return None


def parse_gpp(xml_text: str) -> list[dict]:
    """Every element with a cpassword attribute: account, changed date, action, decrypted password."""
    out = []
    try:
        root = ET.fromstring(xml_text.lstrip("﻿").encode("utf-8"))
    except ET.ParseError:
        for m in re.finditer(r'cpassword="([^"]*)"', xml_text):
            out.append({"element": "?", "name": "", "user": "", "changed": "", "action": "", "cpassword": m.group(1),
                        "password": decrypt_cpassword(m.group(1))})
        return [o for o in out if o["cpassword"]]
    parents = {c: p for p in root.iter() for c in p}
    for el in root.iter():
        cp = el.attrib.get("cpassword")
        if cp is None:
            continue
        outer = parents.get(el)
        user = el.attrib.get("userName") or el.attrib.get("accountName") or el.attrib.get("runAs") or el.attrib.get("username") or ""
        out.append({"element": outer.tag if outer is not None else el.tag,
                    "name": (outer.attrib.get("name", "") if outer is not None else "") or el.attrib.get("name", ""),
                    "user": user, "changed": outer.attrib.get("changed", "") if outer is not None else "",
                    "action": el.attrib.get("action", ""), "disabled": el.attrib.get("acctDisabled", "") == "1",
                    "cpassword": cp, "password": decrypt_cpassword(cp) if cp else None})
    return [o for o in out if o["cpassword"]]
