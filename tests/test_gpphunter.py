import argparse

from gpphunter import _aes as aes
from gpphunter import cli, gpp

EXAMPLE = "j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw"  # Microsoft's documentation example


def test_aes256_fips197_vector():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    assert aes.decrypt_block(key, bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")).hex() == "00112233445566778899aabbccddeeff"


def test_decrypt_cpassword():
    assert gpp.decrypt_cpassword(EXAMPLE) == "Local*P4ssword!"
    assert gpp.decrypt_cpassword("") is None
    assert gpp.decrypt_cpassword("not-base64!!") is None


GROUPS = ('<?xml version="1.0" encoding="utf-8"?><Groups clsid="{x}"><User clsid="{y}" name="Administrator (built-in)" '
          'changed="2019-03-14 09:12:44"><Properties action="U" cpassword="%s" acctDisabled="0" userName="Administrator (built-in)"/>'
          '</User><Group clsid="{z}" name="Administrators"><Properties action="U" groupName="Administrators"/></Group></Groups>' % EXAMPLE)

SERVICES = ('<NTServices clsid="{a}"><NTService clsid="{b}" name="Backup" changed="2017-01-02 03:04:05"><Properties startupType="AUTOMATIC" '
            'serviceName="BackupSvc" accountName="CORP\\svc_backup" cpassword="%s"/></NTService></NTServices>' % EXAMPLE)


def test_parse_groups_and_services():
    g = gpp.parse_gpp(GROUPS)
    assert len(g) == 1 and g[0]["user"] == "Administrator (built-in)" and g[0]["password"] == "Local*P4ssword!"
    assert g[0]["changed"].startswith("2019-03-14")
    s = gpp.parse_gpp(SERVICES)
    assert s[0]["user"] == "CORP\\svc_backup" and s[0]["element"] == "NTService"


def test_parse_broken_xml_falls_back_to_regex():
    assert gpp.parse_gpp('<Groups><User cpassword="%s" userName="x"' % EXAMPLE)[0]["password"] == "Local*P4ssword!"


def test_empty_cpassword_ignored():
    assert gpp.parse_gpp('<Groups><User name="a"><Properties cpassword="" userName="a"/></User></Groups>') == []


class FakeSMB:
    def __init__(self, files):
        self.files = files

    def tree_connect(self, share):
        if share != "SYSVOL":
            raise cli.smb.SMBError(0xC00000CC, "tree connect")
        return cli.smb.TreeInfo(share, 1, 1, 0, 0x1200A9)

    def tree_disconnect(self, tid):
        pass

    def close(self):
        pass

    def list_dir(self, tid, path):
        prefix = (path + "\\") if path else ""
        seen, out = set(), []
        for f, data in self.files.items():
            if f.startswith(prefix):
                rest = f[len(prefix):]
                name = rest.split("\\", 1)[0]
                if name not in seen:
                    seen.add(name)
                    out.append({"name": name, "size": len(data), "is_dir": "\\" in rest, "mtime": 0, "attrs": 0})
        return out

    def read_file(self, tid, path, limit):
        return self.files[path][:limit]


def test_hunt_host_finds_gpp_and_script(monkeypatch):
    files = {"corp.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\GPT.INI": b"[General]\r\ndisplayName=Default Domain Policy\r\n",
             "corp.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\Machine\\Preferences\\Groups\\Groups.xml": GROUPS.encode(),
             "corp.local\\scripts\\logon.bat": b"net use H: \\\\fs\\home /user:CORP\\svc_map Map2018!\r\n",
             "corp.local\\scripts\\clean.bat": b"del /q %TEMP%\\*\r\n"}
    monkeypatch.setattr(cli, "connect", lambda host, args, label: FakeSMB(files))
    args = argparse.Namespace(user="alice", no_anonymous=True, shares=["SYSVOL", "NETLOGON"], max_files=1000, show_secrets=False)
    rows = cli.hunt_host("10.0.0.10", args)
    kinds = {(r["kind"], r["account"], r["password"]) for r in rows}
    assert kinds == {("gpp-cpassword", "Administrator (built-in)", "Lo************!"), ("net-use-password", "CORP\\svc_map", "Ma*****!")}
    assert {r["gpo_name"] for r in rows if r["kind"] == "gpp-cpassword"} == {"Default Domain Policy"}
    sev = {f.check: f.severity for f in cli.findings_for(rows)}
    assert sev == {"gpp-cpassword": "critical", "sysvol-script-net-use-password": "high"}
