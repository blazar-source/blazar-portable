"""Official tunnel-client installer: deterministic offline network/UI/UAC tests.

No real download, no elevation, no service installation in automated tests.
"""
from __future__ import annotations
import hashlib, io, json, os, platform, tempfile, unittest, zipfile
from pathlib import Path
from unittest.mock import patch

from portable import tunnel_client_install as t
from portable import system_tunnel_uac as uac

TAG="v0.0.21"
TARGET="windows-amd64"
EXE=b"MZ\x90\x00" + b"fixture-openai-cli"*12
GOOD_FILES={
    "tunnel-client.exe":EXE,
    "cloudflared.exe":b"MZ\x90\x00 fixture cloudflared",
    "LICENSE":b"OpenAI test fixture license",
    "NOTICE":b"OpenAI test fixture notice",
}
def sha(blob):return hashlib.sha256(blob).hexdigest()
def zipped(files=GOOD_FILES):
    out=io.BytesIO()
    with zipfile.ZipFile(out,"w",compression=zipfile.ZIP_DEFLATED) as z:
        for name,blob in files.items():z.writestr(name,blob)
    return out.getvalue()

class Response(io.BytesIO):
    def __init__(self,url,blob):super().__init__(blob);self.url=url
    def geturl(self):return self.url

class FakeOfficial:
    def __init__(self,archive=None,bad_digest=False,redirect=False):
        self.archive=archive if archive is not None else zipped()
        self.filename=f"tunnel-client-{TAG}-{TARGET}.zip"
        digest=sha(self.archive)
        if bad_digest:digest="f"*64
        self.sums=f"{digest}  {self.filename}\n".encode()
        self.release={
            "tag_name":TAG,"draft":False,"prerelease":False,
            "assets":[
                {"name":"SHA256SUMS.txt","digest":"sha256:"+sha(self.sums),
                 "browser_download_url":t.RELEASE_PREFIX+TAG+"/SHA256SUMS.txt"},
                {"name":self.filename,"digest":"sha256:"+digest,
                 "browser_download_url":t.RELEASE_PREFIX+TAG+"/"+self.filename}
            ]
        }
        self.responses={
            t.API_RELEASE:json.dumps(self.release).encode(),
            t.RELEASE_PREFIX+TAG+"/SHA256SUMS.txt":self.sums,
            t.RELEASE_PREFIX+TAG+"/"+self.filename:self.archive,
        }
        self.calls=[]
        self.redirect=redirect
    def __call__(self,request,timeout=30):
        url=request.full_url
        self.calls.append(url)
        return Response("https://evil.example/x" if self.redirect else url,self.responses[url])

class TunnelClientInstallTests(unittest.TestCase):
    def test_detects_missing_then_installs_user_locally_without_uac(self):
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/"settings.json";fixture=FakeOfficial()
            before=t.tunnel_client_status(config,system="Windows",machine="AMD64",path_lookup=lambda _:None)
            self.assertEqual(before["state"],"MISSING")
            self.assertTrue(before["can_install"])
            with patch.object(uac,"request_system_install") as raised:
                actual=t.install_tunnel_client(config,t.CONFIRM_INSTALL,system="Windows",
                    machine="AMD64",opener=fixture,path_lookup=lambda _:None)
                raised.assert_not_called()
            self.assertTrue(actual["changed"])
            self.assertEqual(actual["scope"],"user")
            self.assertEqual(Path(actual["client_path"]).read_bytes(),EXE)
            self.assertEqual(fixture.calls,[t.API_RELEASE,
                t.RELEASE_PREFIX+TAG+"/SHA256SUMS.txt",
                t.RELEASE_PREFIX+TAG+"/"+fixture.filename])
            verified=t.tunnel_client_status(config,system="Windows",machine="AMD64",path_lookup=lambda _:None)
            self.assertEqual(verified["state"],"MANAGED")
            from portable.chatgpt_tunnel import prepare_chatgpt_tunnel
            from portable.settings import DEFAULTS
            plan=prepare_chatgpt_tunnel(DEFAULTS,config,{
                "kind":"bundled","command":r"C:\Program Files\BLAZAR Portable\BLAZAR-Portable.exe",
                "args_prefix":[]
            },"tunnel_0123456789abcdef0123456789abcdef",system="Windows")
            self.assertEqual(plan["next_action"],"CONFIGURE_TUNNEL")
            self.assertIn(str(Path(actual["client_path"])),plan["profile_commands"]["init"])
            self.assertIn(str(Path(actual["client_path"])),plan["profile_commands"]["doctor"])
            again=t.install_tunnel_client(config,t.CONFIRM_INSTALL,system="Windows",
                machine="AMD64",opener=lambda *a,**k: self.fail("no second download"),path_lookup=lambda _:None)
            self.assertFalse(again["changed"])
            # Refuse to claim an altered file has the verified hash.
            Path(actual["client_path"]).write_bytes(b"tampered")
            self.assertFalse(t._managed_status_at(t._installation_root(config),system="Windows",
                machine="AMD64",scope="user"))
    def test_bad_hash_is_stopped_before_installation(self):
        with tempfile.TemporaryDirectory() as d:
            config=Path(d)/"settings.json"
            with self.assertRaisesRegex(t.TunnelClientInstallError,"сумма"):
                t.install_tunnel_client(config,t.CONFIRM_INSTALL,system="Windows",
                    machine="AMD64",opener=FakeOfficial(bad_digest=True),path_lookup=lambda _:None)
            self.assertFalse(t._installation_root(config).exists())
    def test_unsafe_zip_path_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            files={**GOOD_FILES,"../escape.exe":b"bad"}
            with self.assertRaisesRegex(t.TunnelClientInstallError,"ZIP"):
                t.install_tunnel_client(Path(d)/"settings.json",t.CONFIRM_INSTALL,
                    system="Windows",machine="AMD64",opener=FakeOfficial(zipped(files)),
                    path_lookup=lambda _:None)
            self.assertFalse((Path(d)/"escape.exe").exists())
    def test_official_redirect_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(t.TunnelClientInstallError,"сайт"):
                t.install_tunnel_client(Path(d)/"settings.json",t.CONFIRM_INSTALL,
                    system="Windows",machine="AMD64",opener=FakeOfficial(redirect=True),
                    path_lookup=lambda _:None)
            self.assertFalse(t._installation_root(Path(d)/"settings.json").exists())
    def test_explicit_confirmation_required(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(t.TunnelClientInstallError):
                t.install_tunnel_client(Path(d)/"settings.json","")
    def test_system_worker_requires_admin_and_installs_only_fixed_files(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)/"Program Files"/"BLAZAR"
            fixture=FakeOfficial()
            with self.assertRaisesRegex(t.TunnelClientInstallError,"UAC"):
                t.system_install_worker(root=folder,system="Windows",machine="AMD64",
                    is_admin=False,opener=fixture)
            self.assertFalse(folder.exists())
            result=t.system_install_worker(root=folder,system="Windows",machine="AMD64",
                is_admin=True,opener=fixture)
            self.assertEqual(result["scope"],"system")
            self.assertEqual(t.system_install_status(root=folder,system="Windows",
                machine="AMD64")["state"],"MANAGED")
            self.assertFalse(t.system_install_worker(root=folder,system="Windows",
                machine="AMD64",is_admin=True,opener=lambda *a,**k:self.fail("duplicate"))["changed"])
    def test_uac_is_only_after_consent_and_no_auto_retry(self):
        fake=lambda launch:{"ok":False,"state":"cancelled","scope":"system"}
        with patch.object(uac.os,"name","nt"):
            x=uac.request_system_install({"command":"C:/trusted.exe"},None,dispatcher=fake)
            self.assertEqual(x["state"],"confirmation_required")
            y=uac.request_system_install({"command":"C:/trusted.exe"},uac.CONFIRM_SYSTEM,dispatcher=fake)
            self.assertEqual(y["state"],"cancelled")
            self.assertFalse(y["ok"])
    def test_unsupported_platform_shows_manual_path_without_admin(self):
        with tempfile.TemporaryDirectory() as d:
            s=t.tunnel_client_status(Path(d)/"config.json",system="Darwin",machine="arm64",path_lookup=lambda _:None)
            self.assertEqual(s["action"],"OPEN_MANUAL")
            self.assertFalse(s["can_install"])
            self.assertIn("github.com",s["official_download"])

if __name__=="__main__":unittest.main()
