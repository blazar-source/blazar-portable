import base64
import hashlib
import os
from pathlib import Path
import socket
import tempfile
import time
import unittest
from urllib.parse import parse_qs,urlsplit
from urllib.request import urlopen
from urllib.error import HTTPError

import httpx

from portable.external_connections import Registry, NativeVault
from portable.external_oauth import OAuthManager,OAuthError,LoopbackCallback
from test_portable_external_connections import MemoryVault

RESOURCE="https://resource.example/mcp"
ISSUER="https://issuer.example"
PRM="https://resource.example/.well-known/oauth-protected-resource/mcp"
ASM=ISSUER+"/.well-known/oauth-authorization-server"


class Fixture:
    def __init__(self):
        self.calls=[]
        self.params=None
        self.refresh_count=0
        self.register_status=201
        self.refresh_failure=False
        self.wrong_issuer=False
        self.wrong_endpoint=False

    def request(self,req):
        url=str(req.url)
        self.calls.append((req.method,url))
        if url==PRM:
            return httpx.Response(200,json={"resource":RESOURCE,"authorization_servers":[ISSUER]})
        if url==ASM:
            return httpx.Response(200,json={
                "issuer":"https://other.example" if self.wrong_issuer else ISSUER,
                "authorization_endpoint":ISSUER+"/auth",
                "token_endpoint":("https://other.example/token" if self.wrong_endpoint else ISSUER+"/token"),
                "registration_endpoint":ISSUER+"/register","revocation_endpoint":ISSUER+"/revoke",
                "response_types_supported":["code"],"code_challenge_methods_supported":["S256"],
                "scopes_supported":["asset:read","task:read"],"grant_types_supported":["authorization_code","refresh_token"]})
        if url==ISSUER+"/register":
            if self.register_status!=201:
                return httpx.Response(self.register_status,json={"error":"temporarily_unavailable"})
            data=__import__("json").loads(req.content)
            assert data["token_endpoint_auth_method"]=="none"
            return httpx.Response(201,json={**data,"client_id":"fixture-client"})
        if url==ISSUER+"/token":
            form={k:v[0] for k,v in parse_qs(req.content.decode()).items()}
            assert form["resource"]==RESOURCE and form["client_id"]=="fixture-client"
            if form["grant_type"]=="authorization_code":
                digest=base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).decode().rstrip("=")
                assert digest==self.params["code_challenge"][0]
                assert form["redirect_uri"]==self.params["redirect_uri"][0]
                assert form["code"]=="fixture-code"
                return httpx.Response(200,json={"access_token":"fixture-access-1","refresh_token":"fixture-refresh-1","expires_in":1})
            assert form["grant_type"]=="refresh_token" and form["refresh_token"]=="fixture-refresh-1"
            self.refresh_count+=1
            if self.refresh_failure:
                raise httpx.ReadTimeout("fixture ambiguous refresh")
            # Servers may omit a replacement refresh token.
            return httpx.Response(200,json={"access_token":"fixture-access-2","expires_in":3600})
        if url==ISSUER+"/revoke":
            return httpx.Response(200)
        raise AssertionError("Unexpected provider destination "+url)

    def opener(self,url):
        self.params=parse_qs(urlsplit(url).query)
        assert self.params["code_challenge_method"]==["S256"]
        assert self.params["client_id"]==["fixture-client"]
        callback=self.params["redirect_uri"][0]
        with self.assert_callback_error(callback+"?state=bad&code=wrong"):
            pass
        with urlopen(callback+"?state="+self.params["state"][0]+"&code=fixture-code",timeout=3) as r:
            assert r.status==200
        return True

    @staticmethod
    def assert_callback_error(url):
        from contextlib import contextmanager
        @contextmanager
        def wrapper():
            try:
                urlopen(url,timeout=3)
            except HTTPError as exc:
                assert exc.code==400
                exc.close()
            else:
                raise AssertionError("Invalid callback accepted")
            yield
        return wrapper()


class OAuthTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.registry=Registry(Path(self.tmp.name).resolve()/"registry.json")
        self.vault=MemoryVault()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        self.connection=self.registry.add(alias="fixture",endpoint=RESOURCE,auth="oauth",issuer=ISSUER,
              resource_metadata=PRM,authorization_metadata=ASM,callback_port=port,scopes=("asset:read","task:read"))
        self.id=self.connection.id
        self.fixture=Fixture()
        self.transport=httpx.MockTransport(self.fixture.request)
        self.manager=OAuthManager(self.registry,self.vault)

    async def login(self):
        await self.manager.register(self.id,transport=self.transport)
        await self.manager.authorize(self.id,opener=self.fixture.opener,timeout=5,transport=self.transport)

    async def test_registration_pkce_callback_refresh_restart_revoke(self):
        await self.login()
        self.assertTrue(self.manager.status(self.id)["token_present"])
        # Fresh manager, same enrollment: persisted absolute expiration forces refresh.
        fresh=OAuthManager(Registry(self.registry.path),self.vault)
        with self.registry.lease(self.id):
            headers=await fresh._headers(self.connection,transport=self.transport)
        self.assertEqual(headers,{"Authorization":"Bearer fixture-access-2"})
        self.assertEqual(self.fixture.refresh_count,1)
        with self.registry.lease(self.id):
            headers=await fresh._headers(self.connection,transport=self.transport)
        self.assertEqual(self.fixture.refresh_count,1)
        await fresh.revoke(self.id,transport=self.transport)
        self.assertFalse(fresh.status(self.id)["token_present"])
        self.assertTrue(fresh.status(self.id)["client_enrolled"])
        self.assertEqual(sum(u==ISSUER+"/revoke" for _,u in self.fixture.calls),2)
        self.assertNotIn(b"fixture-access",self.registry.path.read_bytes())

    @unittest.skipUnless(os.name=="nt","Native Windows DPAPI test")
    async def test_native_dpapi_oauth_restart(self):
        root=Path(self.tmp.name).resolve()
        self.vault=NativeVault(root)
        self.manager=OAuthManager(self.registry,self.vault)
        await self.login()
        fresh=OAuthManager(Registry(self.registry.path),NativeVault(root))
        with self.registry.lease(self.id):
            self.assertEqual(await fresh._headers(self.connection,transport=self.transport),{"Authorization":"Bearer fixture-access-2"})
        self.registry.set_enabled(self.id,False)
        await fresh.revoke(self.id,transport=self.transport)
        self.assertFalse(fresh.status(self.id)["token_present"])
        self.registry.remove(self.id,self.vault)
        self.assertEqual(list(root.glob("*.dpapi")),[])

    async def test_429_no_replay(self):
        self.fixture.register_status=429
        with self.assertRaisesRegex(OAuthError,"OAUTH_HTTP_429"):
            await self.manager.register(self.id,transport=self.transport)
        with self.assertRaisesRegex(OAuthError,"UNRESOLVED"):
            await self.manager.register(self.id,transport=self.transport)
        self.assertEqual(sum(u==ISSUER+"/register" for _,u in self.fixture.calls),1)
        self.assertFalse(self.manager.status(self.id)["client_enrolled"])
        self.manager.forget_local(self.id)
        self.assertIsNone(self.manager.status(self.id)["pending"])

    async def test_issuer_mismatch_blocks_registration(self):
        self.fixture.wrong_issuer=True
        with self.assertRaisesRegex(OAuthError,"METADATA_NOT_APPROVED"):
            await self.manager.register(self.id,transport=self.transport)
        self.assertNotIn(("POST",ISSUER+"/register"),self.fixture.calls)

    async def test_cross_origin_endpoint_blocked(self):
        self.fixture.wrong_endpoint=True
        with self.assertRaisesRegex(OAuthError,"METADATA_NOT_APPROVED"):
            await self.manager.register(self.id,transport=self.transport)
        self.assertFalse(any(m=="POST" for m,_ in self.fixture.calls))

    async def test_uncertain_refresh_not_repeated(self):
        await self.login()
        self.fixture.refresh_failure=True
        with self.registry.lease(self.id):
            with self.assertRaisesRegex(OAuthError,"TRANSPORT_UNCERTAIN"):
                await self.manager._headers(self.connection,transport=self.transport)
        with self.registry.lease(self.id):
            with self.assertRaisesRegex(OAuthError,"UNRESOLVED"):
                await self.manager._headers(self.connection,transport=self.transport)
        self.assertEqual(self.fixture.refresh_count,1)
        self.assertEqual(self.manager.status(self.id)["pending"],"refresh")

    async def test_consent_denial_no_token_exchange(self):
        await self.manager.register(self.id,transport=self.transport)
        def deny(url):
            p=parse_qs(urlsplit(url).query)
            with urlopen(p["redirect_uri"][0]+"?state="+p["state"][0]+"&error=access_denied",timeout=3):
                pass
            return True
        with self.assertRaisesRegex(OAuthError,"OAUTH_DENIED"):
            await self.manager.authorize(self.id,opener=deny,timeout=5,transport=self.transport)
        self.assertFalse(any(u==ISSUER+"/token" for _,u in self.fixture.calls))
        self.assertFalse(self.manager.status(self.id)["token_present"])

    async def test_callback_single_use_and_timeout(self):
        with LoopbackCallback(0,"fixture-state",ISSUER) as callback:
            with self.assertRaisesRegex(OAuthError,"TIMEOUT"):
                await callback.wait(.05)
            with urlopen(callback.uri+"?state=fixture-state&code=one",timeout=3):
                pass
            with self.assertRaises(HTTPError) as rejected:
                urlopen(callback.uri+"?state=fixture-state&code=two",timeout=3)
            rejected.exception.close()
            self.assertEqual(await callback.wait(1),"one")
