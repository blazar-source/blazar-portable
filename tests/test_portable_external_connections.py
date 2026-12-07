from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import os

from installers.safe_files import InstallError
from portable.external_connections import Connection, Registry, NativeVault, VaultError, save_static, static_headers


class MemoryVault:
    """Tests only; production never falls back to this."""
    def __init__(self):
        self.data={}
    def load(self,key):
        return deepcopy(self.data.get(key))
    def save(self,key,record):
        self.data[key]=deepcopy(record)
    def clear(self,key):
        self.data.pop(key,None)


class RegistryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.path=self.root/"registry.json"
        self.registry=Registry(self.path)
        self.vault=MemoryVault()

    def test_persistence_and_separate_secret(self):
        c=self.registry.add(alias="sample",endpoint="https://sample.example/mcp",auth="bearer")
        save_static(self.registry,c.id,self.vault,"fixture-credential")
        self.assertNotIn(b"fixture-credential",self.path.read_bytes())
        other=Registry(self.path)
        self.assertEqual(other.list(),(c,))
        self.assertEqual(static_headers(other,c,self.vault),{"authorization":"Bearer fixture-credential"})
        self.registry.set_enabled(c.id,False)
        with self.assertRaises(ValueError):
            static_headers(other,c,self.vault)
        self.registry.set_enabled(c.id,True)
        self.registry.remove(c.id,self.vault)
        self.assertEqual(other.list(),())
        self.assertFalse(self.vault.data)

    def test_unique_and_isolated_credentials(self):
        a=self.registry.add(alias="a",endpoint="https://example.com/mcp",auth="bearer")
        b=self.registry.add(alias="b",endpoint=a.endpoint,auth="bearer")
        save_static(self.registry,a.id,self.vault,"fixture-a")
        self.assertNotEqual(self.registry.binding(a),self.registry.binding(b))
        with self.assertRaises(VaultError):
            static_headers(self.registry,b,self.vault)
        with self.assertRaises(ValueError):
            self.registry.add(alias="a",endpoint=a.endpoint,auth="none")
        with self.registry.lease(a.id):
            with self.assertRaises(InstallError):
                self.registry.set_enabled(a.id,False)

    def test_api_key_and_none(self):
        c=self.registry.add(alias="key",endpoint="https://example.com/mcp",auth="api_key",header="X-API-Key")
        save_static(self.registry,c.id,self.vault,"fixture-api")
        self.assertEqual(static_headers(self.registry,c,self.vault),{"x-api-key":"fixture-api"})
        n=self.registry.add(alias="noauth",endpoint="http://127.0.0.1:8080/mcp",auth="none")
        self.assertEqual(static_headers(self.registry,n,self.vault),{})
        self.registry.remove(n.id,self.vault)

    def test_delete_failure_leaves_disabled_record(self):
        c=self.registry.add(alias="key",endpoint="https://example.com/mcp",auth="bearer")
        with patch.object(self.vault,"clear",side_effect=VaultError("fixture")):
            with self.assertRaises(VaultError):
                self.registry.remove(c.id,self.vault)
        self.assertFalse(self.registry.get(c.id).enabled)

    def test_vault_unavailable_no_fallback(self):
        v=NativeVault(self.root)
        with patch("portable.external_connections.external_backend",return_value=None):
            with self.assertRaises(VaultError):
                v.save("a"*64,{"secret":"fixture"})
            self.assertEqual(list(self.root.iterdir()),[])

    @unittest.skipUnless(os.name!="nt" and os.getenv("BLAZAR_TEST_NATIVE_SECRET_SERVICE")=="1",
                         "Explicit native Linux Secret Service test")
    def test_native_linux_secret_service(self):
        from uuid import uuid4
        from hashlib import sha256
        from portable.external_connections import external_backend
        self.assertIn("Linux Secret Service",external_backend())
        v=NativeVault(self.root)
        binding=sha256(uuid4().bytes).hexdigest()
        try:
            v.save(binding,{"secret":"fixture-old"})
            self.assertEqual(v.load(binding),{"secret":"fixture-old"})
            v.save(binding,{"secret":"fixture-new"})
            self.assertEqual(v.load(binding),{"secret":"fixture-new"})
        finally:
            v.clear(binding)
        self.assertIsNone(v.load(binding))
        self.assertEqual(list(self.root.iterdir()),[])

    @unittest.skipUnless(os.name=="nt","Native Windows DPAPI test")
    def test_native_dpapi_roundtrip_rotation_and_deletion(self):
        v=NativeVault(self.root)
        binding="a"*64
        v.save(binding,{"secret":"fixture-old"})
        path=self.root/(binding+".external.dpapi")
        self.assertNotIn(b"fixture-old",path.read_bytes())
        self.assertEqual(v.load(binding),{"secret":"fixture-old"})
        v.save(binding,{"secret":"fixture-new"})
        self.assertEqual(v.load(binding),{"secret":"fixture-new"})
        v.clear(binding)
        self.assertIsNone(v.load(binding))
        self.assertFalse(path.exists())
