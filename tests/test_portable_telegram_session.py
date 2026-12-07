import os
from pathlib import Path
import tempfile
import unittest
from portable import telegram_session as ts

@unittest.skipUnless(os.name=="nt","Windows DPAPI")
class TelegramSessionTests(unittest.TestCase):
    def fixture(self):
        return {"version":1,"api_id":12345,"api_hash":"a"*32,"session":"SYNTHETIC_TEST_SESSION",
                "account_id":123,"peers":[{"alias":"fixture","kind":"chat","id":12,"access_hash":0}]}
    def test_native_encryption_roundtrip_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            cfg=Path(temp)/"settings.json"
            self.assertFalse(ts.status(cfg)["enrolled"])
            record=self.fixture()
            path=ts.save_new(cfg,record)
            self.assertEqual(ts.load(cfg),record)
            self.assertNotIn(record["session"].encode(),path.read_bytes())
            self.assertNotIn(record["api_hash"].encode(),path.read_bytes())
            self.assertEqual(ts.status(cfg),{"ok":True,"enrolled":True,"chat_count":1,"live_verified":False})
            with self.assertRaises(Exception):ts.save_new(cfg,record)
            self.assertEqual(ts.load(cfg),record)
            # A copy is not reusable under another configuration.
            other=cfg.with_name("other.json")
            ts.storage_path(other).write_bytes(path.read_bytes())
            self.assertFalse(ts.status(other)["enrolled"])
    def test_scope_and_record_validation(self):
        record=self.fixture()
        self.assertEqual(ts.approved_peer(record,"fixture")["id"],12)
        with self.assertRaises(ValueError):ts.approved_peer(record,"other")
        record["peers"].append(record["peers"][0].copy())
        with self.assertRaises(ValueError):ts.validate_record(record)
