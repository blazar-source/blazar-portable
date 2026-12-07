import asyncio
from datetime import datetime,timezone
from types import SimpleNamespace
import unittest
from portable.telegram_client import fetch_messages

class TelegramClientTests(unittest.TestCase):
    def fixture(self):
        return {"version":1,"api_id":12345,"api_hash":"a"*32,"session":"SYNTHETIC_TEST_SESSION",
            "account_id":123,"peers":[{"alias":"fixture","kind":"chat","id":12,"access_hash":0}]}

    def test_authorized_read_and_cleanup(self):
        calls=[]
        class Fake:
            async def connect(self):calls.append("connect")
            async def is_user_authorized(self):return True
            async def get_me(self):return SimpleNamespace(id=123,bot=False)
            async def get_messages(self,entity,**kwargs):
                calls.append((entity,kwargs))
                return [SimpleNamespace(id=1,date=datetime.now(timezone.utc),raw_text="fixture",media=None)]
            async def disconnect(self):calls.append("disconnect")
        result=asyncio.run(fetch_messages(self.fixture(),"fixture",2,"query",client_factory=lambda _:Fake(),peer_factory=lambda x:x["id"]))
        self.assertEqual(result["messages"][0]["text"],"fixture")
        self.assertEqual(calls,["connect",(12,{"limit":2,"search":"query"}),"disconnect"])

    def test_denied_before_connection(self):
        def fail(_):raise AssertionError("Network client must not be created")
        for alias,limit,query in (("outside",10,None),("fixture",21,None),("fixture",5,"")):
            with self.assertRaises(ValueError):
                asyncio.run(fetch_messages(self.fixture(),alias,limit,query,client_factory=fail))

    def test_account_identity_mismatch(self):
        closed=[]
        class Fake:
            async def connect(self):pass
            async def is_user_authorized(self):return True
            async def get_me(self):return SimpleNamespace(id=456,bot=False)
            async def disconnect(self):closed.append(True)
        with self.assertRaises(ValueError):
            asyncio.run(fetch_messages(self.fixture(),"fixture",client_factory=lambda _:Fake()))
        self.assertEqual(closed,[True])
