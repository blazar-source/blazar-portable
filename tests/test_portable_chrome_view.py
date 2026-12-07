"""Chrome tab image validation and actual SDK ImageContent, synthetic only."""
import asyncio,base64,hashlib,io,os,unittest
from unittest.mock import patch
from portable import chrome_native as native
from portable.server import build
from portable.settings import DEFAULTS

@unittest.skipUnless(os.name=="nt","Chrome is Windows-only")
class ChromeViewTests(unittest.TestCase):
    def fixture(self):
        from PIL import Image
        im=Image.new("RGB",(640,360),"#334455")
        for x in range(320,640):
            for y in range(360):im.putpixel((x,y),(120,80,40))
        out=io.BytesIO();im.save(out,format="PNG");raw=out.getvalue()
        return raw,{"ok":True,"source":"chrome_tab","tab_id":7,"format":"png","mime_type":"image/png",
            "bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest(),"width":640,"height":360,
            "data":base64.b64encode(raw).decode("ascii")}

    def test_receipt_validation(self):
        from agents.windows.chrome_view_image import validate_capture,validate_args,from_mcp
        raw,r=self.fixture()
        self.assertEqual(validate_capture(r,7,640),(raw,"png"))
        self.assertEqual(from_mcp([{"type":"image","mimeType":"image/png","data":r["data"]}],640)["sha256"],r["sha256"])
        for bad in ({**r,"tab_id":8},{**r,"sha256":"0"*64},{**r,"bytes":1},{**r,"width":200},
                    {**r,"data":"a"*240000},{**r,"data":"!notbase64"},{**r,"mime_type":"image/jpeg"}):
            with self.assertRaises((ValueError,TypeError)):validate_capture(bad,7,640)
        with self.assertRaises(ValueError):from_mcp([{"type":"text","text":"fixture"}],640)
        for args in [(True,"https://example.org",640),(7,"https://example.org/path",640),
                     (7,"https://127.0.0.1",640),(7,"https://accounts.google.com",640),(7,"https://example.org",1601)]:
            with self.assertRaises(ValueError):validate_args(*args)

    def test_catalog_and_mcp_content(self):
        raw,r=self.fixture()
        server=build({**DEFAULTS,"enabled_modules":["core","chrome"]})
        tools={t.name:t for t in asyncio.run(server.list_tools())}
        self.assertEqual(set(tools),{"portable_status",*native.TOOLS})
        self.assertIn("chrome_view",tools)
        self.assertIsNone(tools["chrome_view"].outputSchema)
        with patch.dict(os.environ,{"BLAZAR_STDIO_ROLE":"operator"}),patch.object(native,"default_root",return_value=None),patch.object(native,"call",return_value=r) as call:
            result=asyncio.run(server.call_tool("chrome_view",{"tab_id":7,"expected_origin":"https://example.org","max_width":640}))
            self.assertEqual(len(result),1)
            self.assertEqual(result[0].type,"image")
            self.assertEqual(result[0].mimeType,"image/png")
            self.assertEqual(base64.b64decode(result[0].data),raw)
            call.assert_called_once_with(None,None,"capture",tab_id=7,expected_origin="https://example.org",max_width=640)
        with patch.dict(os.environ,{"BLAZAR_STDIO_ROLE":"operator"}),patch.object(native,"default_root",return_value=None),patch.object(native,"call",return_value={"ok":False,"error":"Enable tab screenshots"}) as call:
            result=asyncio.run(server.call_tool("chrome_view",{"tab_id":7,"expected_origin":"https://example.org","max_width":640}))
            self.assertEqual(result[0].type,"text")
            self.assertIn("Enable tab screenshots",result[0].text)
        with patch.dict(os.environ,{"BLAZAR_STDIO_ROLE":"viewer"}),patch.object(native,"call") as call:
            with self.assertRaises(Exception):asyncio.run(server.call_tool("chrome_view",{"tab_id":7,"expected_origin":"https://example.org"}))
            call.assert_not_called()
