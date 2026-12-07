"""Native isolated HTTP/FFmpeg fixture, never use the real GPU or ComfyUI."""
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from contextlib import contextmanager
import unittest
from unittest.mock import patch
from portable import sfx_neural as neural
from portable.settings import DEFAULTS,write
from portable.files_terminal import executable_hash

@contextmanager
def fixture_directory():
    temporary=tempfile.TemporaryDirectory(prefix="blazar-sfx-http-fixture-",dir=Path.home())
    try:
        yield temporary.name
    finally:
        # Windows filesystem handles may briefly remain open after job close.
        # Never ignore a persistent cleanup failure.
        for i in range(20):
            try:
                temporary.cleanup()
                break
            except PermissionError:
                if i==19:raise
                time.sleep(.2)

class NeuralSpecTests(unittest.TestCase):
    def test_workflow_and_bounds(self):
        s=neural.spec("rain","",1,42,10)
        w=neural.workflow(s)
        self.assertEqual(len(w),8)
        self.assertEqual(w["4"]["inputs"]["ckpt_name"],neural.CHECKPOINT)
        self.assertEqual(w["11"]["inputs"],{"seconds":1.0,"batch_size":1})
        self.assertEqual(w["10"]["inputs"]["device"],"cpu")
        self.assertEqual(w["3"]["inputs"]["seed"],42)
        self.assertEqual(w["20"]["inputs"]["filename_prefix"],"portable-sfx")
        for args in (("", "",1,42,10),("x","",31,42,10),("x","",1,-1,10),("x","",1,42,51)):
            with self.assertRaises(ValueError):neural.spec(*args)

    @unittest.skipUnless(os.name=="nt","Windows fixture")
    def test_resource_gate(self):
        from types import SimpleNamespace
        with patch.object(neural.subprocess,"run",return_value=SimpleNamespace(stdout="1")):
            with self.assertRaisesRegex(ValueError,"Existing ComfyUI"):neural.require_gpu()
        with patch.object(neural.subprocess,"run",return_value=SimpleNamespace(stdout="0")),patch.object(neural,"gpu",return_value={"index":0,"total_mib":12288,"free_mib":9000,"utilization":60}):
            with self.assertRaisesRegex(ValueError,"GPU busy"):neural.require_gpu()
        with patch.object(neural.subprocess,"run",return_value=SimpleNamespace(stdout="0")),patch.object(neural,"gpu",return_value={"index":0,"total_mib":12288,"free_mib":10000,"utilization":5}):
            self.assertEqual(neural.require_gpu()["index"],0)

    @unittest.skipUnless(os.name=="nt","Windows fixture")
    def test_isolated_http_and_native_conversion(self):
        import shutil
        ff=shutil.which("ffmpeg.exe")
        if not ff:self.skipTest("FFmpeg not installed")
        with fixture_directory() as d:
            root=Path(d);work=root/"work";work.mkdir();models=root/"models";models.mkdir()
            for sub,name in (("checkpoints",neural.CHECKPOINT),("text_encoders",neural.ENCODER)):
                folder=models/sub;folder.mkdir();(folder/name).write_bytes(b"synthetic fixture")
            main=root/"main.py"
            main.write_text(r"""
import argparse,json,math,struct,wave
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
p=argparse.ArgumentParser();p.add_argument("--port",type=int);p.add_argument("--output-directory",type=Path);args,_=p.parse_known_args()
pid="11111111-2222-3333-4444-555555555555"
class Handler(BaseHTTPRequestHandler):
    def respond(self,value):
        raw=json.dumps(value).encode();self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
    def do_POST(self):
        assert self.path=="/prompt"
        obj=json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        assert obj["prompt"]["4"]["class_type"]=="CheckpointLoaderSimple"
        assert obj["prompt"]["11"]["inputs"]["seconds"]==1.0
        with wave.open(str(args.output_directory/"fixture.wav"),"wb") as w:
            w.setparams((1,2,44100,0,"NONE","not compressed"))
            w.writeframes(b"".join(struct.pack("<h",int(5000*math.sin(i/10))) for i in range(44100)))
        self.respond({"prompt_id":pid})
    def do_GET(self):
        assert self.path=="/history/"+pid
        self.respond({pid:{"status":{"completed":True,"status_str":"success"},"outputs":{"20":{"audio":[{"filename":"fixture.wav","subfolder":"","type":"output"}]}}}})
HTTPServer(("127.0.0.1",args.port),Handler).serve_forever()
""",encoding="utf-8")
            config=root/"cfg"/"settings.json"
            value={"exe":str(Path(ff).resolve()),"root":str(work),"neural":{"python":str(Path(getattr(sys,"_base_executable",sys.executable)).resolve()),"main":str(main),"models":str(models)}}
            write(config,{**DEFAULTS,"enabled_modules":["core","sfx"],"permissions":{"allowed_roots":[],"sfx":value}})
            with patch.object(neural,"require_gpu",return_value={"index":0,"free_mib":10000}),patch.object(neural,"gpu",return_value={"free_mib":10000}):
                result=neural.generate(config,value,neural.spec("fixture","",1,42,10),30,lambda:False)
            self.assertTrue(result["ok"],result)
            self.assertAlmostEqual(result["duration_s"],1,places=2)
            self.assertEqual(result["channels"],2)
