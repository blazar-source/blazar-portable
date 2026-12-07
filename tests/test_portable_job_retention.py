import copy
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch
from portable.settings import DEFAULTS,write
from portable.terminal_jobs import Journal,put,digest,identity,get_json
from portable.blender_jobs import BlenderJournal

@unittest.skipUnless(os.name=="nt","Windows job retention")
class RetentionTests(unittest.TestCase):
    def test_shared_rotation_and_idempotent_lookup(self):
        with tempfile.TemporaryDirectory(prefix="retention-fixture-",dir=Path.home()) as d:
            root=Path(d);work=root/"work";work.mkdir();config=root/"cfg"/"settings.json"
            chosen=copy.deepcopy(DEFAULTS)
            chosen["enabled_modules"]+=["files-terminal","blender"]
            chosen["permissions"]["allowed_roots"]=[str(work)]
            chosen["permissions"]["blender"]={"exe":str(root/"blender.exe"),"root":str(work)}
            write(config,chosen)
            for typ in (Journal,BlenderJournal):
                journal=typ(config);journal.ensure()
                put(journal.root/"retention.json",{"hot_limit":10})
                now=time.time()
                for i in range(12):
                    jid=f"job{i}";folder=journal.directory(jid);folder.mkdir()
                    put(folder/"request.json",{"version":1,"job_id":jid,"command_id":"fixture","timeout_s":10,"permission_sha256":digest(chosen["permissions"]),"submitted_at":now+i})
                    if i<10:
                        put(folder/"result.json",{"ok":True,"state":"finished","stdout":"preserve","stderr":"","exit_code":0})
                    elif i==10:put(folder/"claimed.json",identity())
                with patch.object(journal,"live_runner",return_value=None):
                    self.assertGreater(journal.rotate(),0)
                    self.assertEqual(journal.diagnostics()["total"],12)
                    self.assertEqual(journal.diagnostics()["hot"],6)
                    self.assertEqual(journal.directory("job0").parent.name,"archive")
                    self.assertEqual(journal.logs("job0")["stdout"],"preserve")
                    self.assertTrue(journal.reserve("job0","fixture",10)["idempotent"])
                    with self.assertRaises(ValueError):journal.reserve("job0","different",10)
                    self.assertEqual(journal.directory("job10").parent,journal.root)
                    self.assertEqual(journal.directory("job11").parent,journal.root)
                    self.assertEqual(journal.list()["total"],12)
