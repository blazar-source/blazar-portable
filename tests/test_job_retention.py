"""Native Linux retention tests; disposable state, no production tasks."""
import tempfile, time, unittest, sys
from pathlib import Path
from unittest.mock import patch
if sys.platform.startswith("linux"):
    from agents.linux.storage import process_identity
    from agents.linux.jobs import DEFAULT_RETENTION

@unittest.skipUnless(sys.platform.startswith("linux"),"POSIX state")
class RetentionTests(unittest.TestCase):
    def test_rotation_and_replay(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);runtime=root/"runtime";runtime.mkdir(mode=0o700);work=root/"work";work.mkdir()
            # Reuse real Agent config/path construction.
            from agents.linux.agent import LinuxAgent
            import json
            for name,value in (("agent_config.json",json.dumps({"allowed_roots":[str(work)],"port":7100})),("token.txt","fixture-"+"a"*48)):
                f=runtime/name;f.write_text(value);f.chmod(0o600)
            agent=LinuxAgent(runtime)
            try:
                jobs=agent.jobs
                # Stop periodic sweep during deterministic fault fixtures.
                jobs._stop.set();jobs._maintenance.join();jobs._stop.clear()
                request={"job_id":"original","command":"printf fixture","cwd":str(work),"timeout_s":10}
                result=jobs.execute(request)
                self.assertTrue(result["result_verified"],result)
                for i in range(10):
                    jid=f"fixture-{i}"
                    with jobs.directory.child(jid,create=True,exclusive=True) as child:
                        child.write_json("request.json",{"fingerprint":"a"*64})
                        child.write_json("status.json",{"job_id":jid,"state":"finished","result_verified":True,"finished_at":time.time()+i+1})
                        child.write("stdout.log",b"preserved")
                with jobs.directory.child("active",create=True,exclusive=True) as child:
                    child.write_json("request.json",{"fingerprint":"b"*64})
                    child.write_json("status.json",{"job_id":"active","state":"running","result_verified":False,"worker":process_identity(__import__("os").getpid())})
                with jobs.directory.child("unknown",create=True,exclusive=True) as child:
                    child.write_json("request.json",{"fingerprint":"c"*64})
                    child.write_json("status.json",{"job_id":"unknown","state":"unknown","result_verified":False})
                cfg={**DEFAULT_RETENTION,"hot_limit":10}
                with patch("agents.linux.jobs.os.rename",side_effect=OSError("synthetic archive failure")):
                    self.assertEqual(jobs.rotate(cfg),0)
                self.assertEqual(jobs.diagnostics()["total"],13)
                # Archive failure cannot block a new job.
                self.assertTrue(jobs.execute({**request,"job_id":"after-failure"})["result_verified"])
                self.assertGreater(jobs.rotate(cfg),0)
                self.assertIn("active",jobs.directory.names());self.assertIn("unknown",jobs.directory.names())
                self.assertIn("original",jobs.archive.names())
                self.assertEqual(jobs.logs("original")["stdout"],"fixture")
                self.assertTrue(jobs.start(request)["idempotent"])
                with self.assertRaisesRegex(ValueError,"job_id_conflict"):
                    jobs.start({**request,"command":"printf changed"})
                self.assertEqual(jobs.diagnostics()["total"],14)
                self.assertTrue(jobs.execute({**request,"job_id":"new"})["result_verified"])
            finally:agent.close()
