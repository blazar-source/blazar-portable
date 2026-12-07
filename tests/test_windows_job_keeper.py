"""Real bounded streams/source reads, modeled Win32/Popen; no native launches.

Creator death, exited-root descendants and Windows sharing remain native gates.
"""
from __future__ import annotations
import ast
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT=Path(__file__).resolve().parents[1]
AGENT=ROOT/'agents/windows/agent.py'; HELPER=ROOT/'agents/windows/windows_job_keeper.py'
spec=importlib.util.spec_from_file_location('keeper_protocol_fixture',HELPER)
keeper=importlib.util.module_from_spec(spec);spec.loader.exec_module(keeper)
TREE=ast.parse(AGENT.read_text('utf-8'))
EXECUTION='a'*32; ROOT_CREATED='134389360056722322'; KEEPER_CREATED='134389360056722333'
REQUEST={'protocol':keeper.PROTOCOL,'execution_id':EXECUTION,'job_handle':'1001','process_handle':'1002',
         'root_pid':111,'root_created':ROOT_CREATED,'keeper_pid':222,'keeper_created':KEEPER_CREATED}


class NativeModel:
    def __init__(self,counts=(1,1,0)):
        self.counts=iter(counts);self.closed=[];self.queries=[];self.zero_seen=False
        self.root={'pid':111,'created':ROOT_CREATED};self.own={'pid':222,'created':KEEPER_CREATED}
        self.membership={1002:True,-1:False}
    def own_identity(self):return self.own
    def process(self,handle):
        assert handle==1002
        return self.root
    def member(self,process,job):
        assert job==1001
        return self.membership[process]
    def active_count(self,job):
        assert job==1001
        value=next(self.counts);self.queries.append(value)
        if isinstance(value,BaseException):raise value
        self.zero_seen=value==0
        return value
    def close(self,handle):self.closed.append((handle,self.zero_seen))


class KeeperProtocolTests(unittest.TestCase):
    def run_keeper(self,native,output=None):
        output=io.StringIO() if output is None else output
        keeper.retain(dict(REQUEST),native,output,sleep=lambda seconds:self.assertEqual(native.closed,[]))
        return output
    def test_frame_is_bounded_unique_and_has_no_command_or_credentials(self):
        raw=(json.dumps(REQUEST)+'\n').encode()
        self.assertEqual(keeper.read_frame(io.BytesIO(raw)),REQUEST)
        for invalid in (raw+b'extra',b' '*4097,raw[:-1],raw.replace(b'"root_pid": 111',b'"root_pid":111,"root_pid":111')):
            with self.subTest(length=len(invalid)),self.assertRaises((ValueError,UnicodeError)):
                keeper.read_frame(io.BytesIO(invalid))
        for changes in ({'command':'never execute'},{'token':'never read'},{'root_pid':True},
                        {'root_created':134389360056722322},{'job_handle':'+1001'},
                        {'keeper_created':'18446744073709551616'},{'execution_id':'../bad'},
                        {'execution_id':11111111111111111111111111111111},
                        {'keeper_pid':111},{'process_handle':'1001'}):
            with self.subTest(changes=changes),self.assertRaises(ValueError):keeper.validate_request({**REQUEST,**changes})
    def test_ready_then_close_only_after_entire_tree_zero(self):
        native=NativeModel();out=self.run_keeper(native)
        messages=[json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual([m['state'] for m in messages],['ready','complete'])
        self.assertTrue(all(m['execution_id']==EXECUTION for m in messages))
        self.assertEqual(messages[1]['active_count'],0)
        self.assertEqual(native.closed,[(1002,True),(1001,True)])
    def test_agent_stdout_loss_does_not_release_active_job(self):
        class BrokenOutput:
            def write(self,value):raise BrokenPipeError('parent gone')
            def flush(self):raise AssertionError('write failed')
        native=NativeModel((1,2,1,0));self.run_keeper(native,BrokenOutput())
        self.assertEqual(native.queries,[1,2,1,0]);self.assertEqual(native.closed,[(1002,True),(1001,True)])
    def test_closed_output_and_query_failure_retain_handles(self):
        out=io.StringIO();out.close();native=NativeModel((1,OSError('query denied'),OSError('still denied'),1,0))
        self.run_keeper(native,out)
        self.assertEqual(len(native.queries),5);self.assertTrue(all(z for _,z in native.closed))
    def test_real_broken_parent_pipe_has_clean_interpreter_exit(self):
        # Actual Python buffering/pipe behavior, with only the Win32 query model.
        # Without production's -u this exact probe exits 120 on final stdout flush.
        source = '''import importlib.util,json,sys
spec=importlib.util.spec_from_file_location('keeper',sys.argv[1])
k=importlib.util.module_from_spec(spec);spec.loader.exec_module(k)
request=json.loads(sys.argv[2])
class Native:
 def __init__(self):self.counts=iter([1,1,0]);self.closed=[];self.active=None
 def own_identity(self):return {'pid':request['keeper_pid'],'created':request['keeper_created']}
 def process(self,h):return {'pid':request['root_pid'],'created':request['root_created']}
 def member(self,p,j):return p!=-1
 def active_count(self,j):self.active=next(self.counts);return self.active
 def close(self,h):self.closed.append([h,self.active])
print('HELLO',flush=True)
sys.stdin.buffer.read(1)
n=Native();code=k.retain(request,n,sys.stdout,sleep=lambda _:None)
print(json.dumps({'code':code,'closed':n.closed}),file=sys.stderr,flush=True)
'''
        proc=subprocess.Popen([sys.executable,'-I','-B','-u','-c',source,str(HELPER),json.dumps(REQUEST)],
                              stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                              creationflags=0x08000000 if sys.platform == 'win32' else 0)
        messages=queue.Queue(maxsize=1)
        reader=threading.Thread(target=lambda:messages.put(proc.stdout.readline(128)),daemon=True)
        reader.start()
        try:
            self.assertEqual(messages.get(timeout=5),b'HELLO\n')
            reader.join(timeout=1);self.assertFalse(reader.is_alive())
            proc.stdout.close();proc.stdout=None
            proc.stdin.write(b'x');proc.stdin.close();proc.stdin=None
            _,error=proc.communicate(timeout=5)
            self.assertEqual(proc.returncode,0,error.decode('utf-8','replace'))
            self.assertEqual(json.loads(error),{'code':0,'closed':[[1002,0],[1001,0]]})
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=5)
            for stream in (proc.stdin,proc.stdout,proc.stderr):
                if stream is not None:stream.close()
    def test_query_error_is_reported_once_and_never_becomes_zero(self):
        native=NativeModel((1,OSError('query'),OSError('query'),1,0));out=self.run_keeper(native)
        self.assertEqual([json.loads(x)['state'] for x in out.getvalue().splitlines()],['ready','query_unavailable','complete'])
        self.assertTrue(all(z for _,z in native.closed))
    def test_exited_root_does_not_finish_keeper_with_descendants_model(self):
        native=NativeModel((2,1,1,0));self.run_keeper(native)
        self.assertEqual(native.queries,[2,1,1,0]);self.assertTrue(all(z for _,z in native.closed))
    def test_wrong_identity_membership_or_keeper_in_job_never_ready(self):
        for attribute,value in (('root',{'pid':112,'created':ROOT_CREATED}),('own',{'pid':222,'created':'1'}),
                                ('membership',{1002:False,-1:False}),('membership',{1002:True,-1:True})):
            native=NativeModel();setattr(native,attribute,value);out=io.StringIO()
            with self.subTest(attribute=attribute,value=value),self.assertRaises(ValueError):self.run_keeper(native,out)
            self.assertEqual(out.getvalue(),'');self.assertEqual([h for h,_ in native.closed],[1002,1001])
    def test_empty_or_unqueryable_bootstrap_never_ready(self):
        for counts in ((0,),(OSError('denied'),)):
            native=NativeModel(counts);out=io.StringIO()
            with self.subTest(counts=counts),self.assertRaises((OSError,ValueError)):self.run_keeper(native,out)
            self.assertEqual(out.getvalue(),'')
    def test_helper_has_no_process_launch_open_terminate_or_network_authority(self):
        tree=ast.parse(HELPER.read_text())
        imports={n.names[0].name.split('.')[0] for n in tree.body if isinstance(n,ast.Import)}
        self.assertFalse(imports & {'subprocess','socket','urllib','requests','winreg'})
        calls={n.func.attr for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)}
        self.assertFalse(calls & {'OpenProcess','OpenJobObjectW','CreateJobObjectW','TerminateJobObject','AssignProcessToJobObject','SetInformationJobObject','Popen','kill'})
        constants=agent_constants()
        self.assertEqual(constants['JOB_KEEPER_SHA256'],hashlib.sha256(HELPER.read_bytes()).hexdigest())
        self.assertEqual(constants['JOB_KEEPER_PROTOCOL'],keeper.PROTOCOL)


def agent_constants():
    return {t.id:ast.literal_eval(n.value) for n in TREE.body if isinstance(n,ast.Assign)
            for t in n.targets if isinstance(t,ast.Name) and t.id in {'JOB_KEEPER_SHA256','JOB_KEEPER_PROTOCOL'}}


class InputModel(io.BytesIO):
    def close(self):self.sent=self.getvalue();super().close()
class ProcessModel:
    def __init__(self):
        self.pid=222;self._handle=202;self.stdin=InputModel();self.stdout=io.BytesIO()
        self.returncode=None;self.terminated=False;self.waits=0
    def poll(self):return self.returncode
    def wait(self,timeout=None):self.waits+=1;self.returncode=0;return 0
    def terminate(self):self.terminated=True;self.returncode=1
class ThreadModel:
    def __init__(self,**kwargs):self.kwargs=kwargs;self.started=False
    def start(self):self.started=True
    def join(self,timeout=None):pass


class KeeperCallerTests(unittest.TestCase):
    def setUp(self):
        self.events=[];self.pin_depth=0;self.source=HELPER.read_bytes();self.proc=ProcessModel()
        self.dupes=[];self.closed=[];self.created=[];tests=self
        class Policy:
            def _candidate(self,path):return path,SimpleNamespace(path=path.parent)
            @contextmanager
            def _directory(self,path,root):
                tests.pin_depth+=1;tests.events.append('pin-parent')
                try:yield SimpleNamespace(path=path)
                finally:tests.events.append('unpin-parent');tests.pin_depth-=1
            @contextmanager
            def _file(self,parent,name,**kwargs):
                tests.assertEqual(kwargs,{'read':True,'directory':False});tests.pin_depth+=1;tests.events.append('pin-source')
                try:yield io.BytesIO(tests.source),SimpleNamespace(st_size=len(tests.source))
                finally:tests.events.append('unpin-source');tests.pin_depth-=1
        class API:
            def DuplicateHandle(self,owner,source,target,output,rights,inherit,options):
                tests.assertEqual(tests.pin_depth,2);tests.dupes.append((owner.value,source,target,rights,inherit,options))
                output._obj.value=1000+len(tests.dupes);return True
            def CloseHandle(self,handle):tests.closed.append(handle);return True
        self.api=API()
        def popen(*args,**kwargs):
            tests.assertEqual(tests.pin_depth,2);tests.created.append((args,kwargs));return tests.proc
        definitions=[n for n in TREE.body if isinstance(n,ast.ClassDef) and n.name=='WindowsJobProcess']
        self.ns={'Path':Path,'BASE':HELPER.parent,'_JOB_PATHS':Policy(),'ctypes':ctypes,'wintypes':wintypes,
                 'json':json,'hashlib':hashlib,'queue':queue,'time':time,
                 'os':SimpleNamespace(environ={'SYSTEMROOT':'C:\\Windows','BLAZAR_TOKEN':'never inherited','PYTHONPATH':'never inherited'}),
                 'sys':SimpleNamespace(executable='venv-wrapper-never-used',_base_executable='/direct/base/python.exe'),
                 'subprocess':SimpleNamespace(Popen=popen,PIPE=-1,DEVNULL=-3,SubprocessError=subprocess.SubprocessError),
                 'threading':SimpleNamespace(Thread=ThreadModel),'_win32':lambda:self.api,
                 '_process_created':lambda handle:KEEPER_CREATED,'_plain_path':lambda path:self.events.append('checked-python'),**agent_constants()}
        exec(compile(ast.Module(body=definitions,type_ignores=[]),str(AGENT),'exec'),self.ns)
        self.control=self.ns['WindowsJobProcess']([],'',None,None,EXECUTION)
        self.control.proc=SimpleNamespace(pid=111,_handle=101,wait=lambda:0,poll=lambda:None)
        self.control.identity={'pid':111,'created':ROOT_CREATED};self.control.job_handle=301;self.control.assigned=True
        self.responses=[self.hello(),{**self.common(),'state':'ready'}]
        def message(timeout):
            self.assertEqual(self.pin_depth,2);self.events.append('receive-ack');value=self.responses.pop(0)
            if isinstance(value,BaseException):raise value
            return value
        self.control._keeper_message=message
    def hello(self):return {'protocol':keeper.PROTOCOL,'state':'hello','keeper_pid':222,'keeper_created':KEEPER_CREATED}
    def common(self):return {'protocol':keeper.PROTOCOL,'execution_id':EXECUTION,'keeper_pid':222,'keeper_created':KEEPER_CREATED,'root_pid':111,'root_created':ROOT_CREATED}
    def started(self):
        self.control.start_keeper()
        self.control._keeper_message=self.ns['WindowsJobProcess']._keeper_message.__get__(self.control)
        return self.control
    def test_minimal_duplicate_rights_exact_target_and_pins_through_ready(self):
        control=self.started();self.assertTrue(control._keeper_ready)
        self.assertEqual(self.dupes,[(ctypes.c_void_p(-1).value,301,202,4,False,0),(ctypes.c_void_p(-1).value,101,202,0x101000,False,0)])
        self.assertEqual(json.loads(self.proc.stdin.sent),REQUEST)
        args,kwargs=self.created[0]
        self.assertEqual(args[0],['/direct/base/python.exe','-I','-B','-u',str(HELPER)])
        self.assertEqual(kwargs['env'],{'SYSTEMROOT':'C:\\Windows'});self.assertTrue(kwargs['close_fds'])
        self.assertEqual(kwargs['creationflags'],0x08000000);self.assertEqual(self.events[-2:],['unpin-source','unpin-parent']);self.assertEqual(self.pin_depth,0)
    def test_source_hash_mismatch_blocks_process_before_duplication(self):
        self.source+=b'\n# changed'
        with self.assertRaisesRegex(OSError,'source'):self.control.start_keeper()
        self.assertEqual(self.created,[]);self.assertEqual(self.dupes,[])
    def test_wrong_hello_blocks_duplicates_and_resume(self):
        self.responses[0]={**self.hello(),'keeper_pid':333}
        with self.assertRaisesRegex(OSError,'HELLO'):self.control.start_keeper()
        self.assertEqual(self.dupes,[]);self.assertFalse(self.control._keeper_ready)
        with self.assertRaisesRegex(OSError,'keeper'):self.control.resume()
    def test_wrong_ready_or_timeout_prevents_resume(self):
        for response in ({**self.common(),'state':'ready','root_created':'1'},OSError('timeout')):
            self.setUp();self.responses[1]=response
            with self.subTest(response=response),self.assertRaises(OSError):self.control.start_keeper()
            self.assertFalse(self.control._keeper_ready)
            with self.assertRaises(OSError):self.control.resume()
    def test_active_or_unknown_tree_never_terminates_keeper_on_close(self):
        for count in (1,OSError('query unknown')):
            self.setUp();control=self.started()
            control.active_count=mock.Mock(side_effect=count) if isinstance(count,BaseException) else lambda:count
            control.close();self.assertFalse(self.proc.terminated);self.assertEqual(self.proc.waits,0)
            self.assertIn(301,self.closed);self.assertFalse(control._keeper_finished)
    def test_empty_tree_requires_exact_complete_ack_and_owned_exit(self):
        control=self.started();control.active_count=lambda:0
        control._keeper_messages.put({**self.common(),'state':'query_unavailable'})
        control._keeper_messages.put({**self.common(),'state':'complete','active_count':0})
        control._finish_keeper(require_ack=True)
        self.assertTrue(control._keeper_finished);self.assertFalse(self.proc.terminated)
    def test_bad_complete_is_error_and_only_empty_owned_keeper_can_stop(self):
        control=self.started();control.active_count=lambda:0
        control._keeper_messages.put({**self.common(),'state':'complete','active_count':1})
        with self.assertRaisesRegex(OSError,'acknowledgement'):control._finish_keeper(require_ack=True)
        self.assertTrue(self.proc.terminated);self.assertTrue(control._keeper_finished)
    def test_bootstrap_cleanup_closes_input_after_original_tree_empty(self):
        self.responses[1]=OSError('lost ready')
        with self.assertRaises(OSError):self.control.start_keeper()
        self.control.active_count=lambda:0;self.control.close()
        self.assertTrue(self.proc.stdin.closed);self.assertTrue(self.control._keeper_finished)
    def test_reader_bounds_frames_and_reports_truncation(self):
        for raw in (b'x'*4097,b'{}',b'[]\n',b'invalid\n'):
            messages=queue.Queue(maxsize=6)
            self.control._read_keeper_output(io.BytesIO(raw),messages)
            self.assertIsInstance(messages.get_nowait(),OSError)


if __name__=='__main__':unittest.main(verbosity=2)
