"""Durable external receipts. Only synthetic provider calls."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
import tempfile
import unittest

from mcp.types import CallToolResult, TextContent, Tool
from portable.external_manager import Manager, error_result, open_manager
from portable.external_jobs import Journal, submit, status, list_jobs, tools
from portable.settings import write, DEFAULTS

NAME="ext_fixture__create"
SCHEMA=Tool(name="create",description="Synthetic async provider",
            inputSchema={"type":"object","properties":{"value":{"type":"string"}},"required":["value"]},
            outputSchema={"type":"object","properties":{"task_id":{"type":"string"}}})


class Session:
    def __init__(self):
        self.catalog={NAME:SCHEMA}
        self.calls=[]
        self.failure=None
        self.started=None
        self.release=None

    async def refresh(self):
        return self.catalog

    async def call(self,name,args):
        self.calls.append((name,args))
        if self.started is not None:
            self.started.set()
            await self.release.wait()
        if self.failure=="lost":
            raise TimeoutError("synthetic response lost")
        return CallToolResult(content=[TextContent(type="text",text="synthetic")],
                 structuredContent={"task_id":"task-fixture-123","private":"do-not-journal-response"},
                 isError=self.failure=="error")


class Jobs(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cfg=Path(self.tmp.name).resolve()/"settings.json"
        write(self.cfg,DEFAULTS)
        self.m=open_manager(self.cfg,create=True)
        self.c=self.m.registry.add(alias="fixture",endpoint="https://example.invalid/mcp",auth="none")
        self.m._publish(self.c,{NAME:SCHEMA})
        self.session=Session()
        self.bind(self.m)

    def bind(self,m):
        @asynccontextmanager
        async def open_session(identity):
            assert identity==self.c.id
            yield self.session
        m.oauth.session=open_session
        return m

    def receipt(self,job):
        return Journal(self.m.registry.path.parent,job)

    async def test_response_metadata_survives_reopen_without_raw_arguments_or_result(self):
        job="a"*32
        args={"value":"do-not-journal-argument"}
        r=await submit(self.m,job,NAME,args,"task_id")
        self.assertFalse(r.isError)
        self.assertEqual(r.structuredContent["receipt"]["state"],"response_received")
        self.assertEqual(r.structuredContent["receipt"]["provider_task_id"],"task-fixture-123")
        self.assertIsNone(r.structuredContent["receipt"]["provider_task_complete"])
        self.assertEqual(r.structuredContent["provider_structured_content"]["private"],"do-not-journal-response")
        raw=self.receipt(job).path.read_text("utf-8")
        self.assertNotIn(args["value"],raw)
        self.assertNotIn("do-not-journal-response",raw)
        m=self.bind(open_manager(self.cfg))
        again=await submit(m,job,NAME,args,"task_id")
        self.assertFalse(again.isError)
        self.assertTrue(again.structuredContent["duplicate"])
        self.assertEqual(len(self.session.calls),1)
        self.assertNotIn("provider_structured_content",again.structuredContent)
        self.assertEqual(status(m,job).structuredContent["provider_task_id"],"task-fixture-123")

    async def test_lost_response_never_replayed(self):
        self.session.failure="lost"
        job="b"*32
        first=await submit(self.m,job,NAME,{"value":"once"})
        self.assertTrue(first.isError)
        self.assertEqual(first.structuredContent["receipt"]["state"],"outcome_unknown")
        self.assertFalse(first.structuredContent["receipt"]["retry_safe"])
        self.session.failure=None
        second=await submit(self.bind(open_manager(self.cfg)),job,NAME,{"value":"once"})
        self.assertTrue(second.isError)
        self.assertTrue(second.structuredContent["duplicate"])
        self.assertEqual(len(self.session.calls),1)

    async def test_recovered_dispatching_receipt_never_replayed(self):
        # Emulate durable bytes left by a dead process after send intent.
        job="c"*32
        j=self.receipt(job)
        j.reserve(NAME,{"value":"uncertain"},None)
        j.before_dispatch(self.c,SCHEMA,self.m._catalog_binding(self.c))
        r=await submit(self.bind(open_manager(self.cfg)),job,NAME,{"value":"uncertain"})
        self.assertTrue(r.isError)
        self.assertEqual(r.structuredContent["receipt"]["state"],"outcome_unknown")
        self.assertEqual(self.session.calls,[])
        self.assertEqual(j.read()[1]["state"],"dispatching")

    async def test_pre_dispatch_errors_are_not_submissions(self):
        cases=[("d"*32,NAME,{"value":12},None),
               ("e"*32,NAME,{"value":"ok"},"job_id"),
               ("f"*32,"ext_fixture__missing",{},None)]
        for job,name,args,field in cases:
            with self.subTest(job=job):
                r=await submit(self.m,job,name,args,field)
                self.assertTrue(r.isError)
                row=status(self.m,job).structuredContent
                self.assertEqual(row["state"],"rejected")
                self.assertFalse(row["dispatch_recorded"])
        self.assertEqual(self.session.calls,[])

    async def test_conflicting_id_and_provider_error(self):
        self.session.failure="error"
        job="1"*32
        r=await submit(self.m,job,NAME,{"value":"first"},"task_id")
        self.assertTrue(r.isError)
        self.assertEqual(r.structuredContent["receipt"]["state"],"provider_error")
        self.assertIsNone(r.structuredContent["receipt"]["provider_task_id"])
        self.assertTrue((await submit(self.m,job,NAME,{"value":"different"},"task_id")).isError)
        self.assertTrue((await submit(self.m,job,NAME,{"value":"first"},"task_id")).isError)
        self.assertEqual(len(self.session.calls),1)

    async def test_concurrent_id_does_not_dispatch_twice(self):
        self.session.started=asyncio.Event();self.session.release=asyncio.Event()
        job="2"*32
        first=asyncio.create_task(submit(self.m,job,NAME,{"value":"pending"}))
        await asyncio.wait_for(self.session.started.wait(),3)
        try:
            r=await submit(self.bind(open_manager(self.cfg)),job,NAME,{"value":"pending"})
            self.assertTrue(r.isError)
            self.assertEqual(r.structuredContent["code"],"EXTERNAL_JOB_BUSY")
            self.assertEqual(status(self.m,job).structuredContent["state"],"outcome_unknown")
            self.assertEqual(len(self.session.calls),1)
        finally:
            self.session.release.set()
            result=await first
        self.assertFalse(result.isError)

    async def test_history_after_disable_and_pagination(self):
        for job in ("3"*32,"4"*32,"5"*32):
            self.assertFalse((await submit(self.m,job,NAME,{"value":job})).isError)
        page=list_jobs(self.m,2).structuredContent
        self.assertEqual([x["job_id"] for x in page["jobs"]],["3"*32,"4"*32])
        second=list_jobs(self.m,2,page["next_cursor"]).structuredContent
        self.assertEqual([x["job_id"] for x in second["jobs"]],["5"*32])
        self.assertIsNone(second["next_cursor"])
        self.m.registry.set_enabled(self.c.id,False)
        self.assertEqual({t.name for t in tools(self.m,self.m.list_published())},
                         {"ext_job_list","ext_job_status"})
        self.assertEqual(status(self.m,"3"*32).structuredContent["state"],"response_received")

    async def test_ordinary_call_unchanged(self):
        r=await self.m.call(NAME,{"value":"ordinary"})
        self.assertEqual(r.structuredContent,{"task_id":"task-fixture-123","private":"do-not-journal-response"})
        self.assertFalse(list(self.m.registry.path.parent.glob("external-job-*.json")))

    async def test_invalid_id_and_malformed_receipt_fail_closed(self):
        r=await submit(self.m,"../receipt",NAME,{"value":"no"})
        self.assertTrue(r.isError)
        job="6"*32
        j=self.receipt(job)
        j.reserve(NAME,{"value":"never"},None)
        j.path.write_text("{}",encoding="utf-8")
        r=await submit(self.m,job,NAME,{"value":"never"})
        self.assertTrue(r.isError)
        self.assertEqual(list_jobs(self.m).structuredContent["jobs"][0]["state"],"journal_error")
        self.assertEqual(self.session.calls,[])

if __name__=="__main__":unittest.main()
