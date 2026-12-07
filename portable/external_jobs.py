"""Durable metadata for an explicitly submitted external MCP invocation.

The existing provider tools and their responses are unchanged. A client
chooses a stable invocation ID before the call, so a lost response can
be inspected without replaying the provider operation. No credentials,
raw arguments, arbitrary response text or signed URLs are journaled.
A received MCP response is NOT proof that an asynchronous task finished.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import time

from mcp.types import CallToolResult, TextContent, Tool, ToolAnnotations
from installers.safe_files import (
    absolute_path, atomic_json, json_bytes, no_links, private_new_file,
    read_regular, InstallError,
)
from .external_lock import external_lock

ID = re.compile(r"[a-f0-9]{32}\Z")
NAME = re.compile(r"ext_[a-z][a-z0-9-]{0,23}__[A-Za-z0-9_-]+\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
TASK_FIELDS = {"task_id", "taskId", "job_id", "jobId", "taskID", "jobID"}
OPAQUE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
STATES = {"prepared", "dispatching", "rejected", "response_received",
          "provider_error", "outcome_unknown"}
TOOL_NAMES = {"ext_job_submit", "ext_job_status", "ext_job_list"}
LIMIT = 16384


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def valid_id(job_id):
    return isinstance(job_id, str) and ID.fullmatch(job_id) is not None


def valid_name(name):
    return isinstance(name,str) and len(name)<=64 and NAME.fullmatch(name) is not None


def error(code):
    return CallToolResult(isError=True,content=[TextContent(type="text",text=code)],
                          structuredContent={"code":code,"retry_safe":False})


def safe_task_id(value):
    return isinstance(value,str) and OPAQUE.fullmatch(value) is not None


def validate(record, job_id):
    fields = {"version","job_id","tool","request_sha256","state","created_utc",
              "updated_utc","task_id_field","connection_id","catalog_sha256",
              "tool_sha256","provider_task_id"}
    if (not isinstance(record,dict) or set(record)!=fields or
            type(record["version"]) is not int or record["version"]!=1 or
            record["job_id"]!=job_id or not valid_id(job_id) or
            not valid_name(record["tool"]) or record["state"] not in STATES or
            not isinstance(record["request_sha256"],str) or
            not HEX.fullmatch(record["request_sha256"]) or
            not all(type(record[k]) in (int,float) and 0<record[k]<10**11
                    for k in ("created_utc","updated_utc")) or
            record["task_id_field"] not in TASK_FIELDS|{None}):
        raise ValueError("Invalid external invocation receipt")
    bound = record["state"] not in {"prepared","rejected"}
    if bound:
        from uuid import UUID
        c=record["connection_id"]
        if (not isinstance(c,str) or str(UUID(c))!=c or
            any(not isinstance(record[k],str) or not HEX.fullmatch(record[k])
                for k in ("catalog_sha256","tool_sha256"))):
            raise ValueError("Invalid invocation binding")
    elif any(record[k] is not None for k in ("connection_id","catalog_sha256","tool_sha256")):
        raise ValueError("Unexpected pre-dispatch binding")
    v=record["provider_task_id"]
    if v is not None and (not safe_task_id(v) or record["task_id_field"] is None
                          or record["state"]!="response_received"):
        raise ValueError("Invalid provider task reference")
    return record


def public(record):
    # A dispatching record might be active or left behind by a crash. It
    # never proves the provider did not perform the requested operation.
    state=record["state"]
    return {k:record[k] for k in ("job_id","tool","created_utc","updated_utc",
                                 "connection_id","provider_task_id")} | {
        "state":"outcome_unknown" if state=="dispatching" else state,
        "dispatch_recorded":state not in {"prepared","rejected"},
        "provider_task_complete":None,
        "retry_safe":False,
        "may_be_running":state in {"dispatching","outcome_unknown"},
        "response_received":state in {"response_received","provider_error"},
    }


class Journal:
    def __init__(self,root,job_id):
        if not valid_id(job_id):raise ValueError("Invalid invocation ID")
        self.root=absolute_path(Path(root))
        self.job_id=job_id
        self.path=self.root/("external-job-"+job_id+".json")
        self.lock_path=self.root/("external-job-"+job_id+".lock")

    def read(self):
        no_links(self.path)
        if not self.path.exists():return None,None
        raw=read_regular(self.path,limit=LIMIT,private=True)
        return raw,validate(json.loads(raw),self.job_id)

    def reserve(self,name,args,field):
        if not valid_name(name) or not isinstance(args,dict) or field not in TASK_FIELDS|{None}:
            raise ValueError("Invalid invocation request")
        binding=digest({"tool":name,"arguments":args,"task_id_field":field})
        raw,record=self.read()
        if raw is not None:
            if record["request_sha256"]!=binding:
                raise ValueError("Invocation ID already bound to another request")
            return False,record
        now=time.time()
        record={"version":1,"job_id":self.job_id,"tool":name,
                "request_sha256":binding,"state":"prepared",
                "created_utc":now,"updated_utc":now,"task_id_field":field,
                "connection_id":None,"catalog_sha256":None,"tool_sha256":None,
                "provider_task_id":None}
        validate(record,self.job_id)
        private_new_file(self.path,json_bytes(record))
        return True,record

    def change(self,expected,state,**updates):
        raw,record=self.read()
        if record is None or record["state"]!=expected:
            raise ValueError("Invocation receipt changed")
        record={**record,**updates,"state":state,"updated_utc":time.time()}
        validate(record,self.job_id)
        atomic_json(self.path,record,hashlib.sha256(raw).hexdigest())
        return record

    def before_dispatch(self,connection,tool,binding):
        _,record=self.read()
        if record is None or record["state"]!="prepared":
            raise ValueError("Invocation not reserved")
        field=record["task_id_field"]
        if field is not None:
            schema=tool.outputSchema
            prop=(schema.get("properties",{}).get(field) if isinstance(schema,dict)
                  and isinstance(schema.get("properties"),dict) else None)
            if not isinstance(prop,dict) or prop.get("type")!="string":
                raise ValueError("Requested task ID is not a declared string output field")
        self.change("prepared","dispatching",connection_id=connection.id,
                    catalog_sha256=binding,tool_sha256=digest(tool.model_dump(mode="json",
                          by_alias=True,exclude_none=True)))

    def response(self,result):
        _,record=self.read()
        if record is None or record["state"]!="dispatching":
            raise ValueError("Invocation dispatch not recorded")
        field=record["task_id_field"]
        value=None
        if not result.isError and field and isinstance(result.structuredContent,dict):
            candidate=result.structuredContent.get(field)
            if safe_task_id(candidate):value=candidate
        self.change("dispatching","provider_error" if result.isError else
                    "response_received",provider_task_id=value)

    def status(self):
        _,record=self.read()
        return public(record) if record is not None else None


def result_for(record,original=None,*,duplicate=False):
    receipt=public(record)
    data={"receipt":receipt,"duplicate":duplicate}
    if original is not None and not duplicate:
        data["provider_structured_content"]=original.structuredContent
        return original.model_copy(update={"structuredContent":data,
             "isError":receipt["state"]!="response_received" or bool(original.isError)})
    return CallToolResult(content=[TextContent(type="text",text=json.dumps(data,ensure_ascii=False))],
                          structuredContent=data,isError=receipt["state"]!="response_received")


async def submit(manager,job_id,name,args,field=None):
    """One explicit invocation. Holds its per-ID lease across the single call."""
    try:
        journal=Journal(manager.registry.path.parent,job_id)
        with external_lock(journal.lock_path):
            created,record=journal.reserve(name,args,field)
            if not created:
                return result_for(record,duplicate=True)
            result=await manager.call(name,args,receipt=journal)
            _,record=journal.read()
            if record["state"]=="prepared":
                record=journal.change("prepared","rejected")
            elif record["state"]=="dispatching":
                record=journal.change("dispatching","outcome_unknown")
            return result_for(record,result)
    except InstallError as exc:
        return error("EXTERNAL_JOB_BUSY" if exc.code=="LOCKED" else
                     "EXTERNAL_JOB_RECEIPT_UNAVAILABLE")
    except (ValueError,TypeError):
        return error("EXTERNAL_JOB_REQUEST_OR_RECEIPT_INVALID")
    except Exception:
        return error("EXTERNAL_JOB_RECEIPT_UNAVAILABLE")


def status(manager,job_id):
    try:
        data=Journal(manager.registry.path.parent,job_id).status()
        if data is None:return error("EXTERNAL_JOB_NOT_FOUND")
        return CallToolResult(content=[TextContent(type="text",text=json.dumps(data))],
                              structuredContent=data)
    except Exception:
        return error("EXTERNAL_JOB_RECEIPT_UNAVAILABLE")


def job_ids(root):
    root=absolute_path(Path(root));no_links(root)
    return sorted(p.name[len("external-job-"):-5] for p in root.glob("external-job-*.json")
                  if valid_id(p.name[len("external-job-"):-5]))


def list_jobs(manager,limit=30,after=None):
    try:
        if type(limit) is not int or not 1<=limit<=100 or (after is not None and not valid_id(after)):
            raise ValueError("Invalid cursor or page size")
        root=manager.registry.path.parent
        ids=[i for i in job_ids(root) if after is None or i>after]
        selected=ids[:limit]
        rows=[]
        for i in selected:
            try:row=Journal(root,i).status()
            except Exception:row=None
            rows.append(row if row is not None else {"job_id":i,"state":"journal_error",
                                                      "retry_safe":False})
        data={"jobs":rows,"next_cursor":selected[-1] if len(ids)>limit else None}
        return CallToolResult(content=[TextContent(type="text",text=json.dumps(data))],
                              structuredContent=data)
    except Exception:
        return error("EXTERNAL_JOB_LIST_UNAVAILABLE")


def tools(manager,published):
    """Additive operator tools; historical receipts remain visible after disable."""
    if not published and not job_ids(manager.registry.path.parent):return []
    annotations=ToolAnnotations(readOnlyHint=True,destructiveHint=False,openWorldHint=False)
    ident={"type":"string","pattern":"^[a-f0-9]{32}$"}
    def schema(properties,required):
        return {"type":"object","properties":properties,"required":required,
                "additionalProperties":False}
    result=[
        Tool(name="ext_job_status",description="Inspect a durable external invocation by its stable job ID. Never contacts or retries the provider. A response receipt is not provider task completion.",
             inputSchema=schema({"job_id":ident},["job_id"]),annotations=annotations),
        Tool(name="ext_job_list",description="Page through durable external invocation receipts; use next_cursor as after. No provider calls.",
             inputSchema=schema({"limit":{"type":"integer","minimum":1,"maximum":100},
                                 "after":ident},[]),annotations=annotations)]
    if published:
        result.insert(0,Tool(name="ext_job_submit",
            description="Explicitly invoke one owner-published external tool once, using a stable 32-character lowercase hex job_id chosen before dispatch. Reusing the same ID only inspects its receipt, never repeats a provider operation. For async provider tasks optionally capture a declared string task/job ID field. Does not itself approve charges or prove task completion.",
            inputSchema=schema({"job_id":ident,"name":{"type":"string"},
                "arguments":{"type":"object"},"task_id_field":{"type":"string","enum":sorted(TASK_FIELDS)}},
                ["job_id","name","arguments"]),
            annotations=ToolAnnotations(readOnlyHint=False,destructiveHint=True,idempotentHint=True,openWorldHint=True)))
    return result


async def call_tool(manager,name,args):
    if not isinstance(args,dict):return error("EXTERNAL_JOB_ARGUMENTS_INVALID")
    if name=="ext_job_submit" and {"job_id","name","arguments"}<=set(args)<={
            "job_id","name","arguments","task_id_field"}:
        return await submit(manager,args["job_id"],args["name"],args["arguments"],args.get("task_id_field"))
    if name=="ext_job_status" and set(args)=={"job_id"}:
        return status(manager,args["job_id"])
    if name=="ext_job_list" and set(args)<={"limit","after"}:
        return list_jobs(manager,args.get("limit",30),args.get("after"))
    return error("EXTERNAL_JOB_ARGUMENTS_INVALID")
