"""Durable single-profile transport cutover coordinator.

Source-level orchestration only. A deployment must supply a separately
reviewed, owner-authorized adapter for exact task/route ownership,
request admission and independent rescue. This module has NO production
adapter, shell command, elevation, process selection or maintenance bypass.
Native fixtures inject a disposable adapter; the ordinary Agent gate
remains unchanged.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import time

from agents.windows.tunnel_process import ProfileLock
from agents.windows.tunnel_runtime import write_json
from installers.safe_files import private_new_file, read_regular, no_links

HEX64 = re.compile(r"[a-f0-9]{64}\Z")
ID = re.compile(r"[a-f0-9]{32}\Z")
PROFILE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")
TERMINAL = frozenset(("committed", "rolled_back"))
FORWARD = ("prepared", "policy_intent", "policy_changed", "stop_old_intent",
           "old_stopped", "start_new_intent", "new_started", "committed")
RESCUE = frozenset(("rollback_intent", "stop_new_intent", "restore_policy_intent",
                    "restore_old_intent", "recovery_required", "rolled_back"))


class CutoverError(RuntimeError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=True,
                      separators=(",", ":"), allow_nan=False).encode("ascii")


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def validate_plan(plan):
    fields = {"version", "id", "profile", "before_sha256", "after_sha256",
              "continuity_sha256"}
    if (not isinstance(plan, dict) or set(plan) != fields
            or type(plan["version"]) is not int or plan["version"] != 1
            or not isinstance(plan["id"],str) or not ID.fullmatch(plan["id"])
            or not isinstance(plan["profile"],str) or not PROFILE.fullmatch(plan["profile"])
            or any(not isinstance(plan[k], str) or not HEX64.fullmatch(plan[k])
                   for k in ("before_sha256", "after_sha256", "continuity_sha256"))
            or plan["before_sha256"] == plan["after_sha256"]):
        raise CutoverError("Invalid reviewed transition binding")
    return plan


def validate_observation(value, plan):
    fields = {"policy", "old_running", "new_running", "old_signed",
              "new_signed", "continuity_sha256", "ownership_verified"}
    if (not isinstance(value, dict) or set(value) != fields
            or value["policy"] not in (plan["before_sha256"], plan["after_sha256"])
            or any(type(value[k]) is not bool for k in
                   ("old_running", "new_running", "old_signed",
                    "new_signed", "ownership_verified"))
            or not value["ownership_verified"]
            or value["continuity_sha256"] != plan["continuity_sha256"]
            or (value["old_running"] and value["new_running"])
            or (value["old_signed"] and not value["old_running"])
            or (value["new_signed"] and not value["new_running"])):
        raise CutoverError("Unverified or conflicting transport observation")
    return value


def old_healthy(value, plan):
    return (value["policy"] == plan["before_sha256"] and value["old_running"]
            and not value["new_running"] and value["old_signed"])


def new_healthy(value, plan):
    return (value["policy"] == plan["after_sha256"] and value["new_running"]
            and not value["old_running"] and value["new_signed"])


class Transaction:
    """One immutable plan plus atomic phase/observation receipt.

    All apply/rescue actions run under a native OS lease. The adapter's
    methods MUST use exact retained identities or receipt-owned tasks,
    implement bounded operations, and verify independent rescue/admission
    before begin. No arbitrary commands are accepted by the coordinator.
    """
    def __init__(self, directory, adapter, *, fault=None):
        self.directory = Path(directory).absolute()
        no_links(self.directory)
        self.adapter = adapter
        self.fault = fault or (lambda _: None)
        self.plan_path = self.directory / "plan.json"
        self.path = self.directory / "transaction.json"
        self.lock = ProfileLock(self.directory / "transaction.lock")

    @classmethod
    def prepare(cls, directory, plan, adapter, *, fault=None):
        plan = validate_plan(plan)
        result = cls(directory, adapter, fault=fault)
        with result.lock:
            if result.plan_path.exists() or result.path.exists():
                raise CutoverError("Transaction already prepared")
            private_new_file(result.plan_path, canonical(plan)+b"\n")
            result._plan = plan
            result._state = {"version":1,"id":plan["id"],"plan_sha256":digest(plan),
                             "phase":"prepared","history":[]}
            result._record("prepared")
        return result

    def _load(self, expected):
        self._plan = validate_plan(json.loads(read_regular(self.plan_path,private=True)))
        if expected != digest(self._plan):
            raise CutoverError("Reviewed plan digest differs")
        state = json.loads(read_regular(self.path,private=True))
        if not isinstance(state,dict):
            raise CutoverError("Invalid transaction receipt")
        history = state.get("history")
        if (state.get("version")!=1 or state.get("id")!=self._plan["id"]
                or state.get("plan_sha256")!=expected or not isinstance(history,list)
                or not history or not isinstance(history[0],dict) or not isinstance(history[-1],dict)
                or history[0].get("phase")!="prepared"
                or state.get("phase")!=history[-1].get("phase")):
            raise CutoverError("Invalid transaction receipt")
        prior = None
        for index,row in enumerate(history):
            if (not isinstance(row,dict) or row.get("sequence")!=index
                    or row.get("phase") not in set(FORWARD)|RESCUE):
                raise CutoverError("Invalid receipt sequence")
            phase=row["phase"]
            if prior in TERMINAL:
                raise CutoverError("Terminal receipt modified")
            if index:
                if phase in FORWARD:
                    if prior not in FORWARD or FORWARD.index(phase)!=FORWARD.index(prior)+1:
                        raise CutoverError("Illegal forward transition")
                elif phase=="rollback_intent":
                    if prior=="prepared":
                        raise CutoverError("No effects to reconcile")
                elif prior not in RESCUE:
                    raise CutoverError("Missing rollback intent")
            if phase in TERMINAL:
                observed=validate_observation(row.get("observation"),self._plan)
                if not (new_healthy(observed,self._plan) if phase=="committed" else old_healthy(observed,self._plan)):
                    raise CutoverError("Terminal health receipt invalid")
            prior=phase
        self._state=state

    def _record(self, phase, **fields):
        row={"sequence":len(self._state["history"]),"phase":phase,
             "utc":time.time(),**fields}
        self._state["history"].append(row)
        self._state["phase"]=phase
        write_json(self.path,self._state)
        self.fault("after_"+phase)

    def _observe(self):
        return validate_observation(self.adapter.observe(self._plan),self._plan)

    def _effect(self, phase, method):
        self._record(phase)
        # Adapter must reconcile its own exact identity and preconditions
        # immediately before every effect, not trust a stale observation.
        method(self._plan)
        self.fault("effect_"+phase)

    def _await(self, predicate, label, timeout=15):
        deadline=time.monotonic()+timeout
        while True:
            state=self._observe()
            if predicate(state):
                return state
            if time.monotonic()>=deadline:
                raise CutoverError(label)
            time.sleep(.1)

    def execute(self, expected):
        with self.lock:
            self._load(expected)
            if self._state["phase"]!="prepared":
                raise CutoverError("Never replay an attempted transition; inspect or rescue")
            # This is deliberately separate from a positive continuity proof.
            # The deployed adapter must establish its own accepted maintenance
            # contract; this generic engine grants no authority.
            if (self.adapter.preflight(self._plan) is not True or
                    self.adapter.rescue_preflight(self._plan) is not True):
                raise CutoverError("Independent admission/rescue preflight not accepted")
            if not old_healthy(self._observe(),self._plan):
                raise CutoverError("Original authenticated channel not ready")
            try:
                self._effect("policy_intent",self.adapter.activate_policy)
                state=self._observe()
                if not (state["policy"]==self._plan["after_sha256"]
                        and state["old_running"] and not state["new_running"]):
                    raise CutoverError("Launch policy not verified")
                self._record("policy_changed")
                self._effect("stop_old_intent",self.adapter.stop_old)
                self._await(lambda s:not s["old_running"] and not s["new_running"],
                            "Original tree not released")
                self._record("old_stopped")
                self._effect("start_new_intent",self.adapter.start_new)
                self._await(lambda s:s["new_running"] and not s["old_running"],
                            "Replacement tree not started")
                self._record("new_started")
                state=self._await(lambda s:new_healthy(s,self._plan),
                                  "Replacement signed channel unavailable")
                self._record("committed",observation=state)
            except Exception:
                # A failed write may itself have reached disk. Reload the
                # exact durable receipt before deciding whether to rescue.
                self._load(expected)
                if self._state["phase"] in TERMINAL:
                    return self._state
                if self._state["phase"]=="prepared":
                    raise
                return self._rollback()
            return self._state

    def recover(self, expected):
        """Independent invocation. Never starts the candidate a second time."""
        with self.lock:
            self._load(expected)
            if self._state["phase"] in TERMINAL or self._state["phase"]=="prepared":
                return self._state
            if self.adapter.rescue_preflight(self._plan) is not True:
                raise CutoverError("Independent rescue not verified")
            return self._rollback()

    def status(self, expected):
        with self.lock:
            self._load(expected)
            return self._state

    def _rollback(self):
        try:
            if self.adapter.rescue_preflight(self._plan) is not True:
                raise CutoverError("Independent rescue not verified")
            self._record("rollback_intent")
            state=self._observe()
            if state["new_running"]:
                self._effect("stop_new_intent",self.adapter.stop_new)
                state=self._await(lambda s:not s["new_running"],
                                  "Replacement release not confirmed")
            if state["policy"]!=self._plan["before_sha256"]:
                self._effect("restore_policy_intent",self.adapter.restore_policy)
                state=self._observe()
                if state["policy"]!=self._plan["before_sha256"]:
                    raise CutoverError("Original policy not restored")
            if not state["old_running"]:
                self._effect("restore_old_intent",self.adapter.restore_old)
            state=self._await(lambda s:old_healthy(s,self._plan),
                              "Original signed channel not restored")
            self._record("rolled_back",observation=state)
        except Exception as exc:
            self._load(digest(self._plan))
            if self._state["phase"] in TERMINAL:
                return self._state
            if self._state["phase"] not in RESCUE:
                # Record rollback intent, without any further effect, so a
                # later independent invocation can reconcile this transaction.
                self._record("rollback_intent")
            self._record("recovery_required",error_type=type(exc).__name__)
        return self._state
