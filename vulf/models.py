"""
Core data models for VULNFORGE. Uses pydantic for validation + serialisation.
All fields mirror the mandatory finding schema described in the spec.
"""
from __future__ import annotations
import hashlib
import json
import time
import uuid
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field, field_validator, model_validator


class ScopeEntry(BaseModel):
    kind: str  # domain | cidr | url | regex
    pattern: str
    negated: bool = False  # True => treat as out_of_scope


class AuthRole(BaseModel):
    name: str
    cookie: str | None = None
    header_auth: str | None = None
    token: str | None = None
    extra_headers: dict[str, str] = {}


class ScopeAuth(BaseModel):
    anonymous: dict[str, Any] = {}
    roles: dict[str, AuthRole] = {}


class RateLimit(BaseModel):
    requests_per_second: float = 5.0
    burst: int = 20


class ScopeConfig(BaseModel):
    target: str = ""
    in_scope: list[ScopeEntry] = []
    out_of_scope: list[ScopeEntry] = []
    auth: AuthRole | None = None
    multi_roles: dict[str, AuthRole] = {}
    rate_limit: RateLimit = Field(default_factory=RateLimit)
    safe_mode: bool = True
    allowed_methods: list[str] = Field(default_factory=lambda: ["GET", "HEAD", "OPTIONS", "POST"])
    max_requests: int = 20_000

    @model_validator(mode="after")
    def merge_anon_and_multi(self) -> "ScopeConfig":
        self.multi_roles.setdefault("anonymous", AuthRole(name="anonymous"))
        if self.auth:
            self.multi_roles["user_a"] = self.auth
        return self

    @field_validator("in_scope", "out_of_scope", mode="before")
    @classmethod
    def coerce_list(cls, v):
        if isinstance(v, (str, ScopeEntry)):
            return [v]
        return v or []


class EvidenceRef(BaseModel):
    path: str  # relative to run_dir/evidence/
    label: str  # baseline | mutated | second_baseline | callback_received


class Finding(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    title: str
    class_name: str  # vuln_class enum string
    cwe: int
    severity: str  # Critical | High | Medium | Low | Info
    confidence: int = Field(ge=0, le=100)
    host: str
    endpoint: str
    method: str
    param: str | None = None
    roles: list[str] = []
    request: str
    response_snippet: str
    evidence_files: list[EvidenceRef] = []
    reproduction_cmd: str
    impact: str
    remediation: str
    skills_used: list[str] = []
    validator: str
    timestamp: float = Field(default_factory=time.time)

    def dedup_hash(self) -> str:
        raw = "|".join(sorted([self.host, self.endpoint, self.method, str(self.param), self.class_name, self.response_snippet[:80]]))
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_jsonl_line(self) -> str:
        return json.dumps(self.model_dump(), ensure_ascii=False, default=str)


class Candidate(BaseModel):
    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    title: str
    class_name: str
    cwe: int
    host: str
    endpoint: str
    method: str
    param: str | None = None
    roles: list[str] = []
    request: str
    response_snippet: str
    evidence_files: list[EvidenceRef] = []
    validator: str
    notes: str = ""
    confidence: int = 0
    timestamp: float = Field(default_factory=time.time)

    def dedup_hash(self) -> str:
        raw = "|".join(sorted([self.host, self.endpoint, self.method, str(self.param), self.class_name, self.response_snippet[:80]]))
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    def to_jsonl_line(self) -> str:
        return json.dumps(self.model_dump(), ensure_ascii=False, default=str)
