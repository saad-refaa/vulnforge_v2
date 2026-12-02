"""VULNFORGE — evidence-first vulnerability discovery engine."""
from __future__ import annotations
from ._version import __version__
from .engine import Engine
from .models import ScopeConfig, Finding, Candidate
from .scope_guard import check_scope, OutOfScopeError
from .report_writer import build_report
