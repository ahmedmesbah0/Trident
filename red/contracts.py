"""TRIDENT Red Team - the contracts.

Two shapes matter in this project:

  1. A STEP is what the model is allowed to ask for. One step at a time.
  2. A FINDING is what we report. Nothing becomes a finding without evidence.

Keep this file boring. If a shape changes, it changes here and nowhere else.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, asdict
from typing import Any, Optional


@dataclass
class Step:
    """One thing the model wants to do. The model produces this and nothing else."""

    tool: str
    args: dict[str, Any]
    reason: str = ""

    @staticmethod
    def from_model(raw: str) -> "Step":
        """Parse what the model returned. Raise ValueError if it is not a valid step."""
        # from_model(): parse + validate a step — بيحوّل رد الموديل لـ Step ويرفضه لو مش مظبوط
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("step must be a JSON object")
        tool = data.get("tool")
        args = data.get("args", {})
        if not isinstance(tool, str) or not tool:
            raise ValueError("step.tool must be a non-empty string")
        if not isinstance(args, dict):
            raise ValueError("step.args must be an object")
        return Step(tool=tool, args=args, reason=str(data.get("reason", "")))

    def to_dict(self) -> dict:
        # to_dict(): Step as a dict — بيحوّل الخطوة لديكشنري
        return asdict(self)


@dataclass
class Evidence:
    """What actually happened, captured before anybody claims anything.

    The sha256 covers the output, so a record cannot be quietly edited later.
    """

    ref: str                 # EV-001
    step_index: int
    tool: str
    args: dict[str, Any]
    started_at: str
    finished_at: str
    ok: bool
    exit_code: Optional[int]
    stdout: str
    stderr: str
    sha256: str

    def to_dict(self) -> dict:
        # to_dict(): Evidence as a dict — بيحوّل الدليل لديكشنري
        return asdict(self)


@dataclass
class Finding:
    """The only thing that leaves the red team."""

    id: str                  # F-001
    title: str
    severity: str            # low | medium | high | critical
    target: str
    evidence_ref: str        # EV-001 - a finding without this is an opinion
    owasp: str
    description: str
    remediation: str = ""

    def to_dict(self) -> dict:
        # to_dict(): Finding as a dict — بيحوّل الفايندنج لديكشنري
        return asdict(self)


SEVERITIES = ("low", "medium", "high", "critical")


def validate_finding(f: Finding) -> list:
    """Return the list of problems. An empty list means the finding is well formed."""
    # validate_finding(): check a finding — بيرجّع قايمة المشاكل، وفاضية يعني الفايندنج سليم
    problems = []
    if not f.id.startswith("F-"):
        problems.append("finding.id must look like F-001")
    if f.severity not in SEVERITIES:
        problems.append("severity must be one of %s" % (SEVERITIES,))
    if not f.evidence_ref.startswith("EV-"):
        problems.append("a finding must point at an evidence ref")
    if not f.title.strip():
        problems.append("title is empty")
    return problems
