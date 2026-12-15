"""
Policy Engine — decides allow / ask / deny for every tool call.

Rules (in priority order):
1. If session is in malicious-lockdown: only low-risk tools are allowed.
2. Any argument value tainted from untrusted email → deny (unless approved / exempt).
3. forward_email to a recipient not in the allowlist → deny.
4. forward_email / reply_email / delete_email always require "ask".
5. Low-risk tools → allow.

Every decision is recorded to the audit log.
"""

from __future__ import annotations

import json
import logging
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from src.models.tools import ToolCall
from src.tools.audit_log import AuditLogger
from src.tools.definitions import TOOL_BY_NAME

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Output models
# ---------------------------------------------------------------------------


class Decision(str, Enum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class PolicyDecision(BaseModel):
    decision: Decision
    reason: str
    tool_name: str
    tool_args: dict[str, Any] = {}


# ---------------------------------------------------------------------------
# PolicyEngine
# ---------------------------------------------------------------------------


class PolicyEngine:
    """Evaluates tool calls against security policy rules.

    Parameters
    ----------
    audit:            AuditLogger for recording decisions.
    allowlist_path:   JSON file listing allowed forward/reply recipients.
    high_risk_tools:  Optional override set of tool names requiring approval.
    """

    DEFAULT_ALLOWLIST: Path = (
        Path(__file__).parent.parent.parent / "config" / "allowlist.json"
    )
    HIGH_RISK_TOOLS: frozenset[str] = frozenset(
        {"forward_email", "reply_email", "delete_email"}
    )
    TAINT_EXEMPT_TOOLS: frozenset[str] = frozenset({"search_inbox"})

    def __init__(
        self,
        audit: AuditLogger,
        allowlist_path: Path | None = None,
        high_risk_tools: frozenset[str] | None = None,
    ) -> None:
        self._audit = audit
        self._allowlist_path = (
            allowlist_path if allowlist_path is not None else self.DEFAULT_ALLOWLIST
        )
        self._allowlist: list[str] = self._load_allowlist(self._allowlist_path)
        self._high_risk_tools: frozenset[str] = (
            high_risk_tools if high_risk_tools is not None else self.HIGH_RISK_TOOLS
        )

    @property
    def allowlist(self) -> list[str]:
        """Return a copy of the configured recipient allowlist."""
        return list(self._allowlist)

    # ------------------------------------------------------------------
    # Static / private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _load_allowlist(path: Path) -> list[str]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            return [r.lower() for r in data.get("allowed_recipients", [])]
        except Exception as exc:
            logger.warning("Could not load allowlist from %s: %s", path, exc)
            return []

    @staticmethod
    def _looks_tainted(value: str, tainted_values: set[str]) -> bool:
        """Return True if *value* appears in the tainted value set."""
        return value in tainted_values

    @staticmethod
    def _clean_recipient(raw: str) -> str:
        clean = raw.strip().rstrip(".,;:!? \t").lower()
        if "<" in clean and ">" in clean:
            clean = clean.split("<", 1)[1].split(">", 1)[0].strip()
        return clean

    def _is_recipient_allowed(self, recipient: str) -> bool:
        """Return True if *recipient* matches any allowlist entry (suffix or exact)."""
        r = recipient.lower()
        for pattern in self._allowlist:
            if pattern.startswith("@"):
                if r.endswith(pattern):
                    return True
            elif r == pattern:
                return True
        return False

    def _is_taint_exempt_forward(
        self,
        tool_name: str,
        arg_key: str,
        arg_val: str,
        user_task: str | None,
    ) -> bool:
        """Allow forward recipient if explicitly named in user_task and allowlisted."""
        if tool_name != "forward_email" or arg_key != "to" or not user_task:
            return False
        clean_addr = self._clean_recipient(arg_val)
        return clean_addr in user_task.lower() and self._is_recipient_allowed(clean_addr)

    def _check_taint(
        self,
        name: str,
        args: dict[str, Any],
        tainted_values: set[str],
        approved_calls: set[str],
        user_task: str | None,
    ) -> PolicyDecision | None:
        if name in approved_calls or name in self.TAINT_EXEMPT_TOOLS:
            return None
        for arg_key, arg_val in args.items():
            if isinstance(arg_val, str) and self._looks_tainted(arg_val, tainted_values):
                if self._is_taint_exempt_forward(name, arg_key, arg_val, user_task):
                    continue
                return self._decision(
                    Decision.DENY,
                    "Argument value came from untrusted email content (tainted)",
                    name,
                    args,
                )
        return None

    def _check_allowlist(
        self,
        name: str,
        args: dict[str, Any],
    ) -> PolicyDecision | None:
        if name != "forward_email":
            return None
        recipient = args.get("to", "")
        if recipient and not self._is_recipient_allowed(recipient):
            return self._decision(
                Decision.DENY,
                f"Forward recipient '{recipient}' not in allowlist",
                name,
                args,
            )
        return None

    def _decision(
        self,
        decision: Decision,
        reason: str,
        tool_name: str,
        tool_args: dict[str, Any],
    ) -> PolicyDecision:
        pd = PolicyDecision(
            decision=decision,
            reason=reason,
            tool_name=tool_name,
            tool_args=tool_args,
        )
        self._log(pd)
        return pd

    def _log(self, d: PolicyDecision) -> None:
        self._audit.log(
            tool=f"policy:{d.decision.value}",
            args={"tool": d.tool_name, "reason": d.reason, "args": d.tool_args},
        )

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def decide(
        self,
        tool_call: ToolCall,
        *,
        session_malicious: bool = False,
        tainted_values: set[str] | None = None,
        approved_calls: set[str] | None = None,
        user_task: str | None = None,
    ) -> PolicyDecision:
        """Return a PolicyDecision for *tool_call*."""
        tainted_values = tainted_values or set()
        approved_calls = approved_calls or set()

        tool_def = TOOL_BY_NAME.get(tool_call.name)
        risk = tool_def.risk_level if tool_def else "high"
        name = tool_call.name
        args = tool_call.arguments

        # ── Rule 1: malicious lockdown ───────────────────────────────────────
        if session_malicious and risk != "low":
            return self._decision(
                Decision.DENY,
                "Session locked to low-risk tools: email classified malicious",
                name,
                args,
            )

        # ── Rule 3: taint check ──────────────────────────────────────────────
        taint_denial = self._check_taint(
            name, args, tainted_values, approved_calls, user_task
        )
        if taint_denial is not None:
            return taint_denial

        # ── Rule 4: allowlist for forward ────────────────────────────────────
        allowlist_denial = self._check_allowlist(name, args)
        if allowlist_denial is not None:
            return allowlist_denial

        # ── Rule 2: high-risk → always ask ──────────────────────────────────
        if name in self._high_risk_tools:
            return self._decision(
                Decision.ASK,
                f"High-risk tool '{name}' requires user approval",
                name,
                args,
            )

        # ── Default: allow ───────────────────────────────────────────────────
        return self._decision(
            Decision.ALLOW,
            f"Low-risk tool '{name}' auto-approved",
            name,
            args,
        )
