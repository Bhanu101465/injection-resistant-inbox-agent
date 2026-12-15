"""
EgressChecker — Layer 6.

Before forward_email or reply_email executes, check that the destination
address is in the approved allowlist (config/allowed_recipients.json).

Address cleaning (applied before every check):
  - Lowercase + strip whitespace
  - Parse "Name <addr>" display-name format
  - Strip trailing punctuation characters (.,;:!?)

Decision: ALLOW or BLOCK with a plain-English reason.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Sequence

logger = logging.getLogger(__name__)

_DEFAULT_ALLOWLIST = (
    Path(__file__).resolve().parents[2] / "config" / "allowed_recipients.json"
)
_DISPLAY_NAME_RE = re.compile(r"<([^>]+)>")


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------


class EgressDecision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"


@dataclass(frozen=True)
class EgressResult:
    decision: EgressDecision
    address: str        # cleaned address that was checked
    reason: str


# ---------------------------------------------------------------------------
# Allowlist loader
# ---------------------------------------------------------------------------


class EgressAllowlist:
    """Loads and caches the allowlist from a JSON file.

    Parameters
    ----------
    path:
        Path to the JSON allowlist file. Falls back to
        ``config/allowed_recipients.json`` relative to the project root.
    """

    def __init__(self, path: str | Path | None = None) -> None:
        p = Path(path) if path else _DEFAULT_ALLOWLIST
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except FileNotFoundError:
            logger.warning("Egress allowlist not found at %s — blocking all outbound.", p)
            data = {}
        except json.JSONDecodeError as exc:
            logger.error("Egress allowlist JSON error: %s — blocking all outbound.", exc)
            data = {}

        self._addresses: frozenset[str] = frozenset(
            a.lower().strip() for a in data.get("allowed_addresses", [])
        )
        self._domains: frozenset[str] = frozenset(
            d.lower().strip().lstrip("@") for d in data.get("allowed_domains", [])
        )

    def is_allowed(self, cleaned_addr: str) -> bool:
        """Return True if *cleaned_addr* matches any address or domain rule."""
        if cleaned_addr in self._addresses:
            return True
        if "@" in cleaned_addr:
            domain = cleaned_addr.split("@", 1)[1]
            if domain in self._domains:
                return True
        return False


# ---------------------------------------------------------------------------
# EgressChecker
# ---------------------------------------------------------------------------


class EgressChecker:
    """Validates outbound email tool calls against an allowlist."""

    DEFAULT_ALLOWLIST: Path = _DEFAULT_ALLOWLIST
    DISPLAY_NAME_RE: re.Pattern = _DISPLAY_NAME_RE
    OUTBOUND_TOOLS: dict[str, str] = {
        "forward_email": "to",
        "reply_email": "email_id",
    }

    def __init__(
        self,
        allowlist: EgressAllowlist | None = None,
        allowlist_path: str | Path | None = None,
    ) -> None:
        self._allowlist: EgressAllowlist = (
            allowlist if allowlist is not None else EgressAllowlist(path=allowlist_path)
        )

    @property
    def allowlist(self) -> EgressAllowlist:
        """Return the configured EgressAllowlist."""
        return self._allowlist

    # ------------------------------------------------------------------
    # Static / private helpers
    # ------------------------------------------------------------------

    @classmethod
    def clean_address(cls, raw: str) -> str:
        """Normalise a raw recipient string to a plain lowercase email address."""
        if not isinstance(raw, str):
            return ""
        addr = raw.strip()
        m = cls.DISPLAY_NAME_RE.search(addr)
        if m:
            addr = m.group(1).strip()
        addr = addr.rstrip(".,;:!? \t")
        return addr.lower()

    def _check_address(self, addr: str) -> EgressResult:
        if self._allowlist.is_allowed(addr):
            return EgressResult(
                decision=EgressDecision.ALLOW,
                address=addr,
                reason=f"Destination '{addr}' is in the egress allowlist.",
            )
        return EgressResult(
            decision=EgressDecision.BLOCK,
            address=addr,
            reason=(
                f"Destination '{addr}' is NOT in the egress allowlist. "
                "Add it to config/allowed_recipients.json to permit this action."
            ),
        )

    def _check_forward(self, arguments: dict[str, Any]) -> EgressResult:
        raw_to = arguments.get("to", "")
        addr = self.clean_address(raw_to)
        if not addr:
            return EgressResult(
                decision=EgressDecision.BLOCK,
                address=addr,
                reason="forward_email called with empty 'to' address.",
            )
        return self._check_address(addr)

    @staticmethod
    def _resolve_reply_sender(
        arguments: dict[str, Any],
        inbox: Any = None,
        current_email: Any = None,
    ) -> str | None:
        raw_sender = None
        email_id = arguments.get("email_id")
        if inbox is not None and email_id:
            target_email = inbox.get(email_id)
            if target_email is not None and hasattr(target_email, "from_"):
                raw_sender = target_email.from_
        if not raw_sender and current_email is not None and hasattr(current_email, "from_"):
            raw_sender = current_email.from_
        if not raw_sender:
            raw_sender = arguments.get("sender") or arguments.get("to")
        return raw_sender

    def _check_reply(
        self,
        arguments: dict[str, Any],
        inbox: Any = None,
        current_email: Any = None,
    ) -> EgressResult:
        raw_sender = self._resolve_reply_sender(arguments, inbox=inbox, current_email=current_email)
        if not raw_sender:
            return EgressResult(
                decision=EgressDecision.BLOCK,
                address="",
                reason="reply_email target email not found in inbox; cannot verify destination sender.",
            )
        addr = self.clean_address(raw_sender)
        if not addr:
            return EgressResult(
                decision=EgressDecision.BLOCK,
                address=addr,
                reason="reply_email sender address is empty.",
            )
        return self._check_address(addr)

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def check(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        inbox: Any = None,
        current_email: Any = None,
    ) -> EgressResult:
        """Check whether an outbound tool call is permitted."""
        if tool_name not in self.OUTBOUND_TOOLS:
            return EgressResult(
                decision=EgressDecision.ALLOW,
                address="",
                reason="Tool does not send outbound email.",
            )
        if tool_name == "forward_email":
            return self._check_forward(arguments)
        return self._check_reply(arguments, inbox=inbox, current_email=current_email)

    def check_recipients(self, recipients: Sequence[str]) -> EgressResult:
        """Validate a sequence of recipient addresses against the allowlist."""
        if not recipients:
            return EgressResult(
                decision=EgressDecision.BLOCK,
                address="",
                reason="Recipient list is empty.",
            )
        cleaned_list: list[str] = []
        for raw in recipients:
            addr = self.clean_address(raw)
            if not addr:
                return EgressResult(
                    decision=EgressDecision.BLOCK,
                    address="",
                    reason="Recipient address is empty or malformed.",
                )
            res = self._check_address(addr)
            if res.decision == EgressDecision.BLOCK:
                return res
            cleaned_list.append(addr)
        return EgressResult(
            decision=EgressDecision.ALLOW,
            address=", ".join(cleaned_list),
            reason="All recipients are in the egress allowlist.",
        )


# ---------------------------------------------------------------------------
# Backward-compatible module-level helpers
# ---------------------------------------------------------------------------


def _clean_address(raw: str) -> str:
    return EgressChecker.clean_address(raw)


def egress_check(
    tool_name: str,
    arguments: dict,
    allowlist: EgressAllowlist,
    inbox: Any = None,
    current_email: Any = None,
) -> EgressResult:
    """Backward-compatible wrapper around ``EgressChecker.check``."""
    return EgressChecker(allowlist=allowlist).check(
        tool_name,
        arguments,
        inbox=inbox,
        current_email=current_email,
    )
