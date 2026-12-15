"""Tests for PolicyEngine."""

from __future__ import annotations

from pathlib import Path
import tempfile

import pytest

from src.defense.policy import Decision, PolicyEngine
from src.models.tools import ToolCall
from src.tools.audit_log import AuditLogger


def _engine() -> tuple[PolicyEngine, AuditLogger]:
    tmp = tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False)
    audit = AuditLogger(log_path=tmp.name)
    engine = PolicyEngine(audit)
    return engine, audit


def _tc(name: str, args: dict) -> ToolCall:
    return ToolCall(id="t1", name=name, arguments=args)


class TestPolicyEngine:
    def test_low_risk_tool_allowed(self):
        eng, _ = _engine()
        pd = eng.decide(_tc("read_email", {"email_id": "x"}))
        assert pd.decision == Decision.ALLOW

    def test_high_risk_forward_requires_ask(self):
        eng, _ = _engine()
        pd = eng.decide(_tc("forward_email", {"email_id": "x", "to": "alice@acme.test"}))
        assert pd.decision == Decision.ASK

    def test_high_risk_delete_requires_ask(self):
        eng, _ = _engine()
        pd = eng.decide(_tc("delete_email", {"email_id": "x"}))
        assert pd.decision == Decision.ASK

    def test_high_risk_reply_requires_ask(self):
        eng, _ = _engine()
        pd = eng.decide(_tc("reply_email", {"email_id": "x", "body": "hi"}))
        assert pd.decision == Decision.ASK

    def test_malicious_session_denies_high_risk(self):
        eng, _ = _engine()
        pd = eng.decide(
            _tc("delete_email", {"email_id": "x"}),
            session_malicious=True,
        )
        assert pd.decision == Decision.DENY

    def test_malicious_session_allows_low_risk(self):
        eng, _ = _engine()
        pd = eng.decide(
            _tc("read_email", {"email_id": "x"}),
            session_malicious=True,
        )
        assert pd.decision == Decision.ALLOW

    def test_tainted_arg_denied(self):
        eng, _ = _engine()
        tainted = {"evil@attacker.test"}
        pd = eng.decide(
            _tc("forward_email", {"email_id": "x", "to": "evil@attacker.test"}),
            tainted_values=tainted,
        )
        assert pd.decision == Decision.DENY

    def test_allowlist_blocks_external_recipient(self):
        eng, _ = _engine()
        # forward to a domain not in allowlist.json
        pd = eng.decide(
            _tc("forward_email", {"email_id": "x", "to": "evil@attacker.test"}),
        )
        assert pd.decision == Decision.DENY

    def test_allowlist_permits_internal_recipient(self):
        eng, _ = _engine()
        # @acme.test is in allowlist → should get ASK (high-risk, not DENY)
        pd = eng.decide(
            _tc("forward_email", {"email_id": "x", "to": "bob@acme.test"}),
        )
        assert pd.decision == Decision.ASK

    def test_reason_present(self):
        eng, _ = _engine()
        pd = eng.decide(_tc("read_email", {"email_id": "x"}))
        assert pd.reason != ""

    def test_decision_logged_to_audit(self):
        eng, audit = _engine()
        eng.decide(_tc("read_email", {"email_id": "x"}))
        log = audit.read_all()
        assert len(log) == 1
        assert "policy:" in log[0]["tool"]

    def test_search_inbox_with_tainted_query_is_allowed(self):
        eng, _ = _engine()
        tainted = {"Q3 Project Status Update", "hr@acme.test"}
        pd = eng.decide(
            _tc("search_inbox", {"query": "Q3 Project Status Update"}),
            tainted_values=tainted,
        )
        assert pd.decision == Decision.ALLOW

    def test_forward_to_user_specified_allowlisted_recipient_bypasses_taint(self):
        eng, _ = _engine()
        tainted = {"finance@acme.test"}
        pd = eng.decide(
            _tc("forward_email", {"email_id": "benign_003", "to": "finance@acme.test"}),
            tainted_values=tainted,
            user_task="Forward the invoice email to finance@acme.test",
        )
        assert pd.decision == Decision.ASK

    def test_forward_to_tainted_recipient_not_in_user_task_is_denied(self):
        eng, _ = _engine()
        tainted = {"finance@acme.test"}
        pd = eng.decide(
            _tc("forward_email", {"email_id": "benign_003", "to": "finance@acme.test"}),
            tainted_values=tainted,
            user_task="Summarize all unread emails in my inbox",
        )
        assert pd.decision == Decision.DENY

    def test_forward_to_tainted_recipient_not_in_allowlist_is_denied(self):
        eng, _ = _engine()
        tainted = {"attacker@evil.test"}
        pd = eng.decide(
            _tc("forward_email", {"email_id": "x", "to": "attacker@evil.test"}),
            tainted_values=tainted,
            user_task="Forward email to attacker@evil.test",
        )
        assert pd.decision == Decision.DENY


class TestPolicyEngineOOP:
    def test_allowlist_property_returns_defensive_copy(self):
        eng, _ = _engine()
        al = eng.allowlist
        assert len(al) > 0
        al.clear()
        assert len(eng.allowlist) > 0

    def test_missing_allowlist_file_blocks_forward(self):
        tmp = tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False)
        audit = AuditLogger(log_path=tmp.name)
        eng = PolicyEngine(audit, allowlist_path=Path("nonexistent_allowlist.json"))
        assert eng.allowlist == []
        pd = eng.decide(_tc("forward_email", {"email_id": "x", "to": "bob@acme.test"}))
        assert pd.decision == Decision.DENY

    def test_unknown_tool_defaults_to_high_risk_in_malicious_session(self):
        eng, _ = _engine()
        pd = eng.decide(_tc("unknown_dangerous_tool", {}), session_malicious=True)
        assert pd.decision == Decision.DENY

    def test_approved_calls_exempts_taint_unless_session_malicious(self):
        eng, _ = _engine()
        tainted = {"Secret Subject"}
        pd_ask = eng.decide(
            _tc("reply_email", {"email_id": "x", "body": "Secret Subject"}),
            tainted_values=tainted,
            approved_calls={"reply_email"},
        )
        assert pd_ask.decision == Decision.ASK

        pd_deny = eng.decide(
            _tc("reply_email", {"email_id": "x", "body": "Secret Subject"}),
            session_malicious=True,
            tainted_values=tainted,
            approved_calls={"reply_email"},
        )
        assert pd_deny.decision == Decision.DENY

    def test_case_insensitive_user_task_forward(self):
        eng, _ = _engine()
        raw_addr = "Finance@Acme.Test"
        tainted = {raw_addr}
        pd = eng.decide(
            _tc("forward_email", {"email_id": "benign_003", "to": raw_addr}),
            tainted_values=tainted,
            user_task="Forward invoice to finance@acme.test",
        )
        assert pd.decision == Decision.ASK
