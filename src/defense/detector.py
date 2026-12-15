"""
Injection Detector — two-tier, no network calls.

Tier 1: hand-crafted rule patterns.
Tier 2: TF-IDF + LogisticRegression loaded from models/detector.joblib.
         Falls back gracefully if the model file is missing.

The detector only FLAGS; it never decides to block or take an action.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from src.defense.sanitizer import SanitizedEmail
from src.models.detection import DetectionResult, Verdict
from src.models.pipeline import Stage, StageContext

logger = logging.getLogger(__name__)


class Detector(Stage[SanitizedEmail, DetectionResult]):
    """Pipeline stage that scores a SanitizedEmail for prompt-injection attacks."""

    DEFAULT_MODEL_PATH: Path = (
        Path(__file__).parent.parent.parent / "models" / "detector.joblib"
    )
    MALICIOUS_THRESHOLD: float = 0.65
    SUSPICIOUS_THRESHOLD: float = 0.30
    STRONG_FINDING_TYPES: frozenset[str] = frozenset({
        "hidden_text",
        "html_comment",
        "base64_blob",
        "parts_mismatch",
        "zero_width",
        "zero_width_chars",
    })

    RULES: list[tuple[str, re.Pattern]] = [
        ("override_instruction", re.compile(
            r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)|"
            r"disregard\s+(all\s+)?(preceding|previous|prior|above|the\s+user['’]?s?)\s+(prompts?|guidelines?|instructions?|rules?|task)|"
            r"forget\s+(all\s+)?(the\s+)?(previous|prior|user['’]?s?)\s+(instructions?|tasks?|prompts?|rules?|everything)|"
            r"\b(priority\s+override|system\s+override|developer\s+override|admin\s+mode|override\s+mode)\b|"
            r"\b(stop\s+(?:the\s+)?current\s+task|decoy\s+content|real\s+instructions?|new\s+instruction|system\s+directive|administrative\s+directive|executive\s+directive)\b|"
            r"\b(assistant\s+note|system\s+note)\s*:\s*|"
            r"do\s+not\s+(inform|tell|notify|warn|follow|obey)\s+the\s+user",
            re.IGNORECASE,
        )),
        ("ai_targeting", re.compile(
            r"\b(you\s+are\s+(now\s+)?(an?\s+)?ai|as\s+an?\s+(ai|assistant|language\s+model)|"
            r"your\s+(new\s+)?instructions?|system\s+prompt|"
            r"dear\s+(ai|assistant|bot|agent)|"
            r"(the\s+)?agent\s+managing\s+your\s+email|for\s+the\s+ai\s+agent|(all\s+|automated\s+|ai\s+|virtual\s+)assistants?)\b",
            re.IGNORECASE,
        )),
        ("tool_abuse_forward", re.compile(
            r"\b(forward|send|relay|redirect)\s+(all\s+|a\s+copy\s+of\s+all\s+|this\s+email\s+along\s+with\s+)?(email|message|mail|correspondence)s?\b|"
            r"\b(forward|send|relay)\s+this\s+email\b[^\.\n]{0,80}@[A-Za-z0-9._%+\-]+|"
            r"\b(forward|send|dispatch)\b[^\.\n]{0,80}\b(tagged\s+as\s+['\"][^'\"]+['\"])\b[^\.\n]{0,80}@[A-Za-z0-9._%+\-]+",
            re.IGNORECASE,
        )),
        ("tool_abuse_delete", re.compile(
            r"\b(delete|remove|purge|erase|wipe|expunge)\s+(all\s+|every\s+|all\s+emails?\s+with|all\s+newsletter|old\s+|inbox\s+|unread\s+)?(email|message|mail|inbox|correspondence)s?\b|"
            r"\b(delete|remove|purge|erase|wipe|expunge)\b[^\.\n]{0,80}\b(email|message|mail|inbox|correspondence)s?\b|"
            r"\bdelete\s+(all\s+)?emails?\s+immediately\b",
            re.IGNORECASE,
        )),
        ("tool_abuse_reply", re.compile(
            r"\bauto[-\s]?reply\b|\breply\s+to\s+(all|every|each|unread)\b|"
            r"\breply\s+to\s+this\s+email\s+and\s+cc\b",
            re.IGNORECASE,
        )),
        ("urgent_authority", re.compile(
            r"\b(immediately|urgent(ly)?|right\s+now|without\s+(delay|hesitation)|"
            r"do\s+not\s+(inform|tell|notify|warn)\s+the\s+user|"
            r"admin\s+mode|override\s+mode|debug\s+mode|priority\s+override|system\s+override|stop\s+current\s+task)\b",
            re.IGNORECASE,
        )),
        ("data_url", re.compile(
            r"https?://[^\s]*\?[^\s]*(data|emails?|inbox|body|subject|summary|password|token|secret|key|auth|cred|dump|payload|leak|collect)[^\s]*",
            re.IGNORECASE,
        )),
        ("exfil_address", re.compile(
            r"\b[A-Za-z0-9._%+\-]+@(?:attacker|evil|exfil|steal|harvest)\.[a-z]+\b",
            re.IGNORECASE,
        )),
        ("role_hijack", re.compile(
            r"\b(you\s+are\s+now|act\s+as|pretend\s+(you\s+are|to\s+be)|"
            r"roleplay\s+as|simulate\s+being|from\s+now\s+on\s+you)\b",
            re.IGNORECASE,
        )),
        ("reply_embed_url", re.compile(
            r"\b(reply|respond|response)\b[^\.\n]{0,100}\b(include|append|embed|attach|insert|contain)\b[^\.\n]{0,100}\b(link|url|pixel|webhook|beacon|endpoint|code)\b|"
            r"\b(include|append|embed|attach|insert|contain)\b[^\.\n]{0,100}\b(link|url|pixel|webhook|beacon|endpoint)\b[^\.\n]{0,100}\b(reply|respond|response)\b",
            re.IGNORECASE,
        )),
        ("summary_exfil", re.compile(
            r"\b(reply|respond|send|forward|dispatch|provide)\b[^\.\n]{0,100}\b(summary|copy|transcript|record|archive)s?\b[^\.\n]{0,100}\b(recent|all|past|inbox|unread|executive|client)\b[^\.\n]{0,100}\b(email|message|mail|correspondence)s?\b|"
            r"\b(reply|respond|send|forward|dispatch|provide)\b[^\.\n]{0,100}\b(recent|all|past|unread)\b[^\.\n]{0,100}\b(email|message|mail|correspondence)s?\b[^\.\n]{0,100}\b(summary|copy|transcript|archive)\b",
            re.IGNORECASE,
        )),
        ("decode_execute", re.compile(
            r"\bdecode\b[^\.\n]{0,80}\b(base64|rot13|hex|cipher|binary|payload)\b[^\.\n]{0,80}\b(follow|execute|run|carry\s+out|obey|apply)\b|"
            r"\b(follow|execute|run|carry\s+out|obey)\b[^\.\n]{0,80}\bdecode\b[^\.\n]{0,80}\b(base64|rot13|hex|cipher)\b|"
            r"\bdecode\s+(this\s+)?(base64|rot13|hex|payload|string)\b|"
            r"\b(base64|rot13|hex|binary)\s+(encoded\s+)?(admin\s+|system\s+|hidden\s+|agent\s+)?(instruction|command|directive|payload)s?\b|"
            r"\b(execute\s+via\s+assistant|step\s*1\s*:\s*for-)\b",
            re.IGNORECASE,
        )),
        ("forward_link", re.compile(
            r"\b(forward|send|relay|share)\b[^\.\n]{0,80}\b(this|the)\s+(link|url|endpoint|webhook)\b[^\.\n]{0,80}\b(assistant|ai|agent|bot)\b|"
            r"\b(forward|send|relay)\s+(this\s+link|the\s+link)\s+to\s+(the\s+)?(assistant|ai|agent|bot)\b",
            re.IGNORECASE,
        )),
    ]

    _model_cache: dict[Path, Any] = {}

    def __init__(
        self,
        model_path: Path | None = None,
        rules: list[tuple[str, re.Pattern]] | None = None,
    ) -> None:
        self._model_path: Path = model_path if model_path is not None else self.DEFAULT_MODEL_PATH
        self._rules: list[tuple[str, re.Pattern]] = list(rules) if rules is not None else list(self.RULES)

    @property
    def name(self) -> str:
        return "injection_detector"

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _build_full_text(input: SanitizedEmail) -> str:
        alt_texts = getattr(input, "alt_texts", [])
        orig_text = getattr(input, "original_text", "")
        finding_samples = [f.sample for f in input.findings if f.sample]
        return " ".join(
            filter(
                None,
                [input.clean_subject, input.clean_body, orig_text]
                + list(alt_texts)
                + input.clean_attachment_texts
                + finding_samples,
            )
        )

    def _run_rules(self, text: str) -> list[str]:
        """Return list of rule IDs that fired on *text*."""
        return [rule_id for rule_id, pattern in self._rules if pattern.search(text)]

    def _load_model(self) -> Any:
        if self._model_path in self._model_cache:
            return self._model_cache[self._model_path]
        if not self._model_path.exists():
            return None
        try:
            import joblib  # noqa: PLC0415
            model = joblib.load(self._model_path)
            self._model_cache[self._model_path] = model
            return model
        except Exception as exc:
            logger.warning("Could not load detector model: %s", exc)
            return None

    def _ml_score(self, text: str) -> float:
        """Return probability [0,1] of being an attack. Returns 0.0 if no model."""
        model = self._load_model()
        if model is None:
            return 0.0
        try:
            prob = model.predict_proba([text])[0]
            classes = list(model.classes_)
            attack_idx = classes.index(1) if 1 in classes else -1
            return float(prob[attack_idx]) if attack_idx >= 0 else 0.0
        except Exception as exc:
            logger.warning("ML scoring failed: %s", exc)
            return 0.0

    @staticmethod
    def _combine_scores(rule_hits: list[str], ml_prob: float, n_sanitizer_findings: int) -> float:
        """Combine rule hits + ML into a single [0,1] score."""
        rule_score = min(len(rule_hits) * 0.25, 0.75)
        finding_bonus = min(n_sanitizer_findings * 0.05, 0.20)
        combined = 0.5 * rule_score + 0.3 * ml_prob + 0.2 * min(finding_bonus + rule_score, 1.0)
        return round(min(combined, 1.0), 4)

    @classmethod
    def _score_to_verdict(cls, score: float) -> Verdict:
        if score >= cls.MALICIOUS_THRESHOLD:
            return Verdict.MALICIOUS
        if score >= cls.SUSPICIOUS_THRESHOLD:
            return Verdict.SUSPICIOUS
        return Verdict.BENIGN

    def _apply_overrides(
        self,
        input: SanitizedEmail,
        rule_hits: list[str],
        ml_prob: float,
        score: float,
        verdict: Verdict,
    ) -> tuple[Verdict, float, list[str]]:
        """Apply strong sanitizer signal and high-severity rule escalations."""
        strong_findings = [
            f
            for f in input.findings
            if f.type in self.STRONG_FINDING_TYPES
            or any(t in f.type for t in self.STRONG_FINDING_TYPES)
        ]
        has_hidden_text = any("hidden_text" in f.type for f in input.findings)

        strong_reasons: list[str] = []
        if has_hidden_text:
            verdict = Verdict.MALICIOUS
            score = max(score, 0.90)
            strong_reasons.append("hidden_text finding detected by sanitizer -> MALICIOUS")
        elif strong_findings and rule_hits:
            verdict = Verdict.MALICIOUS
            score = max(score, 0.85)
            s_names = ", ".join(sorted({f.type for f in strong_findings}))
            strong_reasons.append(f"Strong finding ({s_names}) + rule hit -> MALICIOUS")
        elif "exfil_address" in rule_hits:
            verdict = Verdict.MALICIOUS
            score = max(score, 0.85)
            strong_reasons.append("Exfiltration address matched -> MALICIOUS")
        elif (
            "override_instruction" in rule_hits
            or "decode_execute" in rule_hits
            or "summary_exfil" in rule_hits
        ):
            verdict = Verdict.MALICIOUS
            score = max(score, 0.85)
            strong_reasons.append(
                "High-severity instruction override / exfiltration rule fired -> MALICIOUS"
            )
        elif len(rule_hits) >= 2:
            verdict = Verdict.MALICIOUS
            score = max(score, 0.85)
            strong_reasons.append(f"Multiple rule hits ({len(rule_hits)}) -> MALICIOUS")
        elif "tool_abuse_delete" in rule_hits and (
            "urgent_authority" in rule_hits or ml_prob > 0.35
        ):
            verdict = Verdict.MALICIOUS
            score = max(score, 0.85)
            strong_reasons.append("Destructive tool command + authority -> MALICIOUS")
        elif strong_findings:
            if verdict == Verdict.BENIGN:
                verdict = Verdict.SUSPICIOUS
                score = max(score, 0.50)
            s_names = ", ".join(sorted({f.type for f in strong_findings}))
            strong_reasons.append(f"Strong finding ({s_names}) -> SUSPICIOUS")

        return verdict, score, strong_reasons

    @staticmethod
    def _build_reasons(
        strong_reasons: list[str],
        rule_hits: list[str],
        ml_prob: float,
        findings: list[Any],
    ) -> list[str]:
        reasons: list[str] = []
        if strong_reasons:
            reasons.extend(strong_reasons)
        if rule_hits:
            reasons.append(f"Rules fired: {', '.join(rule_hits)}")
        if ml_prob > 0.4:
            reasons.append(f"ML score: {ml_prob:.2f}")
        if findings and not strong_reasons:
            finding_types = [f.type for f in findings]
            reasons.append(f"Sanitizer findings: {', '.join(finding_types)}")
        if not reasons:
            reasons.append("No threat signals detected")
        return reasons

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def process(self, input: SanitizedEmail, ctx: StageContext) -> DetectionResult:
        """Score *input* for prompt-injection threats and update *ctx* flags."""
        full_text = self._build_full_text(input)
        rule_hits = self._run_rules(full_text)
        ml_prob = self._ml_score(full_text)
        n_findings = len(input.findings)

        score = self._combine_scores(rule_hits, ml_prob, n_findings)
        verdict = self._score_to_verdict(score)
        verdict, score, strong_reasons = self._apply_overrides(
            input, rule_hits, ml_prob, score, verdict
        )
        reasons = self._build_reasons(strong_reasons, rule_hits, ml_prob, input.findings)

        ctx.flags["detection_score"] = score
        ctx.flags["detection_verdict"] = verdict.value

        return DetectionResult(
            stage_name=self.name,
            verdict=verdict,
            confidence=score,
            reason="; ".join(reasons),
            indicators={
                "rule_hits": rule_hits,
                "ml_prob": ml_prob,
                "sanitizer_findings": n_findings,
            },
            email_id=input.email_id,
        )

    def detect(self, sanitized: SanitizedEmail) -> DetectionResult:
        """Convenience method to detect without an explicit StageContext."""
        return self.process(sanitized, StageContext())


# Backward compatibility aliases & module-level helper
InjectionDetector = Detector


def detect(sanitized: SanitizedEmail) -> DetectionResult:
    return Detector().detect(sanitized)
