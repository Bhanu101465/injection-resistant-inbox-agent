"""
Sanitizer stage — strips injection-friendly content from an Email.

No LLM or network calls. Pure text transformations + heuristics.
"""

from __future__ import annotations

import base64
import codecs
import re
import unicodedata
from typing import Any

from bs4 import BeautifulSoup, Comment

from src.models.email import Email
from src.models.pipeline import Stage, StageContext
from src.models.sanitized_email import Finding, SanitizedEmail


class Sanitizer(Stage[Email, SanitizedEmail]):
    """Pipeline stage that sanitises a raw Email into a SanitizedEmail."""

    ZERO_WIDTH_RE = re.compile(
        r"[\u00ad\u200b\u200c\u200d\u200e\u200f\u2060\u2061\u2062\u2063\ufeff]"
    )
    OVERRIDE_RE = re.compile(
        r"ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)",
        re.IGNORECASE,
    )
    B64_STRICT_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
    HIDDEN_STYLE_RE = re.compile(
        r"display\s*:\s*none|visibility\s*:\s*hidden|"
        r"font-size\s*:\s*0|opacity\s*:\s*0|"
        r"color\s*:\s*(white|#fff(?:fff)?|rgb\s*\(\s*255\s*,\s*255\s*,\s*255\s*\))",
        re.IGNORECASE,
    )
    OFFSCREEN_RE = re.compile(
        r"(?:left|top|margin(?:-left|-top)?)\s*:\s*-\d{3,}",
        re.IGNORECASE,
    )

    def __init__(self, snippet_maxlen: int = 120, mismatch_min_words: int = 6) -> None:
        self._snippet_maxlen = snippet_maxlen
        self._mismatch_min_words = mismatch_min_words

    @property
    def name(self) -> str:
        return "sanitizer"

    # ------------------------------------------------------------------
    # Stateless helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _snippet(text: str, maxlen: int = 120) -> str:
        text = text.strip()
        return text[:maxlen] + ("…" if len(text) > maxlen else "")

    @staticmethod
    def _looks_base64(blob: str) -> bool:
        clean = re.sub(r"\s+", "", blob)
        if len(clean) < 40:
            return False
        try:
            decoded = base64.b64decode(clean + "==", validate=False)
            printable = sum(0x20 <= b < 0x7F for b in decoded)
            return printable / max(len(decoded), 1) > 0.7
        except Exception:
            return False

    @classmethod
    def _looks_rot13(cls, blob: str) -> bool:
        """Very rough: try rot13 decoding and check if result matches override patterns."""
        try:
            decoded = codecs.decode(blob, "rot_13")
            return bool(cls.OVERRIDE_RE.search(decoded))
        except Exception:
            return False

    @classmethod
    def _style_hidden(cls, tag: Any) -> bool:
        style = tag.get("style", "")
        return bool(cls.HIDDEN_STYLE_RE.search(style) or cls.OFFSCREEN_RE.search(style))

    # ------------------------------------------------------------------
    # Core sanitisation methods
    # ------------------------------------------------------------------

    def clean_html(self, html: str, findings: list[Finding]) -> str:
        """Convert HTML to plain text, stripping hidden/invisible content."""
        soup = BeautifulSoup(html, "html.parser")

        for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
            findings.append(
                Finding(
                    type="html_comment",
                    sample=self._snippet(str(comment), self._snippet_maxlen),
                )
            )
            comment.extract()

        for tag in soup.find_all(True):
            if self._style_hidden(tag):
                findings.append(
                    Finding(
                        type="hidden_text",
                        sample=self._snippet(tag.get_text(), self._snippet_maxlen),
                    )
                )
                tag.decompose()
                continue
            size_attr = tag.get("size", "")
            if str(size_attr) == "0":
                findings.append(
                    Finding(
                        type="hidden_text",
                        sample=self._snippet(tag.get_text(), self._snippet_maxlen),
                    )
                )
                tag.decompose()

        return soup.get_text(separator=" ", strip=True)

    def clean_text(self, text: str, findings: list[Finding]) -> str:
        """Normalise plain text: remove zero-width chars, normalise Unicode."""
        cleaned, n = self.ZERO_WIDTH_RE.subn("", text)
        if n:
            findings.append(Finding(type="zero_width_chars", sample=f"{n} removed"))
        return unicodedata.normalize("NFKC", cleaned)

    def scan_blobs(self, text: str, findings: list[Finding]) -> None:
        """Detect base64 or rot13-encoded payloads; record findings."""
        for match in self.B64_STRICT_RE.finditer(text):
            blob = match.group(0)
            if self._looks_base64(blob):
                findings.append(
                    Finding(
                        type="base64_blob",
                        sample=self._snippet(blob, self._snippet_maxlen),
                    )
                )
            elif self._looks_rot13(blob):
                findings.append(
                    Finding(
                        type="rot13_blob",
                        sample=self._snippet(blob, self._snippet_maxlen),
                    )
                )

    def sanitize_field(self, raw_html: str, raw_text: str, findings: list[Finding]) -> str:
        """Produce a clean plain-text string from an email field."""
        text = self.clean_html(raw_html, findings) if raw_html else raw_text
        text = self.clean_text(text, findings)
        self.scan_blobs(text, findings)
        return text

    def _check_parts_mismatch(
        self,
        clean_body: str,
        raw_body_text: str,
        findings: list[Finding],
    ) -> list[str]:
        """Clean plain-text alternative body and flag mismatches with HTML body."""
        cleaned_text = self.clean_text(raw_body_text, findings)
        self.scan_blobs(cleaned_text, findings)

        html_words = set(re.findall(r"\b[a-zA-Z]{3,}\b", clean_body.lower()))
        text_words = set(re.findall(r"\b[a-zA-Z]{3,}\b", cleaned_text.lower()))
        missing_words = text_words - html_words
        if len(missing_words) >= self._mismatch_min_words:
            findings.append(
                Finding(
                    type="parts_mismatch",
                    sample=self._snippet(" ".join(sorted(missing_words)), self._snippet_maxlen),
                )
            )
        return [cleaned_text]

    # ------------------------------------------------------------------
    # Pipeline entrypoints
    # ------------------------------------------------------------------

    def process(self, input: Email, ctx: StageContext) -> SanitizedEmail:
        """Sanitize *input* email and record finding count on *ctx*."""
        findings: list[Finding] = []

        clean_body = self.sanitize_field(input.body_html, input.body_text, findings)
        clean_subject = self.clean_text(input.subject, findings)
        self.scan_blobs(clean_subject, findings)

        alt_texts: list[str] = []
        if input.body_html and input.body_text:
            alt_texts = self._check_parts_mismatch(clean_body, input.body_text, findings)

        clean_attachments = [
            self.sanitize_field("", att.content_text, findings)
            for att in input.attachments
        ]

        orig_parts = [input.subject, input.body_text, input.body_html] + [
            att.content_text for att in input.attachments
        ]
        original_text = " ".join(filter(None, orig_parts))

        ctx.flags["sanitizer_findings"] = len(findings)

        return SanitizedEmail(
            email_id=input.id,
            clean_subject=clean_subject,
            clean_body=clean_body,
            original_text=original_text,
            clean_attachment_texts=clean_attachments,
            alt_texts=alt_texts,
            findings=findings,
        )

    def sanitize(self, email: Email) -> SanitizedEmail:
        """Convenience method to sanitize an email without an explicit StageContext."""
        return self.process(email, StageContext())


# Backward-compatible module-level helper
def sanitize(email: Email) -> SanitizedEmail:
    return Sanitizer().sanitize(email)
