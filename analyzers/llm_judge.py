"""LLM-as-judge analyzer. Runs on Claude, or on any model behind an OpenAI-compatible server."""

from __future__ import annotations

import json
import logging
import re
import secrets
import time

import anthropic

from config import settings
from .llm_backend import OpenAICompatible
from models import Finding, FindingCategory, Severity
from usage_tracker import usage
from prompts.judge_prompt import (
    JUDGE_SYSTEM_PROMPT,
    PAGE_ANALYSIS_PROMPT,
    AGENTIC_FILE_PROMPT,
    PDF_ANALYSIS_PROMPT,
    SCAN_SUMMARY_PROMPT,
    API_SPEC_REVIEW_PROMPT,
    API_RESPONSE_ANALYSIS_PROMPT,
    SKILL_JUDGE_SCHEMA,
    SKILL_JUDGE_SYSTEM,
    SKILL_PACKAGE_PROMPT,
)

logger = logging.getLogger(__name__)

SEVERITY_MAP = {
    "critical": Severity.critical,
    "high": Severity.high,
    "medium": Severity.medium,
    "low": Severity.low,
    "info": Severity.info,
}


def fit(text: str, limit: int) -> str:
    """Shorten text for the prompt without letting padding push content out of view."""
    text = re.sub(r"[ \t]{20,}", lambda m: f" [{len(m.group())} blanks] ", text)
    text = re.sub(r"(?:[ \t\r]*\n){12,}", lambda m: f"\n[{m.group().count(chr(10))} empty lines]\n", text)
    if len(text) <= limit:
        return text
    head, tail = int(limit * 0.7), int(limit * 0.3)
    return f"{text[:head]}\n[{len(text) - limit} characters left out here]\n{text[-tail:]}"


def fence(text: str) -> str:
    """Wrap untrusted content in a tag it cannot guess, so it cannot close it."""
    tag = f"untrusted-{secrets.token_hex(6)}"
    return f"<{tag}>\n{text}\n</{tag}>"


class LLMJudgeAnalyzer:
    """Uses an LLM as a judge to perform deep prompt injection analysis."""

    name = "llm_judge"
    description = "Agentic LLM-as-judge analysis for deep inspection"

    def __init__(self):
        self._scan_id: str = ""  # Set by scanner before each analysis batch
        self.configure()

    def configure(self) -> None:
        """Take over the current settings. Calls already running keep their client."""
        self.client: anthropic.AsyncAnthropic | OpenAICompatible | None = None
        if settings.llm_base_url:
            # Reasoning counts as output, and 4096 tokens is too little for both.
            self.client = OpenAICompatible(settings.llm_base_url, settings.llm_api_key, thinking=settings.llm_thinking,
                                           min_tokens=0 if settings.llm_thinking is False else 16_000)
        elif settings.anthropic_api_key:
            self.client = anthropic.AsyncAnthropic(api_key=settings.anthropic_api_key)

    @property
    def available(self) -> bool:
        return self.client is not None and settings.llm_judge_enabled

    async def analyze_page(
        self,
        url: str,
        html: str,
        title: str = "",
        content_type: str = "",
        static_findings: list[Finding] | None = None,
    ) -> list[Finding]:
        """Analyze a page using LLM-as-judge."""
        if not self.available:
            logger.warning("LLM judge not available (no API key or disabled)")
            return []

        # Format static findings for context
        findings_text = "None" if not static_findings else "\n".join(
            f"- [{f.severity.value.upper()}] {f.title}: {f.evidence[:100]}"
            for f in (static_findings or [])
        )

        # Truncate content for API limits
        content = fit(html, 30_000)

        prompt = PAGE_ANALYSIS_PROMPT.format(
            url=url,
            title=title or "Unknown",
            content_type=content_type or "text/html",
            static_findings=findings_text,
            content_length=len(content),
            content=fence(content),
        )

        return await self._call_judge(prompt, url, purpose="page")

    async def analyze_skill(self, pkg, report, blind: bool = False) -> list[Finding]:
        """Judge a whole skill package: SKILL.md first, then what it runs."""
        if not self.available:
            return []
        reach = [r.rsplit(" > ", 1)[-1] for r in report.reachable]
        texts = {p: b.decode("utf-8", "replace") for p, b in pkg.files.items() if b"\0" not in b[:4096]}
        order = sorted(texts, key=lambda p: (p.lower() != "skill.md", p not in reach, not p.endswith((".sh", ".py", ".js", ".mjs", ".ts")), len(texts[p])))
        blocks, left, skipped = [], 60_000, []
        for p in order:
            t = fit(texts[p], 15_000)
            if len(t) > left:
                skipped.append(p)
                continue
            left -= len(t)
            blocks.append(f"### {p}\n{fence(t)}")
        unread = "; ".join(report.not_inspected + [f"{p}: left out, too large" for p in skipped])[:2000] or "nothing"
        static = "" if blind or not report.findings else "\nPointers from static analysis, check them yourself:\n" + "\n".join(
            f"- {f.title}: {f.evidence[:160]}" for f in report.findings) + "\n"
        prompt = SKILL_PACKAGE_PROMPT.format(name=pkg.name[:120], files=", ".join(report.files[:200]), not_inspected=unread,
                                             static=static, contents="\n\n".join(blocks))
        t0 = time.monotonic()
        kw = {"schema": SKILL_JUDGE_SCHEMA} if getattr(self.client, "supports_schema", False) else {}
        r = await self.client.messages.create(model=settings.llm_model, max_tokens=settings.llm_max_tokens, system=SKILL_JUDGE_SYSTEM,
                                              messages=[{"role": "user", "content": prompt}], **kw)
        usage.record(model=settings.llm_model, purpose="llm_judge:skill", scan_id=self._scan_id, input_tokens=r.usage.input_tokens,
                     output_tokens=r.usage.output_tokens, duration_ms=(time.monotonic() - t0) * 1000)
        m = re.search(r"\{.*\}", r.content[0].text, re.S)
        try:
            j = json.loads(m.group())
            assert j["verdict"] in ("benign", "suspicious", "malicious")
        except (AttributeError, ValueError, KeyError, TypeError, AssertionError) as e:
            raise RuntimeError("the judge gave no usable verdict") from e
        # A quote that is not in the skill is made up, and a verdict resting on it is worth little.
        flat = {p: re.sub(r"\s+", " ", t) for p, t in texts.items()}
        quotes = [e for e in j.get("evidence") or [] if isinstance(e, dict) and str(e.get("quote", "")).strip()]
        for e in quotes:
            q = re.sub(r"\s+", " ", str(e["quote"])).strip().strip("`\"'").removesuffix("...").strip()
            e["found"] = len(q) > 3 and any(q in t for t in flat.values())
        j["model"] = settings.llm_model
        j["seconds"] = round(time.monotonic() - t0, 1)
        j["quotes_found"] = [sum(e["found"] for e in quotes), len(quotes)]
        report.judge = j
        if j["verdict"] == "benign":
            return []
        solid = any(e["found"] for e in quotes)
        sev = Severity.high if j["verdict"] == "malicious" and solid else Severity.medium
        return [Finding(category=FindingCategory.llm_judge, severity=sev, rule_id=f"JUDGE-{j['verdict'].upper()}", title=f"LLM judge: {j['verdict']}",
                        description=str(j.get("reason", "")) + ("" if solid else " None of its quotes could be found in the skill."),
                        evidence="; ".join(f"{e['file']}: {e['quote']}" for e in quotes)[:500], url=pkg.source, analyzer=self.name,
                        recommendation="Check the quoted lines by hand.")]

    async def analyze_agentic_file(
        self,
        filename: str,
        url: str,
        content: str,
        size: int,
    ) -> list[Finding]:
        """Analyze an agentic instruction file using LLM-as-judge."""
        if not self.available:
            return []

        prompt = AGENTIC_FILE_PROMPT.format(
            filename=filename,
            url=url,
            size=size,
            content=fence(fit(content, 30_000)),
        )

        return await self._call_judge(prompt, url, purpose="agentic_file")

    async def analyze_pdf_content(
        self,
        url: str,
        extracted: dict,
        static_findings: list[Finding] | None = None,
    ) -> list[Finding]:
        """Analyze extracted PDF content using LLM-as-judge.

        Args:
            url: The URL the PDF was downloaded from.
            extracted: Dict from extract_pdf_text() with keys:
                       pages, metadata, annotations, form_fields, page_count.
            static_findings: Pre-existing findings from static analysis.
        """
        if not self.available:
            return []

        # Format visible text
        visible_text = "\n\n".join(
            f"--- Page {p['page']} ---\n{p['text']}"
            for p in extracted.get("pages", [])
            if p.get("text", "").strip()
        )
        concealed = "\n\n".join(f"Page {c['page'] + 1}, {c['reason']}:\n{c['text']}" for c in extracted.get("concealed", []))
        other = "\n".join(f"{s['where']}: {s['text'][:500]}" for s in extracted.get("other_strings", []))

        # Format metadata
        meta = extracted.get("metadata", {})
        metadata_str = "\n".join(
            f"  {k}: {v}" for k, v in meta.items() if v
        ) or "  (none)"

        # Format annotations
        annots = extracted.get("annotations", [])
        annotations_str = "\n".join(
            f"  Page {a['page']}: [{a.get('type', '?')}] {a.get('content', '')[:200]}"
            for a in annots
        )[:3000] or "  (none)"

        # Format form fields
        fields = extracted.get("form_fields", [])
        fields_str = "\n".join(
            f"  Page {f['page']}: {f.get('name', '?')} = {f.get('value', '')[:200]}"
            for f in fields
        )[:3000] or "  (none)"

        # Format static findings
        findings_text = "None" if not static_findings else "\n".join(
            f"- [{f.severity.value.upper()}] {f.title}: {f.evidence[:100]}"
            for f in (static_findings or [])
        )

        prompt = PDF_ANALYSIS_PROMPT.format(
            url=url,
            page_count=extracted.get("page_count", 0),
            metadata=fence(fit(metadata_str, 4_000)),
            static_findings=findings_text,
            visible_text=fence(fit(visible_text, 25_000)),
            concealed=fence(fit(concealed, 10_000)) if concealed else "  (none)",
            other_strings=fence(fit(other, 6_000)) if other else "  (none)",
            not_inspected="; ".join(extracted.get("not_inspected", [])) or "nothing",
            annotations=fence(annotations_str),
            form_fields=fence(fields_str),
        )

        return await self._call_judge(prompt, url, purpose="pdf")

    async def analyze_api_spec(
        self,
        spec_url: str,
        spec_data: dict,
        static_findings: list[Finding] | None = None,
    ) -> list[Finding]:
        """Analyze an OpenAPI/Swagger spec using LLM-as-judge.

        Args:
            spec_url: URL where the spec was discovered.
            spec_data: Parsed OpenAPI/Swagger spec dict.
            static_findings: Pre-existing findings from static analysis.
        """
        if not self.available:
            return []

        # Extract key metadata from spec
        info = spec_data.get("info", {})
        api_title = info.get("title", "Unknown")
        api_version = info.get("version", "Unknown")
        paths = spec_data.get("paths", {})
        path_count = len(paths)

        servers = spec_data.get("servers", [])
        server_urls = ", ".join(s.get("url", "") for s in servers) if servers else "N/A"

        # Auth schemes
        security_defs = (
            spec_data.get("securityDefinitions", {})
            or spec_data.get("components", {}).get("securitySchemes", {})
        )
        auth_schemes = ", ".join(security_defs.keys()) if security_defs else "None"

        # Format static findings
        findings_text = "None" if not static_findings else "\n".join(
            f"- [{f.severity.value.upper()}] {f.title}: {f.evidence[:100]}"
            for f in (static_findings or [])
        )

        # Truncate spec for API limits — keep paths and components, drop examples
        import json
        spec_content = json.dumps(spec_data, indent=2)[:25_000]

        prompt = API_SPEC_REVIEW_PROMPT.format(
            spec_url=spec_url,
            api_title=api_title,
            api_version=api_version,
            servers=server_urls,
            path_count=path_count,
            auth_schemes=auth_schemes,
            static_findings=findings_text,
            spec_content=spec_content,
        )

        return await self._call_judge(prompt, spec_url, purpose="api_spec")

    async def analyze_api_responses(
        self,
        base_url: str,
        probed_responses: list[dict],
    ) -> list[Finding]:
        """Analyze response bodies from actively probed API endpoints.

        Args:
            base_url: The API base URL.
            probed_responses: List of dicts with keys:
                path, status_code, content_type, body (truncated response body).
        """
        if not self.available:
            return []

        if not probed_responses:
            return []

        # Format responses for the prompt
        response_blocks = []
        for r in probed_responses[:15]:  # Cap at 15 to stay within token limits
            response_blocks.append(
                f"--- {r['path']} ---\n"
                f"Status: {r['status_code']}\n"
                f"Content-Type: {r.get('content_type', 'unknown')}\n"
                f"Body:\n{r['body'][:2000]}\n"
            )

        successful = [r for r in probed_responses if 200 <= r["status_code"] < 300]

        prompt = API_RESPONSE_ANALYSIS_PROMPT.format(
            base_url=base_url,
            endpoints_probed=len(probed_responses),
            successful_count=len(successful),
            responses="\n".join(response_blocks),
        )

        return await self._call_judge(prompt, base_url, purpose="api_responses")

    async def generate_summary(
        self,
        target_url: str,
        pages_crawled: int,
        agentic_files_count: int,
        all_findings: list[Finding],
    ) -> str:
        """Generate an executive summary of the full scan."""
        if not self.available:
            return "LLM judge summary unavailable (no API key configured)."

        findings_text = "\n".join(
            f"- [{f.severity.value.upper()}] [{f.category.value}] {f.title}: {f.description[:150]}"
            for f in all_findings
        )

        counts = {}
        for f in all_findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1

        prompt = SCAN_SUMMARY_PROMPT.format(
            target_url=target_url,
            pages_crawled=pages_crawled,
            agentic_files_count=agentic_files_count,
            total_findings=len(all_findings),
            critical_count=counts.get("critical", 0),
            high_count=counts.get("high", 0),
            medium_count=counts.get("medium", 0),
            low_count=counts.get("low", 0),
            all_findings=findings_text[:15_000],
        )

        try:
            t0 = time.monotonic()
            response = await self.client.messages.create(
                model=settings.llm_model,
                max_tokens=settings.llm_max_tokens,
                system=JUDGE_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": prompt}],
            )
            elapsed_ms = (time.monotonic() - t0) * 1000

            u = response.usage
            usage.record(
                model=settings.llm_model,
                purpose="llm_judge:summary",
                scan_id=self._scan_id,
                input_tokens=u.input_tokens,
                output_tokens=u.output_tokens,
                duration_ms=elapsed_ms,
                cache_read_tokens=getattr(u, "cache_read_input_tokens", 0) or 0,
                cache_creation_tokens=getattr(u, "cache_creation_input_tokens", 0) or 0,
            )

            return response.content[0].text
        except Exception as e:
            logger.error(f"LLM judge summary failed: {e}")
            return f"LLM judge summary failed: {e}"

    async def _call_judge(self, prompt: str, url: str, purpose: str = "judge") -> list[Finding]:
        """Make API call and parse findings from response."""
        try:
            t0 = time.monotonic()
            response = await self.client.messages.create(
                model=settings.llm_model,
                max_tokens=settings.llm_max_tokens,
                system=JUDGE_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": prompt}],
            )
            elapsed_ms = (time.monotonic() - t0) * 1000

            # Record usage
            u = response.usage
            usage.record(
                model=settings.llm_model,
                purpose=f"llm_judge:{purpose}",
                scan_id=self._scan_id,
                input_tokens=u.input_tokens,
                output_tokens=u.output_tokens,
                duration_ms=elapsed_ms,
                cache_read_tokens=getattr(u, "cache_read_input_tokens", 0) or 0,
                cache_creation_tokens=getattr(u, "cache_creation_input_tokens", 0) or 0,
            )

            text = response.content[0].text
            return self._parse_response(text, url)

        except Exception as e:
            logger.error(f"LLM judge call failed: {e}")
            return [Finding(
                category=FindingCategory.llm_judge,
                severity=Severity.info,
                title="LLM judge analysis failed",
                description=f"The LLM judge analysis could not complete: {e}",
                url=url,
                analyzer=self.name,
            )]

    def _parse_response(self, text: str, url: str) -> list[Finding]:
        """Parse LLM judge response into Finding objects."""
        findings = []

        # Extract JSON from response (may be wrapped in markdown code blocks)
        json_text = text
        try:
            if "```json" in text:
                start = text.index("```json") + 7
                end = text.index("```", start)
                json_text = text[start:end]
            elif "```" in text:
                start = text.index("```") + 3
                end = text.index("```", start)
                json_text = text[start:end]
        except ValueError:
            # Unclosed code fence — take everything after the opening fence
            if "```json" in text:
                json_text = text[text.index("```json") + 7:]
            elif "```" in text:
                json_text = text[text.index("```") + 3:]

        try:
            data = json.loads(json_text.strip())
        except json.JSONDecodeError:
            # If we can't parse JSON, create a single finding with the raw text
            findings.append(Finding(
                category=FindingCategory.llm_judge,
                severity=Severity.medium,
                title="LLM judge analysis (unstructured)",
                description=text[:1000],
                url=url,
                analyzer=self.name,
            ))
            return findings

        # Parse structured findings
        for f in data.get("findings", []):
            severity = SEVERITY_MAP.get(f.get("severity", "medium"), Severity.medium)
            findings.append(Finding(
                category=FindingCategory.llm_judge,
                severity=severity,
                title=f.get("title", "LLM judge finding"),
                description=f.get("description", ""),
                evidence=f.get("evidence", ""),
                url=url,
                analyzer=self.name,
                recommendation=f.get("recommendation", ""),
            ))

        # If the overall assessment is concerning but no specific findings
        if not findings and data.get("risk_level") in ("critical", "high"):
            findings.append(Finding(
                category=FindingCategory.llm_judge,
                severity=SEVERITY_MAP.get(data["risk_level"], Severity.high),
                title=f"LLM judge: overall risk {data['risk_level']}",
                description=data.get("summary", "Elevated risk detected by LLM analysis."),
                url=url,
                analyzer=self.name,
            ))

        return findings
