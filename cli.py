#!/usr/bin/env python3
"""CLI interface for AI Agent Attack Surface Analyzer."""

from __future__ import annotations

import asyncio
import json
import sys
import argparse
import logging
from pathlib import Path

from config import settings
from models import ScanRequest, Severity
from scanner import Scanner


# ── Colors ────────────────────────────────────────────────────────────

class C:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    CYAN = "\033[96m"
    MAGENTA = "\033[95m"
    WHITE = "\033[97m"
    BG_RED = "\033[41m"
    BG_YELLOW = "\033[43m"
    BG_GREEN = "\033[42m"


SEVERITY_COLORS = {
    Severity.critical: f"{C.BG_RED}{C.WHITE}{C.BOLD}",
    Severity.high: f"{C.RED}{C.BOLD}",
    Severity.medium: f"{C.YELLOW}",
    Severity.low: f"{C.DIM}",
    Severity.info: f"{C.DIM}",
}

SEVERITY_ICONS = {
    Severity.critical: "!!!",
    Severity.high: " !! ",
    Severity.medium: " !  ",
    Severity.low: " .  ",
    Severity.info: " i  ",
}


def banner():
    print(f"""{C.CYAN}{C.BOLD}
    ╔══════════════════════════════════════════════════════╗
    ║   AI Agent Attack Surface Analyzer (AASA) v{settings.app_version}     ║
    ║   Indirect Prompt Injection & Agent Security Scanner ║
    ╚══════════════════════════════════════════════════════╝{C.RESET}
    """)


def print_finding(f, index: int):
    color = SEVERITY_COLORS.get(f.severity, "")
    icon = SEVERITY_ICONS.get(f.severity, "")
    print(f"  {color}[{icon}]{C.RESET} {C.BOLD}{f.title}{C.RESET}")
    print(f"       Category: {f.category.value} | Severity: {f.severity.value.upper()}")
    print(f"       URL: {f.url}")
    if f.evidence:
        evidence = f.evidence.replace("\n", " ")[:120]
        print(f"       Evidence: {C.DIM}{evidence}{C.RESET}")
    if f.recommendation:
        print(f"       Fix: {C.GREEN}{f.recommendation[:120]}{C.RESET}")
    print()


def risk_bar(score: float) -> str:
    """ASCII risk bar."""
    filled = int(score / 5)
    empty = 20 - filled
    if score >= 70:
        color = C.RED
    elif score >= 40:
        color = C.YELLOW
    else:
        color = C.GREEN
    return f"{color}{'█' * filled}{'░' * empty}{C.RESET} {score:.1f}/100"


def print_results(result):
    """Shared result printer for both scan modes."""
    s = result.summary
    print(f"  {C.BOLD}═══ SCAN RESULTS ═══{C.RESET}")
    print()
    print(f"  Risk Score:    {risk_bar(s.risk_score)}")
    print(f"  Pages Crawled: {s.total_pages_crawled}")
    print(f"  Agentic Files: {s.agentic_files_found}")
    print(f"  Total Findings: {s.total_findings}")
    print()

    if s.critical_count:
        print(f"    {C.BG_RED}{C.WHITE} CRITICAL {C.RESET} {s.critical_count}")
    if s.high_count:
        print(f"    {C.RED} HIGH     {C.RESET} {s.high_count}")
    if s.medium_count:
        print(f"    {C.YELLOW} MEDIUM   {C.RESET} {s.medium_count}")
    if s.low_count:
        print(f"    {C.DIM} LOW      {C.RESET} {s.low_count}")
    if s.info_count:
        print(f"    {C.DIM} INFO     {C.RESET} {s.info_count}")
    print()

    if result.skills:
        print(f"  {C.BOLD}═══ AGENT SKILLS ═══{C.RESET}")
        order = ["malicious", "suspicious", "review", "incomplete", "no findings"]
        for k in sorted(result.skills, key=lambda k: order.index(k.verdict)):
            color = {"malicious": C.RED, "suspicious": C.YELLOW}.get(k.verdict, C.DIM)
            rest = f", {len(k.not_inspected)} not inspected" if k.not_inspected else ""
            print(f"    {color}{k.verdict:12}{C.RESET}{k.name} ({len(k.files)} files{rest})")
        print()

    # ── Agentic Files ─────────────────────────────────────────
    if result.agentic_files:
        print(f"  {C.BOLD}═══ AGENTIC FILES ═══{C.RESET}")
        for af in result.agentic_files:
            print(f"    {C.MAGENTA}{af.filename}{C.RESET} ({af.size} bytes) — {af.url}")
        print()

    # ── Findings ──────────────────────────────────────────────
    if result.findings:
        severity_order = {Severity.critical: 0, Severity.high: 1, Severity.medium: 2, Severity.low: 3, Severity.info: 4}
        sorted_findings = sorted(result.findings, key=lambda f: severity_order.get(f.severity, 5))

        print(f"  {C.BOLD}═══ FINDINGS ═══{C.RESET}")
        print()
        for i, f in enumerate(sorted_findings, 1):
            print_finding(f, i)

    # ── LLM Judge Summary ─────────────────────────────────────
    if result.llm_judge_analysis:
        print(f"  {C.BOLD}═══ LLM JUDGE ANALYSIS ═══{C.RESET}")
        print()
        print(f"  {result.llm_judge_analysis[:2000]}")
        print()


def finish(args, result) -> int:
    """Write the requested output and turn the result into an exit code."""
    if result.status.startswith("failed"):
        print(f"FAILED: {result.status}", file=sys.stderr)
        return 1
    data = result.model_dump(mode="json")
    if args.output:
        with open(args.output, "w") as f:
            json.dump(data, f, indent=2, default=str)
        print(f"Results saved to: {args.output}", file=sys.stderr)
    if args.json:
        print(json.dumps(data, indent=2, default=str))
    else:
        print_results(result)
    if args.fail_on:
        order = ["low", "medium", "high", "critical"]
        if any(f.severity.value in order[order.index(args.fail_on):] for f in result.findings):
            return 2
    return 0


def say(args, *lines):
    """Progress for people. Nothing but JSON goes to stdout with --json."""
    if not args.json:
        banner()
        for label, value in lines:
            print(f"  {C.CYAN}{label + ':':12}{C.RESET}{value}")
        print()


async def run_skill_scan(args) -> int:
    """Scan agent skills from a site, repository, archive or folder."""
    from crawler import skill_source
    use_llm = not args.no_llm and not args.static_only
    say(args, ("Mode", "Agent skills"), ("Target", args.skill), ("LLM Judge", "Enabled" if use_llm else "Disabled"))
    packages = None
    if not args.skill.lower().startswith(("http://", "https://")):
        try:
            packages = skill_source.from_path(args.skill)
        except (skill_source.SourceError, OSError) as e:
            print(f"FAILED: {e}", file=sys.stderr)
            return 1
    return finish(args, await Scanner().scan_skills(args.skill, packages, enable_llm_judge=use_llm))


async def run_scan(args) -> int:
    """Run a full website scan."""

    use_llm = not args.no_llm and not args.static_only
    say(args, ("Target", args.url), ("Max Depth", args.depth), ("Max Pages", args.max_pages), ("LLM Judge", "Enabled" if use_llm else "Disabled"))
    request = ScanRequest(
        url=args.url,
        max_depth=args.depth,
        max_pages=args.max_pages,
        enable_llm_judge=not args.no_llm,
        static_only=args.static_only,
    )
    return finish(args, await Scanner().scan(request))


async def run_pdf_scan(args) -> int:
    """Scan one PDF, by address or from disk."""
    use_llm = not args.no_llm and not args.static_only
    say(args, ("Mode", "PDF"), ("Target", args.pdf), ("LLM Judge", "Enabled" if use_llm else "Disabled"))
    scanner = Scanner()
    if args.pdf.lower().startswith(("http://", "https://")):
        return finish(args, await scanner.scan_pdf_url(args.pdf, enable_llm_judge=use_llm))
    try:
        data = Path(args.pdf).expanduser().read_bytes()
    except OSError as e:
        print(f"FAILED: {e}", file=sys.stderr)
        return 1
    return finish(args, await scanner.scan_pdf_bytes(args.pdf, data, use_llm))


def main():
    parser = argparse.ArgumentParser(
        description="AI Agent Attack Surface Analyzer — scan websites and PDFs for indirect prompt injection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Website scan
  aasa https://example.com
  aasa https://example.com --depth 3 --max-pages 100
  aasa https://example.com --static-only --output report.json

  # Direct PDF scan
  aasa --pdf https://example.com/document.pdf
  aasa --pdf https://example.com/cv.pdf --output report.json
  aasa --pdf ./cv.pdf --json | jq '.summary'

  # Agent skills: a site, a repository, an archive or a folder
  aasa --skill https://example.com
  aasa --skill https://github.com/owner/repo
  aasa --skill ~/.claude/skills --static-only --fail-on high
        """,
    )
    parser.add_argument("url", nargs="?", help="Target URL to scan (website mode)")
    parser.add_argument("--pdf", metavar="TARGET", help="Scan one PDF, by URL or local path")
    parser.add_argument("--skill", metavar="TARGET", help="Scan agent skills: site, GitHub URL, SKILL.md, archive or local folder")
    parser.add_argument("--depth", type=int, default=2, help="Crawl depth (default: 2)")
    parser.add_argument("--max-pages", type=int, default=50, help="Max pages to crawl (default: 50)")
    parser.add_argument("--no-llm", action="store_true", help="Disable LLM-as-judge analysis")
    parser.add_argument("--static-only", action="store_true", help="Static analysis only (no LLM)")
    parser.add_argument("--output", "-o", help="Save JSON results to file")
    parser.add_argument("--json", action="store_true", help="Output raw JSON to stdout")
    parser.add_argument("--fail-on", choices=["low", "medium", "high", "critical"], help="Exit with code 2 at this severity or above")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose logging")

    args = parser.parse_args()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    else:
        logging.basicConfig(level=logging.WARNING)

    # Determine scan mode
    if args.skill:
        sys.exit(asyncio.run(run_skill_scan(args)))
    elif args.pdf:
        sys.exit(asyncio.run(run_pdf_scan(args)))
    elif args.url:
        sys.exit(asyncio.run(run_scan(args)))
    else:
        parser.error("Provide a URL for website scan, or use --pdf or --skill")


if __name__ == "__main__":
    main()
