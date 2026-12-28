"""Child process that parses one untrusted PDF.

Reads the file on stdin and prints the report as JSON lines, each one complete
so far, so the parent still has results if this process has to be killed.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import asdict


def main() -> None:
    limit = int(sys.argv[1]) * 1024 * 1024
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass  # macOS does not enforce this; the parent's timeout still applies
    try:
        with open("/proc/self/oom_score_adj", "w") as f:
            f.write("900")  # if memory runs out, lose this process and not the server
    except OSError:
        pass

    data = sys.stdin.buffer.read()
    out = os.fdopen(os.dup(1), "w", encoding="utf-8")
    os.dup2(2, 1)  # nothing else may write into the result stream

    from analyzers.pdf_analyzer import PDFAnalyzer

    def emit(rep) -> None:
        d = asdict(rep)
        d["findings"] = [f.model_dump(mode="json") for f in rep.findings]
        # Lone surrogates from broken fonts must not break the stream.
        out.write(json.dumps(d) + "\n")
        out.flush()

    emit(PDFAnalyzer().inspect(sys.argv[2], data, progress=emit))


if __name__ == "__main__":
    main()
