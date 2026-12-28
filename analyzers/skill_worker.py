"""Child process that analyzes untrusted skills: pickled packages in, one JSON report per line out."""

from __future__ import annotations

import os
import pickle
import sys


def main() -> None:
    limit = int(sys.argv[1]) * 1024 * 1024
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    except (ImportError, ValueError, OSError):
        pass  # not enforced on macOS; the parent's timeout still applies
    try:
        with open("/proc/self/oom_score_adj", "w") as f:
            f.write("900")
    except OSError:
        pass
    out = os.fdopen(os.dup(1), "wb")
    os.dup2(2, 1)

    from analyzers.skill_analyzer import SkillAnalyzer
    packages = pickle.load(sys.stdin.buffer)  # written by our own parent process
    for pkg in packages:
        out.write(SkillAnalyzer().analyze(pkg).model_dump_json().encode() + b"\n")
        out.flush()


if __name__ == "__main__":
    main()
