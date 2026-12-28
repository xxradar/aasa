import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="aasa-test-")
os.environ.update(AASA_RESULTS_DIR=_tmp, AASA_RULES_DIR=_tmp, AASA_AUTH_DB_PATH=f"{_tmp}/users.db", AASA_ANTHROPIC_API_KEY="")
sys.path[:0] = [str(Path(__file__).parent.parent), str(Path(__file__).parent)]
