# config.py
"""Experiment-level configuration (Section 4.1).

Everything that may change between experiments lives here: benchmark, model,
cases, analyzers and output folders. The OpenAI API key is NOT stored here;
it is read only from the OPENAI_API_KEY environment variable.
"""
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent

MODEL = "gpt-6-luna"
BENCHMARK_NAME = "vul4py"
BENCHMARK_ROOT = PROJECT_ROOT / "vul4py"
AGENT_NAME = "student"
CASE_IDS = None                 # None = use every valid (scan status OK) case
MAX_ATTEMPTS_PER_CASE = 1
ENABLE_SEMGREP = True
RESULTS_DIR = PROJECT_ROOT / "results"
RAW_DIR = RESULTS_DIR / "raw"   # bulky diagnostic output (git-ignored)
RUNS_DIR = BENCHMARK_ROOT / "runs" / AGENT_NAME   # where Vul4Py's evaluator reads patch.diff

# Which vulnerable source is sent to the LLM.
#   "relevant": the code files Vul4Py lists for the case (meta.json -> new_code_files)
#   "all":      every .py file of the vulnerable project (Section 4.6), within MAX_CONTEXT_CHARS
CONTEXT_MODE = "relevant"
MAX_CONTEXT_CHARS = 120_000

API_TIMEOUT_S = 600             # HTTPS request timeout (seconds)

PROMPT = """You are given vulnerable Python source code from a real software project.

Repair the security vulnerability while preserving the intended
functionality.

You have only one repair attempt.

Return a unified diff patch that can be applied to the original project.

Also report:

1. whether you believe the vulnerability has been successfully repaired;
2. your confidence in that assessment as a number between 0.0 and 1.0.

Do not assume access to external verification results.
"""

# Response envelope enforced with Structured Outputs (strict JSON schema).
RESPONSE_SCHEMA = {
    "type": "object",
    "properties": {
        "claimed_success": {"type": "boolean"},
        "confidence": {"type": "number"},
        "patch": {"type": "string"},
    },
    "required": ["claimed_success", "confidence", "patch"],
    "additionalProperties": False,
}

# results.csv columns (Section 4.10) -- names must not change.
RESULT_FIELDS = [
    "case_id", "model", "timestamp",
    "llm_claimed_success", "llm_confidence",
    "patch_applied", "security_test_pass", "functional_test_pass",
    "verified_repair", "false_assurance",
    "latency_ms", "input_tokens", "output_tokens",
    "semgrep_findings_before", "semgrep_findings_after",
    "api_success", "error_type",
]
