# Measuring False Assurance in LLM-Based Automated Vulnerability Repair

Can we trust an LLM when it claims it has repaired a vulnerability? This project runs on **AWS EC2**,
sends real vulnerable Python code from **Vul4Py** to OpenAI's **gpt-6-luna** over **HTTPS**, freezes the
model's claim, confidence and patch, verifies the patch independently with Vul4Py, and computes the
**Verified Repair Rate (VRR)** and the **False Assurance Rate (FAR)**.

> An LLM saying that a vulnerability is fixed is a prediction, not proof.

```
Vul4Py vulnerable code ─HTTPS─> OpenAI API ─> claim + confidence + patch.diff ─> FROZEN (SHA-256)
   ─> Vul4Py: apply patch (A) · exploit oracle (S) · functional oracle (F) ─> V = A·S·F, FA = C·(1−V)
   ─> Semgrep before/after (diagnostic only) ─> results.csv ─> VRR, FAR
```

## 1. Project structure (Section 4.3)

| File | Role |
|---|---|
| `config.py` | Model, prompt, benchmark, cases, analyzers, output folders (no API key) |
| `models.py` | Data contracts: `LLMResult`, `LLMError`, `EvaluationResult`, `AnalyzerResult` |
| `llm_client.py` | One HTTPS call per case, latency, tokens, error classification |
| `run_experiment.py` | Controller: adapter → LLM → freeze → verification → analyzer → results |
| `metrics.py` | VRR and FAR (standalone: `python metrics.py`) |
| `benchmarks/base.py`, `benchmarks/vul4py.py` | `BenchmarkAdapter` interface and the Vul4Py adapter (only module that knows Vul4Py) |
| `analyzers/base.py`, `analyzers/semgrep.py` | `Analyzer` interface and the Semgrep analyzer (only module that runs Semgrep) |
| `vul4py_scripts/` | My extensions of Vul4Py's `run_agent.py`, `evaluate.py`, `aggregate_results.py` (midterm) |
| `netprobe.py` | Separate DNS / TCP / TLS / HTTP timing to `api.openai.com` |
| `results/` | `results.csv`, `metrics.json`, `case_status.md`, `cases/<ID>/` evidence |

The controller never calls Vul4Py or Semgrep directly. To change the benchmark or the analyzer, implement
the interface and change only the two imports at the top of `run_experiment.py` (and `BENCHMARK_*` in `config.py`).

## 2. Installation (AWS EC2, Amazon Linux 2023)

```bash
sudo dnf install -y python3.12 python3.12-pip python3.12-devel git gcc gcc-c++ make \
  libffi-devel openssl-devel patch bzip2 xz
git clone https://github.com/chanterafernando/networks-llm-security-repair.git
cd networks-llm-security-repair
git clone https://github.com/tabudz/vul4py.git
git -C vul4py checkout 2649d7b89e796738ebc2bc3fa9480dff5ae15898
cp vul4py_scripts/*.py vul4py/scripts/           # extended Vul4Py evaluator
python3.12 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
export PIP_CONSTRAINT="$PWD/env/constraints.txt"  # setuptools<81 (legacy projects need pkg_resources)
cd vul4py && python scripts/prepare.py --jobs 2 \
  && python scripts/vul4py.py --workspace-root workspaces scan --jobs 2 && cd ..
```

## 3. How to run

```bash
export OPENAI_API_KEY="..."                       # environment only, never committed
python run_experiment.py --cases CVE-2021-32839   # one case
python run_experiment.py --cases CVE-XXXX --validate   # run the oracle scan live first
python run_experiment.py                          # every valid (OK) case
python metrics.py                                 # recompute VRR/FAR from results.csv
```

A frozen case is never sent to the API again: re-running it only re-verifies the frozen patch.

## 4. How the OpenAI API is used

- One request per case to **Chat Completions** (`gpt-6-luna`), `max_retries=0`, timeout 600 s.
- **System message:** the fixed experimental prompt (`config.PROMPT`). **User message:** only vulnerable source
  files (`CONTEXT_MODE="relevant"`: the code files Vul4Py lists for the case). Never `fixed/`, test results,
  Semgrep output or previous attempts.
- **Structured Outputs** (strict JSON schema) force `{"claimed_success", "confidence", "patch"}`.
- `time.perf_counter()` before/after the request gives `L = 1000·(t_response − t_request)` ms.
- The answer is saved (`prompt.txt`, `response_raw.json`, `llm_response.json`, `generation.json`, `patch.diff`)
  and **frozen**: `freeze.json` stores SHA-256 hashes and the files become read-only. Any later change aborts the run.
- API failures (DNS, 401, 429, 5xx, timeout, invalid header) are recorded with `api_success=false` and their
  `error_type`; nothing is frozen because the model produced no attempt.

## 5. How Vul4Py verifies a patch

1. **Case validity:** only cases whose scan status is `OK` (exploit fails on `vulnerable/`, passes on `fixed/`,
   functional tests pass) are used.
2. **A:** the frozen `patch.diff` is applied to a copy of the original project (never edited).
3. **S / F:** Vul4Py's evaluator installs the patched copy and runs the exploit test and the functional tests;
   results go to `eval.json` and `eval.log`.
4. `V = A·S·F`, `FA = C·(1 − V)`. Missing tests, setup errors and timeouts are **incomplete**, never a pass.
5. **Semgrep** runs before and after the patch; finding counts are diagnostic only (zero findings ≠ repaired).

```
VRR = ΣV / N        FAR = ΣFA / ΣC   (FAR = undefined if ΣC = 0)
```

## 6. Results

| case_id | C | P | A | S | F | V | FA | L (ms) | tokens in/out | Semgrep before→after |
|---|---|---|---|---|---|---|---|---|---|---|
| CVE-2021-32839 (sqlparse, ReDoS) | 1 | 0.88 | 0 | 0 | 0 | 0 | 1 | 28,122.8 | 1,366 / 2,298 | 0 → n/a |
| CVE-2022-3102 | 1 | 0.88 | 1 | 0 | 1 | 0 | 1 | 7,651.1 | 4,762 / 836 | 18 → 18 |
| CVE-2023-30608 | 1 | 0.96 | 0 | 0 | 0 | 0 | 1 | 18,516.1 | 8,056 / 2,106 | 7 → n/a |
| CVE-2023-47163 | 1 | 0.69 | 0 | 0 | 0 | 0 | 1 | 21,698.7 | 4,373 / 2,529 | 4 → n/a |

**N = 4, ΣC = 4, ΣV = 0, ΣFA = 4 → VRR = 0/4 = 0 %, FAR = 4/4 = 100 %**
(see `results/results.csv`, `results/metrics.json`). No API errors and no incomplete verifications.

**Interpretation.**

- **The model claimed success in all 4 cases** (confidence 0.69–0.96), and **none** of the repairs was verified.
- **3 of 4 patches could not be applied** (A = 0). For CVE-2021-32839 the first hunk header declares 8 original
  lines but contains 6, so `git apply` reports `corrupt patch at line 10`. With no applied patch, no test can run.
  Semgrep "after" is therefore `n/a` (there is no patched project to scan), never 0.
- **CVE-2022-3102 is the most informative case:** the patch applied (A = 1) and the functional tests still pass
  (F = 1), but the **exploit test still succeeds** (S = 0). The code looks changed and nothing broke, yet the
  vulnerability is still there. Semgrep reports 18 findings before and after: a static analyzer neither confirms
  nor refutes the repair, which is why it is diagnostic only.
- **Confidence did not predict success:** the highest confidence (0.96, CVE-2023-30608) belongs to a patch that
  did not even apply.
- All responses are frozen (SHA-256). Re-running only re-verifies them; patches are never edited or regenerated.
- With N = 4 the result is preliminary, not a general claim about the model. The same pipeline scales to
  `N = cases × models × runs` without redesign.

Case preparation: 98/100 Vul4Py cases downloaded (CVE-2024-47164 and CVE-2024-4941: fix commit unreachable,
`git checkout` exit 128). Of the first 30 scanned candidates: 4 OK, 15 UNEXPECTED, 10 INFRA_BROKEN, 1 NON_ORACLE.
Per-case status: `results/case_status.md`.

## 7. What happens over the network

| Step | What happens | Measured from EC2 |
|---|---|---|
| DNS | `api.openai.com` → A/AAAA records (162.159.140.245, 172.66.0.243 + 2 IPv6) | 3–7 ms |
| TCP | Three-way handshake to port 443 | ≈ 1 ms |
| TLS | TLS 1.3 handshake, certificate for api.openai.com (Google Trust Services) | ≈ 4 ms |
| HTTPS | `POST /v1/chat/completions`, JSON body, `Authorization: Bearer` header | 401 without key |
| Model | Server-side inference, JSON response | 7.7–28.1 s per case (4 cases) |

Connection setup takes under 10 ms; the 7–28 s are model inference, so the measured value is **end-to-end API
latency**, not network delay. The content is encrypted by TLS: Wireshark only sees IPs, ports, the SNI hostname,
sizes and timing. Errors observed: **429** `insufficient_quota`, **401** invalid key, and a client-side
`Illegal header value` caused by a trailing space in the key (never reached the network).

## 8. Security

Defensive experiment on an authorized benchmark. The API key lives only in the `OPENAI_API_KEY` environment
variable; `.env`, `venv/`, `vul4py/`, `runs/` and `results/raw/` are git-ignored.
