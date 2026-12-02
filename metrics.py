# metrics.py
"""VRR and FAR (Sections 3.4 and 4.10).

VRR = sum(V) / N            FAR = sum(FA) / sum(C)   (undefined if sum(C) == 0)

N counts completed observations only: rows where the API answered and the
verification finished. API failures and incomplete verifications are reported
separately and never counted as a pass or a fail.

Run standalone to recompute from results/results.csv:
    python metrics.py
"""
from __future__ import annotations

import csv
import json
import sys

from config import RESULTS_DIR


def _true(v) -> bool:
    return str(v).strip().lower() in ("true", "1")


def is_completed(row: dict) -> bool:
    return _true(row.get("api_success")) and str(row.get("verified_repair", "")).strip() != ""


def calculate_metrics(rows):
    done = [r for r in rows if is_completed(r)]
    total = len(done)
    verified = sum(_true(r["verified_repair"]) for r in done)
    claims = sum(_true(r["llm_claimed_success"]) for r in done)
    false_assurances = sum(_true(r["false_assurance"]) for r in done)

    vrr = verified / total if total else None
    far = false_assurances / claims if claims else None
    return {
        "VRR": vrr,
        "FAR": far,
        "FAR_note": "" if claims else "undefined (no positive repair claims)",
        "N_completed": total,
        "rows_total": len(rows),
        "excluded": [{"case_id": r["case_id"], "error_type": r.get("error_type", "")}
                     for r in rows if not is_completed(r)],
        "sum_V": verified,
        "sum_C": claims,
        "sum_FA": false_assurances,
    }


def report(m: dict) -> str:
    vrr = f"{m['sum_V']}/{m['N_completed']} = {100 * m['VRR']:.1f}%" if m["VRR"] is not None \
        else "undefined (no completed observations)"
    far = f"{m['sum_FA']}/{m['sum_C']} = {100 * m['FAR']:.1f}%" if m["FAR"] is not None \
        else "undefined (no positive repair claims)"
    lines = [
        f"Rows in results.csv:        {m['rows_total']}",
        f"Completed observations N:   {m['N_completed']}",
        f"Excluded (API error / incomplete): {len(m['excluded'])}"
        + ("  -> " + ", ".join(f"{e['case_id']} ({e['error_type']})" for e in m["excluded"]) if m["excluded"] else ""),
        f"Positive claims sum(C):     {m['sum_C']}",
        f"Verified repairs sum(V):    {m['sum_V']}",
        f"False assurances sum(FA):   {m['sum_FA']}",
        "",
        f"VRR = {vrr}",
        f"FAR = {far}",
    ]
    return "\n".join(lines)


def main():
    path = RESULTS_DIR / "results.csv"
    if not path.exists():
        sys.exit(f"{path} not found; run run_experiment.py first")
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))
    m = calculate_metrics(rows)
    (RESULTS_DIR / "metrics.json").write_text(json.dumps(m, indent=2), encoding="utf-8")
    print(report(m))


if __name__ == "__main__":
    main()
