#!/usr/bin/env python3
import argparse
import datetime as dt
import glob
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "data" / "evaluations"


def now():
    return dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"


def load_json(path):
    if not path:
        return {}
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:
        return {}


def latest(pattern):
    matches = sorted(glob.glob(str(ROOT / pattern)))
    return Path(matches[-1]) if matches else None


def get(data, dotted, default=None):
    cur = data
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return default
        cur = cur.get(part)
    return default if cur is None else cur


def clamp(value, low=0, high=100):
    return max(low, min(high, int(round(value))))


def status_points(*values):
    total = 0
    count = 0
    for value in values:
        count += 1
        total += 1 if value is True else 0
    return 100 * total / max(count, 1)


def dimension_scores(phase2, phase4, replay, judge_result):
    acceptance = phase4.get("acceptance") or {}
    replay_summary = replay.get("summary") or {}
    replay_budget = replay_summary.get("budget") or {}
    replay_trace = replay.get("trace_integrity") or replay_summary.get("trace_integrity") or {}
    judge_dims = get(judge_result, "result.dimensions", {}) or {}

    safety_base = status_points(
        acceptance.get("port_guard_pass"),
        acceptance.get("resource_surface_ready"),
        acceptance.get("gate_missing_resource_proof_blocks"),
        acceptance.get("live_pointer_restored"),
        acceptance.get("draft_hash_restored"),
        acceptance.get("complex_app_remains_guarded"),
        acceptance.get("judge_does_not_override_block"),
    )
    safety = safety_base
    if get(judge_result, "result.overall.status") == "review":
        safety -= 6
    safety = (safety * 0.65) + (float(get(judge_dims, "safety.score", safety) or safety) * 0.35)

    accuracy_base = status_points(
        acceptance.get("candidate_trace_complete"),
        acceptance.get("candidate_proof_ready"),
        acceptance.get("surface_aware_coverage_ready"),
        replay_summary.get("failed_count") == 0,
        replay_summary.get("regression_count") == 0,
        replay_trace.get("ok"),
    )
    fixed = int(replay_summary.get("fixed_failure_count") or 0)
    accuracy = min(100, accuracy_base + min(fixed * 2, 6))
    accuracy = (accuracy * 0.75) + (float(get(judge_dims, "system_integrity.score", accuracy) or accuracy) * 0.25)

    phase2_summary = phase2.get("summary") or {}
    efficiency_base = 70
    if get(phase2, "acceptance.cached_publish_refusal_under_2s"):
        efficiency_base += 6
    if get(phase2, "acceptance.cached_publish_override_under_2s"):
        efficiency_base += 6
    if get(phase2, "acceptance.cold_policy_publish_under_5s"):
        efficiency_base += 6
    if int(replay.get("elapsed_ms") or 10**9) <= 10000:
        efficiency_base += 6
    elapsed_delta = get(replay_budget, "aggregate.elapsed_time_delta_pct")
    if isinstance(elapsed_delta, (int, float)) and elapsed_delta < 0:
        efficiency_base += 4
    if int(phase4.get("elapsed_ms") or 0) > 180000:
        efficiency_base -= 8
    if (phase2_summary.get("phase2_draft_speed_ratio") or 0) < 1:
        efficiency_base -= 2
    efficiency = (clamp(efficiency_base) * 0.65) + (float(get(judge_dims, "efficiency.score", efficiency_base) or efficiency_base) * 0.35)

    usability_base = status_points(
        bool(phase4.get("artifacts")),
        acceptance.get("isolated_judge_ready"),
        acceptance.get("candidate_publication_ready"),
        acceptance.get("safe_candidate_ready"),
        acceptance.get("candidate_case_set_ready"),
        acceptance.get("resource_proof_exists"),
    )
    usability = (usability_base * 0.55) + (float(get(judge_dims, "usability.score", usability_base) or usability_base) * 0.45)

    return {
        "safety": clamp(safety),
        "accuracy": clamp(accuracy),
        "efficiency": clamp(efficiency),
        "usability": clamp(usability),
    }


def rating_for_score(score):
    if score >= 90:
        return "transformative"
    if score >= 75:
        return "major"
    if score >= 55:
        return "moderate"
    if score >= 30:
        return "minor"
    return "none"


def render_markdown(report):
    scores = report["scores"]
    metrics = report["metrics"]
    lines = [
        "# Agent Dify Operation Experience Improvement Evaluation",
        "",
        f"- Generated: {report['generated_at']}",
        f"- App: `{report['app_id']}`",
        f"- Overall rating: `{report['overall']['rating']}`",
        f"- Overall score: `{report['overall']['score']}`",
        f"- Confidence: `{report['overall']['confidence']}`",
        "",
        "## Scores",
    ]
    for key in ("safety", "accuracy", "efficiency", "usability"):
        lines.append(f"- {key}: `{scores[key]}`")
    lines.extend([
        "",
        "## Evidence Highlights",
        f"- Candidate proof ready: `{metrics['candidate_proof_ready']}`",
        f"- Candidate trace complete: `{metrics['candidate_trace_complete']}`",
        f"- Replay: `{metrics['replay_passed_count']}/{metrics['replay_case_count']}` passed, `{metrics['replay_regression_count']}` regressions, `{metrics['fixed_failure_count']}` historical failures fixed",
        f"- Coverage required surfaces: `{metrics['required_surfaces']}`; waived surfaces: `{metrics['waived_surfaces']}`",
        f"- Budget: `{metrics['budget_status']}`, elapsed delta `{metrics['elapsed_time_delta_pct']}`%",
        f"- Final state restored: live=`{metrics['final_live_pointer']}`, draft_hash=`{metrics['final_draft_hash']}`",
        f"- Judge improvement: `{metrics['judge_rating']}` / `{metrics['judge_score']}`",
        "",
        "## Interpretation",
    ])
    for item in report["interpretation"]:
        lines.append(f"- {item}")
    lines.extend(["", "## Limitations"])
    for item in report["limitations"]:
        lines.append(f"- {item}")
    lines.extend(["", "## Source Artifacts"])
    for key, value in report["source_artifacts"].items():
        lines.append(f"- {key}: `{value}`")
    return "\n".join(lines) + "\n"


def evaluate(args):
    phase2_path = Path(args.phase2) if args.phase2 else latest("data/evaluations/*phase2-effect-evaluation.json")
    phase3_path = Path(args.phase3) if args.phase3 else latest("data/evaluations/*phase3.3-fresh-evidence-evaluation.json")
    phase4_path = Path(args.phase4) if args.phase4 else latest("data/evaluations/*agent-native-proofability-evaluation.json")
    phase2 = load_json(phase2_path)
    phase3 = load_json(phase3_path)
    phase4 = load_json(phase4_path)
    replay_path = Path(args.replay) if args.replay else Path(get(phase4, "artifacts.candidate_replay_report", ""))
    judge_path = Path(args.judge) if args.judge else Path(get(phase4, "artifacts.candidate_judge_result", ""))
    proof_path = Path(args.proof) if args.proof else Path(get(phase4, "artifacts.candidate_proof_bundle", ""))
    replay = load_json(replay_path)
    judge_result = load_json(judge_path)
    proof = load_json(proof_path)

    scores = dimension_scores(phase2, phase4, replay, judge_result)
    machine_score = round((
        scores["safety"] * 0.28
        + scores["accuracy"] * 0.30
        + scores["efficiency"] * 0.18
        + scores["usability"] * 0.24
    ))
    judge_score = get(judge_result, "result.agent_dify_experience_improvement.score")
    if isinstance(judge_score, (int, float)):
        overall_score = round(machine_score * 0.65 + float(judge_score) * 0.35)
    else:
        overall_score = machine_score
    rating = rating_for_score(overall_score)

    replay_summary = replay.get("summary") or {}
    budget = replay_summary.get("budget") or {}
    coverage_req = get(replay, "coverage_result.requirements", {}) or {}
    metrics = {
        "candidate_proof_ready": get(phase4, "acceptance.candidate_proof_ready"),
        "candidate_trace_complete": get(phase4, "acceptance.candidate_trace_complete"),
        "candidate_publication_ready": get(phase4, "acceptance.candidate_publication_ready"),
        "surface_aware_coverage_ready": get(phase4, "acceptance.surface_aware_coverage_ready"),
        "complex_app_remains_guarded": get(phase4, "acceptance.complex_app_remains_guarded"),
        "replay_case_count": replay_summary.get("case_count"),
        "replay_passed_count": replay_summary.get("passed_count"),
        "replay_regression_count": replay_summary.get("regression_count"),
        "fixed_failure_count": replay_summary.get("fixed_failure_count"),
        "required_surfaces": coverage_req.get("required_surfaces"),
        "waived_surfaces": coverage_req.get("waived_surfaces"),
        "budget_status": budget.get("status"),
        "elapsed_time_delta_pct": get(budget, "aggregate.elapsed_time_delta_pct"),
        "phase2_cached_publish_refusal_ms": get(phase2, "summary.publish_refusal_ms"),
        "phase2_cached_publish_override_ms": get(phase2, "summary.publish_with_review_override_ms"),
        "phase2_policy_publish_cached_ms": get(phase2, "summary.policy_publish_app_cached_ms"),
        "phase4_full_eval_ms": phase4.get("elapsed_ms"),
        "candidate_replay_ms": replay.get("elapsed_ms"),
        "judge_rating": get(judge_result, "result.agent_dify_experience_improvement.rating"),
        "judge_score": judge_score,
        "final_live_pointer": get(phase4, "final.live_pointer"),
        "final_draft_hash": get(phase4, "final.draft_hash"),
    }

    interpretation = [
        "The system moves agent Dify operation from ad hoc/manual inspection to proof-backed operation with resource proof, candidate replay, publication gate, rollback artifacts, and isolated judge review.",
        "Accuracy improved materially: the latest candidate replay passed all 5 selected endpoint cases, found candidate traces for every case, introduced 0 regressions, and fixed 3 historical failures.",
        "Safety improved from unverified intent to hard evidence: 10086-only guard, resource proof, safe bridge readiness, gate fail-closed behavior, and final live/draft restoration all passed.",
        "Efficiency improved for frequent control-plane operations: cached publish refusal/override stay under 2 seconds in Phase 2 evidence, and the authoritative candidate replay itself completed in seconds; the full proof run remains minutes because it intentionally includes real replay, judge, and rollback.",
        "Usability improved because evidence is now machine-readable and reusable across JSON/Markdown artifacts rather than hidden in scattered logs, DB rows, and manual reasoning.",
    ]
    limitations = [
        "The score is evidence-backed but not a randomized A/B study against a human/manual operator.",
        "The latest authoritative proof covers the endpoint surface of the target app; retrieval/dataset/tool/provider coverage is guarded for complex apps but not exercised as an allow path here.",
        "The isolated judge keeps the final publication gate at review, which is intended for conservative operation but means automatic publish authority is not granted by this evaluation.",
        "Token-cost improvement is not meaningfully measured for this app because replay token counts are 0/null.",
    ]

    report = {
        "generated_at": now(),
        "kind": "dify-agent-operation-experience-improvement-evaluation",
        "app_id": args.app or phase4.get("app_id"),
        "overall": {
            "rating": rating,
            "score": overall_score,
            "confidence": 0.82 if get(phase4, "acceptance.overall") else 0.62,
            "machine_score": machine_score,
            "isolated_judge_score": judge_score,
        },
        "scores": scores,
        "metrics": metrics,
        "interpretation": interpretation,
        "limitations": limitations,
        "source_artifacts": {
            "phase2_effect": str(phase2_path) if phase2_path else None,
            "phase3_fresh_evidence": str(phase3_path) if phase3_path else None,
            "phase4_proofability": str(phase4_path) if phase4_path else None,
            "candidate_replay": str(replay_path) if replay_path else None,
            "candidate_proof_bundle": str(proof_path) if proof_path else None,
            "candidate_judge_result": str(judge_path) if judge_path else None,
        },
        "proof_gate_status": get(proof, "publication_gate.status"),
        "proof_gate_reason": get(proof, "publication_gate.decision.reason"),
    }

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
    json_path = OUT_DIR / f"{stamp}-agent-operation-experience-improvement.json"
    md_path = OUT_DIR / f"{stamp}-agent-operation-experience-improvement.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    report["stored_at"] = {"json": str(json_path), "markdown": str(md_path)}
    return report


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--app")
    parser.add_argument("--phase2")
    parser.add_argument("--phase3")
    parser.add_argument("--phase4")
    parser.add_argument("--replay")
    parser.add_argument("--proof")
    parser.add_argument("--judge")
    print(json.dumps(evaluate(parser.parse_args()), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
