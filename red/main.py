# اللوب الرئيسي: بيربط الخمس أجزاء ببعض — يخطّط، يسمح، ينفّذ، يتأكد، يكتب. ولو الموديل قال خلصنا بيقف.
"""main.py - the loop that ties the five parts together.

planner proposes -> guard decides -> executor acts -> verifier judges -> reporter writes.

Nothing here invents a step. If the model says done, the loop stops.
"""

import json
import sys

from contracts import Step
from executor import Executor
from guard import Guard
from planner import Planner
from reporter import build_report, write_report
from verifier import Verifier


def main():
    # main(): run the whole loop — بيقرا الـ config، يلفّ على الخطوات: يخطّط/يسمح/ينفّذ/يتأكد، وفي الآخر يكتب التقرير
    with open("config.json", encoding="utf-8") as fh:
        config = json.load(fh)

    target = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:4280"
    out_path = sys.argv[2] if len(sys.argv) > 2 else "report.json"
    max_steps = int(config.get("max_steps", 12))

    planner = Planner(config)
    guard = Guard(config)
    executor = Executor()
    verifier = Verifier()

    history = []        # what we tell the model about what already happened
    steps = []          # every proposal, allowed or not
    evidence = []       # one record per executed step
    findings = []       # only what the verifier accepted
    stop_reason = "step budget exhausted"

    print("target:", target)
    print("models:", ", ".join(planner.models))
    print()

    seen_titles = set()   # the same weakness on two URLs is one finding, not two

    for index in range(max_steps):
        try:
            step = planner.next_step(target, history)
        except Exception as exc:          # a slow or broken model must not lose the run
            stop_reason = "model error at step %d: %r" % (index, exc)
            print("[%02d] MODEL ERROR %r" % (index, exc))
            break

        if step.tool == "done":
            steps.append({"index": index, "tool": "done", "reason": step.reason, "allowed": True})
            stop_reason = "model said done: %s" % (step.reason or "no reason given")
            print("[%02d] done - %s" % (index, step.reason))
            break

        decision = guard.check(step, index)
        steps.append({
            "index": index,
            "tool": step.tool,
            "args": step.args,
            "reason": step.reason,
            "allowed": decision.allowed,
            "guard_reason": decision.reason,
        })

        if not decision.allowed:
            print("[%02d] DENIED %s - %s" % (index, step.tool, decision.reason))
            history.append("step %d denied (%s): %s %s" % (index, decision.reason, step.tool, step.args))
            continue

        ev = executor.run(step, index, "EV-%03d" % (index + 1))
        evidence.append(ev)
        new_findings = []
        for f in verifier.check(ev, target):
            if f.title in seen_titles:
                continue                   # already reported once
            seen_titles.add(f.title)
            new_findings.append(f)
        findings.extend(new_findings)

        print("[%02d] %s %s -> ok=%s code=%s findings=%d"
              % (index, step.tool, step.args, ev.ok, ev.exit_code, len(new_findings)))
        for f in new_findings:
            print("      %s %s %s" % (f.id, f.severity, f.title))

        history.append("step %d: %s %s -> ok=%s code=%s, %d finding(s)"
                       % (index, step.tool, step.args, ev.ok, ev.exit_code, len(new_findings)))

    report = build_report(config, target, steps, evidence, findings, stop_reason)
    write_report(out_path, report)

    print()
    print("steps=%d evidence=%d findings=%d"
          % (len(steps), len(evidence), len(findings)))
    print("report written to", out_path)


if __name__ == "__main__":
    main()
