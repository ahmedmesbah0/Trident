"""plot.py RESULT.json > threshold.svg. Validation sweep of the chosen model: recall and false alarms against the threshold."""
import json
import sys

r = json.load(open(sys.argv[1]))
sweep = [(float(t), v["ml"]["recall"], v["ml"]["fpr"]) for t, v in r["validation"][r["model"]].items()]
sweep.sort()
W, H, L, R, T, B = 760, 420, 60, 690, 92, 350
lo, hi = sweep[0][0], sweep[-1][0]
x = lambda t: L + (t - lo) / (hi - lo) * (R - L)
y = lambda v: B - v * (B - T)
INK, SOFT, GRID = "#191919", "#666666", "#e6e6e6"
SERIES = [("Recall", 1, "#257de0"), ("False alarm rate", 2, "#f47230")]
n = sum(c["windows"] for c in r["counts"] if c["split"] == "validation")
out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" font-family="Segoe UI, Arial, sans-serif" font-size="13" fill="{INK}">',
       f'<title>Validation recall and false alarm rate of the {r["model"]} model</title><rect width="{W}" height="{H}" fill="#ffffff"/>',
       f'<text x="{L}" y="28" font-size="17" font-weight="600">Threshold {r["threshold"]:.2f} keeps false alarms within {r["budget"]:.0%}</text>',
       f'<text x="{L}" y="48" fill="{SOFT}">{r["model"].capitalize()} model, {n} validation windows of the live lab</text>']
for i, (name, _, color) in enumerate(SERIES):
    out.append(f'<circle cx="{L + 5 + i * 90}" cy="70" r="5" fill="{color}"/><text x="{L + 16 + i * 90}" y="74">{name}</text>')
for v in (0, .25, .5, .75, 1):
    out.append(f'<line x1="{L}" x2="{R}" y1="{y(v)}" y2="{y(v)}" stroke="{GRID}"/><text x="{L - 10}" y="{y(v) + 4}" text-anchor="end" fill="{SOFT}">{v:.0%}</text>')
for t, *_ in sweep:
    out.append(f'<text x="{x(t):.1f}" y="{B + 20}" text-anchor="middle" fill="{SOFT}">{t:.2f}</text>')
out.append(f'<text x="{(L + R) / 2}" y="{B + 46}" text-anchor="middle" fill="{SOFT}">Threshold</text>')
c = x(r["threshold"])
out.append(f'<line x1="{L}" x2="{R}" y1="{y(r["budget"])}" y2="{y(r["budget"])}" stroke="{SOFT}" stroke-width="1.5" stroke-dasharray="6 4"/><text x="{R + 6}" y="{y(r["budget"]) + 1}" fill="{SOFT}">Limit {r["budget"]:.0%}</text>')
out.append(f'<line x1="{c}" x2="{c}" y1="{T}" y2="{B}" stroke="{SOFT}" stroke-width="1.5" stroke-dasharray="6 4"/>')
for name, k, color in SERIES:
    out.append(f'<polyline fill="none" stroke="{color}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" points="{" ".join(f"{x(s[0]):.1f},{y(s[k]):.1f}" for s in sweep)}"/>')
    out += [f'<circle cx="{x(s[0]):.1f}" cy="{y(s[k]):.1f}" r="5" fill="{color}" stroke="#ffffff" stroke-width="2"><title>{name} {s[k]:.1%} at {s[0]:.2f}</title></circle>' for s in sweep]
    v = next(s[k] for s in sweep if s[0] == r["threshold"])
    out.append(f'<text x="{c + 10:.1f}" y="{y(v) - 10:.1f}" font-weight="600">{v:.1%}</text>')
print("\n".join(out) + "\n</svg>")
