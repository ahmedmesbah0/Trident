from pathlib import Path
import json, subprocess, wave
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.utils import simpleSplit
from reportlab.lib.colors import HexColor
from PIL import Image
import pypdfium2 as pdf
import imageio_ffmpeg

out = Path("release")
run = "20261213T123938Z"


def data(n):
    # data(): evidence path — بيحدد مجلد الأدلة حسب رقم الاختبار والتشغيل
    return Path("evidence", f"T-{n:04}", run)


navy = "#112941"
teal = "#006960"
gray = "#425c71"
c = Canvas(str(out / "Blue.pdf"), pagesize=(960, 540))
c.setTitle("TRIDENT Blue | CNC 411 fixture review")


def box(x, y, w, h, color):
    # box(): filled rectangle — بيرسم مستطيل باللون والمقاسات المطلوبة
    c.setFillColor(HexColor(color))
    c.rect(x, 540 - y - h, w, h, stroke=0, fill=1)


def line(x, y, t, size=16, color=navy, bold=False):
    # line(): single line — بيتأكد إن السطر داخل حدود الصفحة وبيرسمه بالخط المحدد
    f = "Helvetica-Bold" if bold else "Helvetica"
    assert x + c.stringWidth(t, f, size) < 944, t
    c.setFillColor(HexColor(color))
    c.setFont(f, size)
    c.drawString(x, 540 - y, t)


def page(n, title, section):
    # page(): page header — بيجهّز الصفحة وبيضيف العنوان واسم القسم
    if n > 1:
        c.showPage()
    box(0, 0, 960, 540, "#f5f8fa")
    box(0, 0, 960, 6, teal)
    line(40, 38, "TRIDENT    /    CNC 411     +     BLUE TEAM", 13, teal, True)
    line(650, 38, f"FIXTURE REVIEW     /     {section}", 13, gray, True)
    line(40, 91, title, 31, navy, True)
    box(40, 493, 880, 1, "#c4d2da")
    line(
        40,
        518,
        "13 DEC 2026     /     653a436     /     SYNTHETIC DATA     /     PEER REVIEW PENDING",
        11,
        gray,
        True,
    )
    line(873, 518, f"0{n} / 09", 11, teal, True)


def text(x, y, w, title, body, size=16):
    # text(): wrapped text — بيرسم العنوان وبيوزّع النص على سطور حسب العرض المتاح
    line(x, y, title, 17, teal, True)
    for i, t in enumerate(simpleSplit(body, "Helvetica", size, w)):
        assert y + 26 + i * (size + 5) < 489, t
        line(x, y + 26 + i * (size + 5), t, size, gray)


def table(x, y, widths, rows, h=31):
    # table(): table layout — بيرسم صفوف الجدول حسب عرض كل عمود وارتفاع الصف
    for j, row in enumerate(rows):
        pos = x
        box(
            x,
            y,
            sum(widths),
            h,
            navy if j == 0 else ("#e2edef" if j % 2 else "#ffffff"),
        )
        for s, w in zip(row, widths):
            assert c.stringWidth(str(s), "Helvetica-Bold", 14) < w - 12, s
            line(pos + 8, y + h * 0.69, str(s), 14, "#ffffff" if not j else navy, not j)
            pos += w
        y += h


page(1, "From a log record to a recovery receipt", "OVERVIEW")
box(40, 122, 880, 104, navy)
for x, n, t in [
    (60, "3", "scenarios in the inbox"),
    (340, "108 / 120", "positives caught by rules"),
    (635, "0 / 120", "positives caught by ML"),
]:
    line(x, 174, n, 36, "#ffffff", True)
    line(x, 204, t, 16, "#acdcd4")
text(
    40,
    270,
    405,
    "What the exercise establishes",
    "A standalone service can replay ordered signals, explain an alert, record a human decision and deliver a revision to a local receiver. The model missed every positive at the selected threshold.",
)
text(
    495,
    270,
    415,
    "Scope and attribution",
    "The proposed roles cover infrastructure, collection and integration. Individual contributions, names and IDs require team verification and stay out of this repository. Codex generated the implementation, tests and draft report. Narration uses synthetic speech.",
)
page(2, "Blue can start with both peers offline", "DESIGN")
for x, label in [
    (40, "Exported records"),
    (275, "Blue service"),
    (510, "SQL ledger"),
    (745, "Mock GRC"),
]:
    box(x, 121, 175, 53, navy)
    line(x + 11, 153, label, 16, "#ffffff", True)
    if x < 745:
        line(x + 188, 154, "->", 21, teal, True)
text(
    40,
    216,
    408,
    "A  /  Normalize at the boundary",
    "Windows, Linux and perimeter adapters preserve time and provenance. Reject missing identity or ambiguous time. Separate tags and truth labels before scoring. Store raw fixture records once.",
)
text(
    495,
    216,
    413,
    "Isolation and identity",
    "Only the console publishes a loopback port. Blue and PostgreSQL share an internal network. Analyst, approver, admin and peer credentials are distinct. No physical source is connected.",
)
table(
    40,
    367,
    [180, 140, 150, 170, 240],
    [
        ["Profile", "Tier", "MTD", "RPO", "Lookup time"],
        ["lab-linux", "2", "120 min", "30 min", "24.7 ms over local HTTP"],
    ],
)
line(
    40,
    465,
    "The local profile meets the 500 ms target in this run. Remote latency and freshness still need testing.",
    15,
    gray,
)
for n, title, img, heading, body, control, desc in [
    (
        3,
        "Two feeds establish the network sequence",
        "NET",
        "T1071.004  /  DNS",
        "The first event carries a high-entropy DNS value. A second vendor observes the same source and asset within one minute. The rule requires that order.",
        "Visibility check",
        "Ordinary DNS and unrelated hosts fail the rule. Missing visibility forces review. The fixture console holds the tier-four restriction.",
    ),
    (
        4,
        "A session follows repeated logon failures",
        "WIN",
        "T1110.003  /  Authentication",
        "Map Security 4625 and 4624 to failure and session. Collect process, registry and WMI context from Sysmon exports. Missing users stay unknown.",
        "What this can establish",
        "The sample follows one account. A spray across multiple accounts remains unproven. An AD account change requires approval, and the DC is protected.",
    ),
    (
        5,
        "A scheduler event precedes a new job",
        "LIN",
        "T1053  /  Scheduled activity",
        "Merge Linux audit fragments by host and serial. Keep parent, service and socket context when supplied. A routine backup is the control.",
        "Evidence before approval",
        "Each score difference sets one input to zero. The template cites event IDs and lab notes. The verified two-step chain joins by run and asset after detection.",
    ),
]:
    page(n, title, "CASE " + str(n - 2))
    c.drawImage(str(data(3) / (img + ".png")), 40, 60, width=486, height=367)
    text(556, 143, 355, heading, body)
    text(556, 320, 355, control, desc)
page(6, "The chosen threshold missed every positive", "EVALUATION")
text(
    40,
    133,
    880,
    "B  /  Use ordered rules alongside an anomaly baseline",
    "Fit 80 Isolation Forest trees on 120 benign windows. Each split has 40 positive and 40 benign windows per platform. Seed 411 keeps runs disjoint. Inputs are failures, unique users, DNS entropy and unusual jobs.",
)
table(
    40,
    215,
    [105, 90, 90, 125],
    [
        ["Cutoff", "TP", "FP", "Model FPR"],
        ["0.45", 120, 77, "64.2%"],
        ["0.58", 80, 28, "23.3%"],
        ["0.60", 40, 15, "12.5%"],
        ["0.65", 0, 0, "0%"],
    ],
)
table(
    472,
    215,
    [111, 55, 64, 52, 64, 62],
    [
        ["Test", "TP", "TN", "FP", "FN", "F1"],
        ["Rules", 108, 120, 0, 12, ".947"],
        ["Model", 0, 120, 0, 120, "0.00"],
        ["Either", 108, 120, 0, 12, ".947"],
    ],
)
text(
    40,
    401,
    409,
    "Validation budget of 5%",
    "Of seven cutoffs, 0.62 and 0.65 passed. The higher tied cutoff won. No model action is enabled.",
    14,
)
text(
    472,
    375,
    433,
    "Held-out performance",
    "Rules and combined detection reached 100% precision, 90% recall and 95% accuracy. Model accuracy was 50%, recall 0% and precision undefined. All three had zero false positives.",
    14,
)
page(7, "Approval binds one intent to one target", "RESPONSE")
text(
    40,
    135,
    870,
    "C  /  Keep decisions independent of driver details",
    "A common recorder represents Cisco, FortiGate, Windows Firewall, AD and Linux. A signed decision covers the actor, target, driver, policy version, expiry and alert. No real control plane is connected.",
)
table(
    40,
    220,
    [345, 215, 320],
    [
        ["First matching condition", "Policy result", "Fixture observation"],
        ["Protected or out of scope", "Deny", "Zero changes"],
        ["Stale, uncertain or missing evidence", "Hold", "Zero changes"],
        [
            "Tier 1 or 2, or high impact",
            "Request approval",
            "First POST 303, replay 409",
        ],
        [
            "Reversible tier 3 or 4 at cutoff",
            "Allow in test policy",
            "Held in the console",
        ],
    ],
)
text(
    40,
    413,
    870,
    "Readback and recovery",
    "Five simulated intents restored their prior state. Timeout and lost readback required reconciliation. This checks recorder logic only. Live service interruption and independent readback remain unmeasured.",
    15,
)
page(8, "The outbox preserves an incident across retries", "EXCHANGE")
text(
    40,
    135,
    872,
    "D  /  Join verified evidence after prediction",
    "API-01 supplies tier and continuity targets. API-02 records exercise tags separately. API-03 accepts an attested JSON or SARIF fixture. API-04 uses incident ID plus revision to deduplicate delivery.",
)
table(
    40,
    223,
    [275, 195, 195, 215],
    [
        ["Historical sample", "Detection", "Containment", "Recovery"],
        ["UTC on 1 December 2026", "10:00:10", "10:00:40", "10:01:40"],
        [
            "Seconds from reference",
            "10 from start",
            "30 from detection",
            "90 from detection",
        ],
    ],
)
text(
    40,
    357,
    403,
    "Delivery and conflict",
    "One completed sample per interval. The retry got HTTP 200 after a lost receipt. Changed content on the same revision returned 409. Missing times stay null.",
    15,
)
text(
    494,
    357,
    420,
    "Mitigation evidence",
    "Require a matching chain, authorized reassessment, blocked outcome and healthy control. Missing proof stays unresolved. The test uses synthetic flags.",
    15,
)
page(9, "What remains before a witnessed release", "REPRODUCTION")
table(
    40,
    117,
    [203, 149, 162, 202, 164],
    [
        ["500 fixture rows", "CPU ms", "ms per row", "Peak Python bytes", "Stored"],
        ["Linux off / on", "15.6 / 78.1", ".026 / .178", "2,709 / 39,281", "0 / 500"],
        ["Windows off / on", "15.6 / 93.8", ".027 / .184", "2,590 / 22,875", "0 / 500"],
    ],
)
text(
    40,
    252,
    410,
    "Reproduce locally",
    "Python 3.14, FastAPI 0.168, scikit-learn 1.10 and PostgreSQL 17. Deploy the live lab with bash lab/ct/response-deploy.sh (systemd on blue-soc). DB_PASSWORD and BLUE_SECRET stay local.",
    15,
)
text(
    495,
    252,
    410,
    "Read the measurements carefully",
    "The off path decodes JSON only. The on path also normalizes and stores it. These numbers exclude real host collection and disk commit. Filter source fields and measure live loss before increasing coverage.",
    15,
)
text(
    40,
    400,
    870,
    "Release gates",
    "GET /api/v1/assets/profile?asset_id=<UUID> starts the trace. Repeat on approved VMs with real peers. Test the local model, verify health independently and record instructor and peer decisions before tagging.",
    15,
)
c.save()
doc = pdf.PdfDocument(str(out / "Blue.pdf"))
assert len(doc) == 9
ff = imageio_ffmpeg.get_ffmpeg_exe()
sheet = Image.new("RGB", (960, 540))
for i, p in enumerate(doc, 1):
    im = p.render(scale=2).to_pil()
    stem = "local/page" + str(i)
    im.save(stem + ".png")
    sheet.paste(im.resize((320, 180)), (((i - 1) % 3) * 320, ((i - 1) // 3) * 180))
    with wave.open(stem + ".wav") as w:
        duration = w.getnframes() / w.getframerate()
    subprocess.run(
        [
            ff,
            "-loglevel",
            "error",
            "-y",
            "-loop",
            "1",
            "-framerate",
            "2",
            "-i",
            stem + ".png",
            "-i",
            stem + ".wav",
            "-t",
            str(duration),
            "-c:v",
            "libx264",
            "-preset",
            "veryfast",
            "-tune",
            "stillimage",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            stem + ".mp4",
        ],
        check=True,
    )
sheet.save("local/sheet.png")
Path("local/list.txt").write_text(
    "".join(f"file 'page{i}.mp4'\n" for i in range(1, 10))
)
subprocess.run(
    [
        ff,
        "-loglevel",
        "error",
        "-y",
        "-f",
        "concat",
        "-i",
        "local/list.txt",
        "-c",
        "copy",
        "-movflags",
        "+faststart",
        "release/Blue.mp4",
    ],
    check=True,
)
