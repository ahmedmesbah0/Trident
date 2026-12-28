"""Regulatory knowledge, document parsing, mapping, gap analysis and policy generation (SRS M08, M09).

Pure functions plus seed data, no database and no network. Everything here is deterministic custom code: BM25, and
mappings derived from tagged obligations and numeric parameters, never from similarity alone. rag.py adds the search by
meaning, advisor.py and assist.py add the LLM on top.

Seed clauses are short paraphrases written for this project, not the licensed text of the standards. They carry
`citation` so a reviewer can check the original. Egypt PDPL article numbers are not verified yet and are marked so.
"""

import base64
import io
import math
import re
import zipfile
import zlib
from collections import Counter
from xml.etree import ElementTree

FRAMEWORKS = {
    "ISO27001": "ISO/IEC 27001:2022", "ISO42001": "ISO/IEC 42001:2023", "PCI-DSS": "PCI DSS v4.0",
    "GDPR": "GDPR (EU 2016/679)", "NIST80053": "NIST SP 800-53 Rev. 5", "NIST80030": "NIST SP 800-30 Rev. 1",
    "PDPL": "Egypt PDPL (Law No. 151 of 2020)",
}
FACETS = {
    "access_control": ["access control", "least privilege", "account management", "authoriz", "need to know", "privileged"],
    "authentication": ["authenticat", "multi-factor", "multifactor", "mfa", "password", "credential"],
    "logging": ["audit log", "event log", "logging", "audit record", "log record"],
    "retention": ["retain", "retention", "retained", "erase", "erasure", "delete", "no longer than", "storage limitation"],
    "monitoring": ["monitor", "anomal", "review of log", "review log", "detect"],
    "incident_response": ["incident"],
    "breach_notification": ["breach"],
    "vulnerability_mgmt": ["vulnerabilit", "patch"],
    "backup": ["backup", "back-up"],
    "continuity": ["continuity", "disaster", "recovery"],
    "risk_assessment": ["risk assessment", "assess risk", "risk treatment", "risk analysis"],
    "encryption": ["encrypt", "cryptograph"],
    "network_security": ["firewall", "network security", "boundary", "segmentation"],
    "data_minimization": ["minimi", "necessary for the purpose", "adequate, relevant"],
    "data_subject_rights": ["erasure", "right to be forgotten", "data subject", "right of access"],
    "ai_governance": ["artificial intelligence", "ai system", "ai model", "machine learning"],
    "asset_inventory": ["inventory of", "asset register"],
    "policy": ["policy", "policies"],
    "secure_development": ["secure development", "code review", "software development"],
    "testing": ["penetration test", "pentest", "security testing"],
}
AI_ORIGIN = "AI suggestion"  # counts for coverage, gaps and traces only after a person confirmed it
RELATIONS = ("Equivalent", "Overlapping", "Partially Overlapping", "Framework-Specific")
STOP = set("""the a an of to and or in for on be is are shall must that with by as at from this it its any all
am was were been do does did have has had can could may might should will would i we us our you your they them their he she his her
who whom whose what which when where why how if then than so not no there here these those into about once out up under need""".split())


def tokens(text):
    # tokens(): split into words — بيقسّم النص لكلمات ويشيل كلمات الوقف والحروف القصيرة
    return [t for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in STOP and len(t) > 1]


def tag_facets(text):
    # tag_facets(): tag topics — بيعلّم البند بالمواضيع اللي فيه حسب كلمات مفتاحية
    low = text.lower()
    found = {f for f, words in FACETS.items() if any(w in low for w in words)}
    if "breach" in low and not re.search(r"notif|report|inform", low):
        found.discard("breach_notification")
    return sorted(found)


_UNIT_HOURS = {"hour": 1, "hours": 1, "day": 24, "days": 24, "week": 168, "weeks": 168}
_UNIT_DAYS = {"day": 1, "days": 1, "week": 7, "weeks": 7, "month": 30, "months": 30, "year": 365, "years": 365}


def extract_params(text):
    """Numeric obligations found in clause text as {key: [operator, value]}."""
    # extract_params(): numeric obligations — بيطلّع الأرقام الملزمة زي مهلة الإبلاغ ومدة الحفظ
    low = text.lower()
    out = {}
    m = re.search(r"within\s+(\d+)\s*(hours?|days?)", low)
    if m and "breach" in low:
        out["breach_notify_hours"] = ["<=", int(m.group(1)) * _UNIT_HOURS[m.group(2)]]
    m = re.search(r"(?:at least|minimum of|for)\s+(\d+)\s*(days?|weeks?|months?|years?)", low)
    if m and re.search(r"retain|retention|log", low) and "patch" not in low:
        out["log_retention_days"] = [">=", int(m.group(1)) * _UNIT_DAYS[m.group(2)]]
    m = re.search(r"patch\w*[^.]{0,80}within\s+(\d+)\s*(days?|weeks?|months?)", low)
    if m:
        out["patch_critical_days"] = ["<=", int(m.group(1)) * _UNIT_DAYS[m.group(2)]]
    if re.search(r"multi-?factor|\bmfa\b", low):
        out["mfa_coverage_pct"] = [">=", 100]
    return out


def direction_of(text):
    # direction_of(): retain or delete — بيحدّد البند عايز يحتفظ بالداتا ولا يمسحها
    low = text.lower()
    if re.search(r"erase|erasure|delete|no longer than|no longer necessary|storage limitation", low):
        return "delete"
    if re.search(r"retain|retention|preserve|at least \d+", low) and re.search(r"log|record|audit", low):
        return "retain"
    return None


def check_param(requirement, actual):
    """Return 'met', 'gap' or 'unmeasured'."""
    # check_param(): compare value — بيقارن القيمة بالمطلوب ويقول متحقّق ولا فيه فجوة
    if actual is None:
        return "unmeasured"
    op, want = requirement
    try:
        ok = {"<=": actual <= want, ">=": actual >= want, "==": actual == want}[op]
    except (TypeError, KeyError):
        return "unmeasured"
    return "met" if ok else "gap"


# ---- BM25 retrieval -------------------------------------------------------------------------------------------------

def bm25(query, docs, k1=1.5, b=0.75):
    """docs: {id: text}. Returns [(id, score)] best first, zero scores dropped."""
    # bm25(): keyword ranking — بيرتّب المستندات حسب صلة الكلمات بالبحث
    q = tokens(query)
    toks = {i: tokens(t) for i, t in docs.items()}
    if not q or not toks:
        return []
    avg = sum(len(t) for t in toks.values()) / len(toks) or 1
    df = Counter(w for t in toks.values() for w in set(t))
    n = len(toks)
    out = []
    for i, t in toks.items():
        tf = Counter(t)
        score = 0.0
        for w in set(q):
            if w in tf:
                idf = math.log(1 + (n - df[w] + 0.5) / (df[w] + 0.5))
                score += idf * tf[w] * (k1 + 1) / (tf[w] + k1 * (1 - b + b * len(t) / avg))
        if score > 0:
            out.append((i, round(score, 4)))
    return sorted(out, key=lambda x: (-x[1], x[0]))


# ---- document parsing -------------------------------------------------------------------------------------------------

def _pdf_string(raw):
    # _pdf_string(): decode PDF string — بيفك ترميز النص السداسي أو المحارف الخاصة
    if raw.startswith(b"<"):
        h = re.sub(rb"\s", b"", raw[1:-1])
        h += b"0" * (len(h) % 2)
        return bytes.fromhex(h.decode()).decode("latin-1")
    body = raw[1:-1]
    body = re.sub(rb"\\([nrtbf()\\])", lambda m: {b"n": b"\n", b"r": b"\r", b"t": b"\t", b"b": b"", b"f": b""}.get(m.group(1), m.group(1)), body)
    body = re.sub(rb"\\([0-7]{1,3})", lambda m: bytes([int(m.group(1), 8) & 255]), body)
    return body.decode("latin-1")


def pdf_pages(data):
    """Minimal text extraction for simple PDFs (Flate or plain streams, standard fonts). Returns a list of page texts.

    Uses pypdf when installed. Object streams, scanned pages and CID fonts are not supported and raise ValueError.
    """
    # pdf_pages(): extract text — بيطلّع نص صفحات الـ PDF البسيطة
    pages = []
    try:
        from pypdf import PdfReader
        pages = [(p.extract_text() or "") for p in PdfReader(io.BytesIO(data)).pages]
    except Exception:
        pass  # pypdf missing or unable to read: use the built-in extractor below
    if any(p.strip() for p in pages):
        return pages
    if not data.startswith(b"%PDF"):
        raise ValueError("Not a PDF file")
    objs = {int(m.group(1)): m.group(2) for m in re.finditer(rb"(\d+)\s+\d+\s+obj(.*?)endobj", data, re.S)}
    if any(b"/ObjStm" in o for o in objs.values()):
        raise ValueError("PDF uses compressed object streams. Upload the text version of the document")

    def stream(obj):
        # stream(): get stream bytes — بيستخرج البيانات وبيفك ضغطها لو مضغوطة بالطريقة المدعومة
        m = re.search(rb"stream\r?\n(.*?)\r?\nendstream", obj, re.S)
        if not m:
            return b""
        raw = m.group(1)
        if b"/FlateDecode" in obj.split(b"stream", 1)[0]:
            try:
                return zlib.decompress(raw)
            except zlib.error:
                raise ValueError("Damaged PDF stream")
        return raw

    pages = []
    for num in sorted(objs):
        head = objs[num].split(b"stream", 1)[0]
        if not re.search(rb"/Type\s*/Page\b", head):
            continue
        refs = []
        m = re.search(rb"/Contents\s*\[(.*?)\]", head, re.S)
        refs = re.findall(rb"(\d+)\s+0\s+R", m.group(1)) if m else re.findall(rb"/Contents\s+(\d+)\s+0\s+R", head)
        text = []
        for r in refs:
            content = stream(objs.get(int(r), b""))
            for block in re.findall(rb"BT(.*?)ET", content, re.S):
                for op in re.finditer(rb"(\[(?:\\.|[^\]])*\]|\((?:\\.|[^)])*\)|<[0-9A-Fa-f\s]*>)\s*(TJ|Tj|'|\")|\bT\*|\bTd\b|\bTD\b", block):
                    if op.group(2):
                        arg = op.group(1)
                        if arg.startswith(b"["):
                            text.append("".join(_pdf_string(s) for s in re.findall(rb"\((?:\\.|[^)])*\)|<[0-9A-Fa-f\s]*>", arg)))
                        else:
                            text.append(_pdf_string(arg))
                        if op.group(2) in (b"'", b'"'):
                            text.append("\n")
                    else:
                        text.append("\n")
        pages.append("".join(text))
    if not pages or not any(p.strip() for p in pages):
        raise ValueError("No extractable text. Scanned or font-encoded PDFs need OCR or the text version")
    garbage = sum(1 for p in pages for c in p if ord(c) < 9 or 13 < ord(c) < 32)
    if garbage > 0.02 * sum(len(p) for p in pages):
        raise ValueError("PDF text uses an unsupported encoding. Upload the text version of the document")
    return pages


_HEAD = re.compile(r"^\s*(?:(Article|Section|Clause|Requirement|Regulation|Control)\s+([0-9][\w.\-()]*)|([0-9]+(?:\.[0-9]+){1,3})\s+(?=[A-Z]))\s*[:.\-–]?\s*(.*)$")
_NORMATIVE = re.compile(r"\b(shall|must|is required|are required|should|is prohibited|must not|shall not)\b", re.I)


def split_clauses(pages):
    """pages: list of text. Returns clauses with article citation and page, in document order."""
    # split_clauses(): parse clauses — بيقسّم النص لبنود كل واحد بعنوانه ورقم مادته
    clauses, cur = [], None
    for pno, page in enumerate(pages, 1):
        for line in page.splitlines():
            m = _HEAD.match(line)
            if m:
                if cur:
                    clauses.append(cur)
                ref = (m.group(1) + " " + m.group(2)) if m.group(1) else m.group(3)
                cur = dict(ref=ref, title=m.group(4).strip()[:160], text=[m.group(4).strip()], page=pno)
            elif cur and line.strip():
                cur["text"].append(line.strip())
    if cur:
        clauses.append(cur)
    out = []
    for c in clauses:
        text = " ".join(t for t in c["text"] if t)
        if not text:
            continue
        out.append(dict(ref=c["ref"], title=c["title"] or text[:80], text=text, page=c["page"],
                        obligation=bool(_NORMATIVE.search(text)), facets=tag_facets(text),
                        params=extract_params(text), direction=direction_of(text)))
    return out


def docx_pages(data):
    """Paragraph text of a Word file. Word stores no page numbers, so only explicit page breaks split pages."""
    # docx_pages(): read DOCX — بيقرا فقرات ملف الـ Word ويقسّمها صفحات عند فواصل الصفحة
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            info = z.getinfo("word/document.xml")
            if info.file_size > 20_000_000:
                raise ValueError("Document text is too large")
            xml = z.read(info).decode("utf-8")
    except (zipfile.BadZipFile, KeyError, UnicodeDecodeError):
        raise ValueError("Not a readable DOCX file")
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise ValueError("DOCX with entity declarations is refused")
    w, out = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}", []
    for p in ElementTree.fromstring(xml).iter(w + "p"):
        for n in p.iter():
            if n.tag == w + "t":
                out.append(n.text or "")
            elif n.tag == w + "tab":
                out.append(" ")
            elif n.tag == w + "br":
                out.append("\f" if n.get(w + "type") == "page" else "\n")
        out.append("\n")
    return "".join(out).split("\f")


def read_document(name, content_b64):
    # read_document(): dispatch by type — بيعرف نوع الملف ويبعته للقارئ المناسب
    data = base64.b64decode(content_b64, validate=True)
    if len(data) > 5_000_000:
        raise ValueError("Document is larger than 5 MB")
    if data.startswith(b"%PDF"):
        return pdf_pages(data)
    if data.startswith(b"PK"):
        return docx_pages(data)
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("Only PDF, DOCX or UTF-8 text documents are supported")
    return text.split("\f") if "\f" in text else [text]


# ---- seed knowledge base ----------------------------------------------------------------------------------------------

def C(fw, ref, title, text, facets, params=None, direction=None, status="curated summary"):
    # C(): seed clause — بيبني بند جاهز في قاعدة المعرفة بكل بياناته
    return dict(id=f"{fw}:{ref}", fw=fw, ref=ref, title=title, text=text, facets=facets, params=params or {}, direction=direction,
                page=None, source="seed", citation=f"{FRAMEWORKS[fw]}, {ref}", citation_status=status)


PDPL_NOTE = "article number not yet verified against the Official Gazette"
CLAUSES = [
    C("ISO27001", "6.1.2", "Information security risk assessment", "The organisation defines and applies a repeatable risk assessment process with risk criteria, identifies risks and owners, and evaluates likelihood and consequence.", ["risk_assessment"]),
    C("ISO27001", "A.5.1", "Policies for information security", "Management approves an information security policy and topic policies, publishes them to staff and reviews them at planned intervals.", ["policy"]),
    C("ISO27001", "A.5.9", "Inventory of information and other assets", "Assets and their owners are identified and kept in an inventory.", ["asset_inventory"]),
    C("ISO27001", "A.5.15", "Access control", "Rules for physical and logical access are set on business and security needs and enforced with least privilege.", ["access_control"]),
    C("ISO27001", "A.5.24", "Incident management planning and preparation", "Roles, processes and communication are planned and prepared for information security incidents.", ["incident_response"]),
    C("ISO27001", "A.5.26", "Response to information security incidents", "Incidents are responded to using documented procedures, with containment, eradication and recovery.", ["incident_response"]),
    C("ISO27001", "A.5.30", "ICT readiness for business continuity", "ICT readiness is planned and tested against business continuity objectives.", ["continuity"]),
    C("ISO27001", "A.8.5", "Secure authentication", "Authentication technologies and procedures are implemented according to access restrictions and the topic policy.", ["authentication"]),
    C("ISO27001", "A.8.8", "Management of technical vulnerabilities", "Information about technical vulnerabilities is obtained, exposure is evaluated and appropriate measures are taken.", ["vulnerability_mgmt"]),
    C("ISO27001", "A.8.13", "Information backup", "Backup copies are maintained and tested regularly according to the agreed backup policy.", ["backup"]),
    C("ISO27001", "A.8.15", "Logging", "Logs recording activities, exceptions and events are produced, stored, protected and analysed.", ["logging"]),
    C("ISO27001", "A.8.16", "Monitoring activities", "Networks, systems and applications are monitored for anomalous behaviour and appropriate action is taken.", ["monitoring"]),
    C("ISO27001", "A.8.20", "Networks security", "Networks and network devices are secured, managed and controlled.", ["network_security"]),
    C("ISO27001", "A.8.24", "Use of cryptography", "Rules for effective use of cryptography, including key management, are defined and implemented.", ["encryption"]),
    C("ISO42001", "5.2", "AI policy", "Top management establishes an AI policy appropriate to the purpose of the organisation and commits to responsible AI.", ["ai_governance", "policy"]),
    C("ISO42001", "6.1.2", "AI risk assessment", "The organisation defines a process to identify, analyse and evaluate risks of AI systems, including impact on individuals.", ["ai_governance", "risk_assessment"]),
    C("ISO42001", "8.4", "AI system impact assessment", "Impacts of AI systems on individuals and society are assessed at planned intervals and when changes occur.", ["ai_governance", "risk_assessment"]),
    C("ISO42001", "A.6", "AI system life cycle", "Responsible design, development, verification, deployment and monitoring of AI systems are defined.", ["ai_governance", "secure_development"]),
    C("ISO42001", "A.7", "Data for AI systems", "Data used by AI systems is managed for quality, provenance and preparation, and is limited to what the purpose needs.", ["ai_governance", "data_minimization"]),
    C("ISO42001", "A.9", "Use of AI systems", "AI systems are used responsibly and as intended, with human oversight and defined limits on autonomy.", ["ai_governance", "access_control"]),
    C("PCI-DSS", "1.2", "Network security controls configured and maintained", "Network security controls are configured, reviewed and maintained between trusted and untrusted networks.", ["network_security"]),
    C("PCI-DSS", "3.5", "Primary account number is secured wherever stored", "Stored primary account numbers are rendered unreadable using strong cryptography.", ["encryption"]),
    C("PCI-DSS", "6.3.3", "Security patches", "Critical security patches are installed within one month of release, and others within a risk-based period.", ["vulnerability_mgmt"], {"patch_critical_days": ["<=", 30]}),
    C("PCI-DSS", "8.4.2", "MFA for access into the cardholder data environment", "Multi-factor authentication is required for all access into the cardholder data environment.", ["authentication"], {"mfa_coverage_pct": [">=", 100]}),
    C("PCI-DSS", "10.2", "Audit logs are implemented", "Audit logs capture user access, privileged actions, authentication failures and changes to logs, with time and identity.", ["logging"]),
    C("PCI-DSS", "10.5.1", "Audit log history is retained", "Audit log history is retained for at least 12 months, with the most recent three months immediately available for analysis.", ["logging", "retention"], {"log_retention_days": [">=", 365]}, "retain"),
    C("PCI-DSS", "11.4", "External and internal penetration testing", "Penetration testing is performed at least once every 12 months and after significant change, with exploitable findings corrected and retested.", ["testing", "vulnerability_mgmt"]),
    C("PCI-DSS", "12.10", "Incident response plan", "A documented incident response plan is ready to be activated, tested annually and staffed 24/7.", ["incident_response"]),
    C("GDPR", "Art. 5(1)(c)", "Data minimisation", "Personal data must be adequate, relevant and limited to what is necessary for the purposes of processing.", ["data_minimization"]),
    C("GDPR", "Art. 5(1)(e)", "Storage limitation", "Personal data is kept in identifiable form no longer than necessary for the purposes of processing.", ["retention", "data_minimization"], direction="delete"),
    C("GDPR", "Art. 17", "Right to erasure", "The data subject has the right to obtain erasure of personal data without undue delay when a ground applies, subject to legal retention duties.", ["data_subject_rights", "retention"], direction="delete"),
    C("GDPR", "Art. 22", "Automated individual decision-making", "A data subject has the right not to be subject to a decision based solely on automated processing with legal or similarly significant effect.", ["ai_governance", "data_subject_rights"]),
    C("GDPR", "Art. 25", "Data protection by design and by default", "The controller implements measures such as minimisation at design time and by default.", ["data_minimization"]),
    C("GDPR", "Art. 32", "Security of processing", "Controller and processor implement appropriate measures such as encryption, resilience, restoration of availability and regular testing.", ["encryption", "access_control", "backup", "testing"]),
    C("GDPR", "Art. 33", "Notification of a personal data breach to the authority", "The controller notifies the supervisory authority of a personal data breach without undue delay and where feasible within 72 hours of becoming aware.", ["breach_notification", "incident_response"], {"breach_notify_hours": ["<=", 72]}),
    C("GDPR", "Art. 35", "Data protection impact assessment", "A data protection impact assessment is carried out before processing likely to result in high risk, including new technologies.", ["risk_assessment", "ai_governance"]),
    C("NIST80053", "AC-2", "Account management", "Accounts are created, enabled, reviewed and disabled under defined authorisation.", ["access_control"]),
    C("NIST80053", "AU-2", "Event logging", "Events to be logged are identified and the logging capability is coordinated across the organisation.", ["logging"]),
    C("NIST80053", "AU-6", "Audit record review, analysis and reporting", "Audit records are reviewed for inappropriate or unusual activity and findings are reported.", ["monitoring", "logging"]),
    C("NIST80053", "AU-11", "Audit record retention", "Audit records are retained for an organisation-defined period to support investigations and regulatory retention requirements.", ["logging", "retention"], direction="retain"),
    C("NIST80053", "CA-8", "Penetration testing", "Penetration testing is conducted on defined systems at a defined frequency.", ["testing"]),
    C("NIST80053", "CP-9", "System backup", "User-level and system-level information is backed up at defined frequencies and protected.", ["backup"]),
    C("NIST80053", "IA-2", "Identification and authentication", "Users are uniquely identified and authenticated, with multi-factor authentication for privileged accounts.", ["authentication"]),
    C("NIST80053", "IR-4", "Incident handling", "An incident handling capability covers preparation, detection, analysis, containment, eradication and recovery.", ["incident_response"]),
    C("NIST80053", "IR-6", "Incident reporting", "Suspected incidents are reported to defined authorities within a defined time period.", ["incident_response", "breach_notification"]),
    C("NIST80053", "RA-3", "Risk assessment", "Risk is assessed from threats, vulnerabilities and impact, documented and updated.", ["risk_assessment"]),
    C("NIST80053", "RA-5", "Vulnerability monitoring and scanning", "Systems are scanned for vulnerabilities, findings analysed and remediated.", ["vulnerability_mgmt"]),
    C("NIST80053", "SC-7", "Boundary protection", "Communications at external and key internal boundaries are monitored and controlled.", ["network_security"]),
    C("NIST80053", "SI-4", "System monitoring", "Systems are monitored to detect attacks, indicators of attack and unauthorised connections.", ["monitoring"]),
    C("NIST80030", "Sec. 3.2", "Conduct the risk assessment", "Identify threat sources and events, vulnerabilities, likelihood and impact, then determine risk.", ["risk_assessment"]),
    C("NIST80030", "Sec. 3.4", "Maintain the risk assessment", "Monitor risk factors continuously and update the assessment as conditions change.", ["risk_assessment", "monitoring"]),
    C("PDPL", "Data subject rights", "Rights of the data subject", "The data subject may access, correct and request erasure of personal data held by a controller.", ["data_subject_rights", "retention"], direction="delete", status=PDPL_NOTE),
    C("PDPL", "Processing conditions", "Conditions for lawful processing", "Personal data is collected for specified lawful purposes, is limited to what is needed and is kept no longer than necessary.", ["data_minimization", "retention"], direction="delete", status=PDPL_NOTE),
    C("PDPL", "Breach notification", "Notification of a personal data breach", "The controller notifies the Personal Data Protection Centre of a breach within 72 hours of becoming aware.", ["breach_notification", "incident_response"], {"breach_notify_hours": ["<=", 72]}, status=PDPL_NOTE),
    C("PDPL", "Security duties", "Security duties of controller and processor", "The controller and processor protect personal data with technical and organisational measures.", ["encryption", "access_control"], status=PDPL_NOTE),
]

# Curated mappings with substantive rationale (M09-02). origin=curated, status starts as proposed until a human confirms.
MAPPINGS = [
    ("ISO27001:A.8.15", "NIST80053:AU-2", "Equivalent", "Both require the organisation to decide which events are recorded and to produce, protect and analyse those logs. Neither adds a numeric period."),
    ("ISO27001:A.8.15", "PCI-DSS:10.2", "Overlapping", "PCI 10.2 lists the mandatory log content (user access, privileged actions, failed authentication, log changes) that A.8.15 leaves to the organisation's own risk decision. Meeting 10.2 satisfies A.8.15 content, not the reverse."),
    ("PCI-DSS:10.5.1", "NIST80053:AU-11", "Partially Overlapping", "Both require retained audit records. PCI fixes 12 months with 3 months online. AU-11 leaves the period to the organisation, so a period shorter than 12 months can satisfy AU-11 and still fail PCI."),
    ("ISO27001:A.8.16", "NIST80053:SI-4", "Equivalent", "Both require monitoring of systems for anomalous behaviour with action on the result."),
    ("ISO27001:A.8.16", "NIST80053:AU-6", "Overlapping", "AU-6 is the review step of logging, A.8.16 is broader monitoring that also includes network and application behaviour."),
    ("ISO27001:A.5.26", "NIST80053:IR-4", "Equivalent", "Both require documented response covering containment, eradication and recovery."),
    ("ISO27001:A.5.24", "PCI-DSS:12.10", "Overlapping", "PCI 12.10 prescribes a tested plan with 24/7 staffing. A.5.24 requires planned roles and communication without prescribing test frequency or staffing."),
    ("GDPR:Art. 33", "PDPL:Breach notification", "Overlapping", "Both set a 72 hour notification to a regulator. The recipient differs (EU supervisory authority versus the Egyptian Centre), so the procedure must name both."),
    ("GDPR:Art. 33", "NIST80053:IR-6", "Partially Overlapping", "IR-6 requires reporting to defined authorities within an organisation-defined time. Art. 33 fixes the time (72 hours) and the content, so IR-6 alone does not show GDPR compliance."),
    ("ISO27001:A.8.8", "NIST80053:RA-5", "Overlapping", "Both require finding and evaluating technical vulnerabilities and acting on them. RA-5 also names scanning frequency and analysis of results."),
    ("ISO27001:A.8.8", "PCI-DSS:6.3.3", "Partially Overlapping", "PCI 6.3.3 adds a time limit for critical patches (30 days). A.8.8 has no timeline, so a slower patch cycle may satisfy A.8.8 and breach PCI."),
    ("ISO27001:A.8.5", "NIST80053:IA-2", "Overlapping", "Both require secure authentication proportionate to the access. IA-2 names multi-factor authentication for privileged accounts."),
    ("ISO27001:A.8.5", "PCI-DSS:8.4.2", "Partially Overlapping", "PCI 8.4.2 prescribes multi-factor authentication for all access into the cardholder data environment. A.8.5 leaves the strength to risk."),
    ("ISO27001:A.8.13", "NIST80053:CP-9", "Equivalent", "Both require backups taken at planned frequency, protected and tested."),
    ("ISO27001:6.1.2", "NIST80053:RA-3", "Overlapping", "Both require a documented, repeatable risk assessment. 6.1.2 requires risk criteria and owners, RA-3 requires threat and vulnerability inputs."),
    ("ISO27001:6.1.2", "NIST80030:Sec. 3.2", "Overlapping", "SP 800-30 gives the method (threat source, event, vulnerability, likelihood, impact) that the ISO clause requires the organisation to define."),
    ("ISO42001:6.1.2", "ISO27001:6.1.2", "Partially Overlapping", "ISO 42001 adds AI-specific consequences for individuals and society that the information security assessment does not require."),
    ("GDPR:Art. 35", "ISO42001:8.4", "Partially Overlapping", "A DPIA addresses risk to individuals' data protection rights for a specific processing. The ISO 42001 impact assessment is wider (fairness, safety, society) and is not a legal DPIA."),
    ("GDPR:Art. 25", "ISO42001:A.7", "Partially Overlapping", "Both limit data to the purpose. Art. 25 is a legal duty about personal data, A.7 also covers data quality and provenance for non-personal data."),
    ("GDPR:Art. 17", "PDPL:Data subject rights", "Overlapping", "Both give the data subject a right to erasure. Exceptions and deadlines differ and must be read in each text."),
    ("GDPR:Art. 5(1)(e)", "PDPL:Processing conditions", "Overlapping", "Both limit retention of personal data to what the purpose needs."),
    ("PCI-DSS:11.4", "NIST80053:CA-8", "Overlapping", "Both require penetration testing. PCI fixes annual and after significant change, and requires retest of fixes."),
    ("PCI-DSS:1.2", "NIST80053:SC-7", "Overlapping", "Both require controlled boundaries between trusted and untrusted networks."),
    ("PCI-DSS:1.2", "ISO27001:A.8.20", "Overlapping", "A.8.20 requires secure networks generally, PCI 1.2 specifies configuration and review of the controls."),
    ("PCI-DSS:3.5", "ISO27001:A.8.24", "Partially Overlapping", "PCI 3.5 requires strong cryptography for stored card numbers. A.8.24 requires a cryptography rule set without naming the data."),
    ("GDPR:Art. 32", "PDPL:Security duties", "Overlapping", "Both require appropriate technical and organisational measures. Art. 32 names encryption, resilience and regular testing."),
    ("GDPR:Art. 22", None, "Framework-Specific", "Automated decision-making rights are specific to GDPR in this set. No other loaded framework gives a data subject this right."),
    ("PCI-DSS:3.5", None, "Framework-Specific", "Protection of stored primary account numbers is specific to the payment card standard."),
]

CONTROLS = [  # synthetic organisation controls. parameters are example values, not a real client's configuration
    dict(id="C-LOG", name="Central log collection and retention", owner="SOC lead", implements=["ISO27001:A.8.15", "PCI-DSS:10.2", "PCI-DSS:10.5.1", "NIST80053:AU-2", "NIST80053:AU-11"], params={"log_retention_days": 90}, evidence=["BLUE"]),
    dict(id="C-IR", name="Incident response runbook and on-call", owner="SOC lead", implements=["ISO27001:A.5.24", "ISO27001:A.5.26", "NIST80053:IR-4", "NIST80053:IR-6", "PCI-DSS:12.10"], params={"breach_notify_hours": 96}, evidence=["BLUE"]),
    dict(id="C-MFA", name="Multi-factor authentication for administrators", owner="IT operations", implements=["ISO27001:A.8.5", "NIST80053:IA-2"], params={"mfa_coverage_pct": 40}, evidence=[]),
    dict(id="C-VULN", name="Vulnerability scanning and patching", owner="IT operations", implements=["ISO27001:A.8.8", "NIST80053:RA-5"], params={"patch_critical_days": 45}, evidence=["RED"]),
    dict(id="C-BKP", name="Immutable backups", owner="IT operations", implements=["ISO27001:A.8.13", "NIST80053:CP-9"], params={}, evidence=[]),
    dict(id="C-NET", name="Firewall policy and segmentation", owner="Network team", implements=["ISO27001:A.8.20", "NIST80053:SC-7", "PCI-DSS:1.2"], params={}, evidence=["BLUE"]),
    dict(id="C-RISK", name="Risk register and treatment process", owner="GRC analyst", implements=["ISO27001:6.1.2", "NIST80053:RA-3", "NIST80030:Sec. 3.2", "NIST80030:Sec. 3.4"], params={}, evidence=["RED", "BLUE"]),
    dict(id="C-MON", name="Blue-team monitoring and detection", owner="SOC lead", implements=["ISO27001:A.8.16", "NIST80053:SI-4", "NIST80053:AU-6"], params={}, evidence=["BLUE"]),
    dict(id="C-PEN", name="Red-team penetration testing", owner="Red lead", implements=["PCI-DSS:11.4", "NIST80053:CA-8"], params={}, evidence=["RED"]),
    dict(id="C-AI", name="AI model governance registry", owner="GRC analyst", implements=["ISO42001:5.2", "ISO42001:6.1.2", "ISO42001:A.9", "GDPR:Art. 35"], params={}, evidence=[]),
    dict(id="C-PRIV", name="Personal data handling procedure", owner="Data protection officer", implements=["GDPR:Art. 5(1)(c)", "GDPR:Art. 25", "GDPR:Art. 32", "PDPL:Processing conditions", "PDPL:Security duties"], params={}, evidence=[]),
]

CWE_FACETS = {"CWE-79": ["secure_development", "vulnerability_mgmt"], "CWE-89": ["secure_development", "vulnerability_mgmt"],
              "CWE-287": ["authentication"], "CWE-306": ["authentication", "access_control"], "CWE-798": ["authentication"],
              "CWE-284": ["access_control"], "CWE-22": ["access_control", "vulnerability_mgmt"], "CWE-200": ["access_control", "encryption"],
              "CWE-319": ["encryption"], "CWE-77": ["vulnerability_mgmt"], "CWE-78": ["vulnerability_mgmt"]}


def finding_facets(cwe):
    # finding_facets(): map CWE — بيرجّع مواضيع الأمان اللي الـ CWE بتاع الثغرة بيخصها
    return CWE_FACETS.get((cwe or "").upper(), ["vulnerability_mgmt"])


# ---- mapping proposals ---------------------------------------------------------------------------------------------------

def propose(new, existing):
    """Propose mappings from clause `new` to clauses in other frameworks. The reasons are shared obligations and
    parameter differences. BM25 only orders candidates. Equivalent is never proposed automatically."""
    # propose(): propose mappings — بيقترح روابط بين البنود من المواضيع والأرقام المشتركة
    out = []
    docs = {c["id"]: c["title"] + " " + c["text"] for c in existing if c["fw"] != new["fw"]}
    rank = dict(bm25(new["title"] + " " + new["text"], docs))
    by_id = {c["id"]: c for c in existing}
    for cid in sorted(docs, key=lambda i: -rank.get(i, 0)):
        other = by_id[cid]
        shared = sorted(set(new["facets"]) & set(other["facets"]))
        if not shared:
            continue
        diffs = []
        for key in sorted(set(new["params"]) & set(other["params"])):
            (op1, v1), (op2, v2) = new["params"][key], other["params"][key]
            if (op1, v1) != (op2, v2):
                diffs.append(f"{key}: {new['id']} requires {op1} {v1}, {other['id']} requires {op2} {v2}")
        only = sorted(set(new["params"]) ^ set(other["params"]))
        if diffs or only or new["direction"] != other["direction"]:
            relation = "Partially Overlapping"
        else:
            relation = "Overlapping"
        why = [f"Both clauses address {', '.join(s.replace('_', ' ') for s in shared)}."]
        if diffs:
            why.append("Numeric obligations differ: " + "; ".join(diffs) + ".")
        if only:
            why.append("Only one side states a numeric obligation for " + ", ".join(only) + ".")
        if new["direction"] != other["direction"]:
            why.append(f"Direction differs ({new['direction'] or 'none'} versus {other['direction'] or 'none'}).")
        why.append("Proposed from tagged obligations. A reviewer must read both clauses before confirming. Retrieval score " + str(rank.get(cid, 0)) + " was used only to order candidates.")
        out.append(dict(a=new["id"], b=cid, relation=relation, rationale=" ".join(why)))
        if len(out) == 5:
            break
    if not out:
        out.append(dict(a=new["id"], b=None, relation="Framework-Specific",
                        rationale="No loaded clause shares a tagged obligation with this clause. Review before relying on this."))
    return out


def conflicts(clauses):
    """Pairs of clauses from different frameworks that share the retention topic but pull in opposite directions."""
    # conflicts(): retention clashes — بيلاقي البنود اللي تتعارض في الاحتفاظ ضد المسح
    keep = [c for c in clauses if c.get("direction") == "retain" and "retention" in c["facets"]]
    drop = [c for c in clauses if c.get("direction") == "delete" and "retention" in c["facets"]]
    return [dict(a=a["id"], b=b["id"], topic="retention") for a in keep for b in drop if a["fw"] != b["fw"]]


# ---- gap and drift ---------------------------------------------------------------------------------------------------------

def related(clause_id, mappings):
    # related(): linked clauses — بيجمّع البنود المرتبطة ببند معيّن من الروابط المؤكدة
    out = set()
    for m in mappings:
        if m["status"] == "rejected" or m["relation"] == "Framework-Specific" or not m["b"] or (m.get("origin") == AI_ORIGIN and m["status"] != "confirmed"):
            continue
        if m["a"] == clause_id:
            out.add(m["b"])
        elif m["b"] == clause_id:
            out.add(m["a"])
    return out


def related_all(ids, mappings):
    # related_all(): union links — بيجمّع كل البنود المرتبطة بمجموعة بنود مع بعض
    out = set()
    for i in ids:
        out |= related(i, mappings)
    return out


def gaps(controls, clauses, mappings):
    # gaps(): coverage gaps — بيقارن الضوابط بالبنود ويطلّع الفجوات والتغطية
    by_id = {c["id"]: c for c in clauses}
    found, covered = [], {}
    for ctl in controls:
        claimed = set(ctl["implements"])
        reach = set(claimed)
        for cid in claimed:
            reach |= related(cid, mappings)
        for cid in sorted(reach):
            clause = by_id.get(cid)
            if not clause:
                continue
            covered.setdefault(cid, []).append(ctl["id"])
            for key, req in clause["params"].items():
                state = check_param(req, ctl["params"].get(key))
                if state != "met":
                    found.append(dict(control=ctl["id"], control_name=ctl["name"], clause=cid, framework=clause["fw"], parameter=key,
                                      required=f"{req[0]} {req[1]}", actual=ctl["params"].get(key), state=state,
                                      via="direct" if cid in claimed else "mapping"))
    uncovered = [c["id"] for c in clauses if c["id"] not in covered]
    coverage = {}
    for fw in FRAMEWORKS:
        mine = [c for c in clauses if c["fw"] == fw]
        if mine:
            coverage[fw] = dict(total=len(mine), covered=sum(1 for c in mine if c["id"] in covered))
    return dict(gaps=found, uncovered=uncovered, coverage=coverage)


def drift(findings, controls, clauses):
    """findings: [{finding_id, asset, cwe}]. A verified exploit against a facet a control claims to satisfy is drift."""
    # drift(): control drift — بيلاقي استغلال ناجح في مجال ضابط بيدّعي إنه يغطيه
    by_id = {c["id"]: c for c in clauses}
    out = []
    for f in findings:
        facets = set(finding_facets(f["cwe"]))
        for ctl in controls:
            hit = [cid for cid in ctl["implements"] if cid in by_id and facets & set(by_id[cid]["facets"])]
            if hit:
                out.append(dict(finding_id=f["finding_id"], asset=f["asset"], cwe=f["cwe"], control=ctl["id"], control_name=ctl["name"],
                                clauses=hit, reason="A verified Red exploit succeeded in an area this control is claimed to satisfy. Re-test the control and review the claim."))
    return out


# ---- policy hierarchy (M08-03) ---------------------------------------------------------------------------------------------

SOP = {
    "logging": ["Confirm all in-scope systems forward events to the central collector.", "Check each day that collection is running and that no source is silent.", "Protect stored logs from change and record access to them."],
    "retention": ["Set the retention period for each log class from the strictest applicable clause.", "Record where a legal duty to erase personal data conflicts and ask the CISO to adjudicate.", "Review retention settings every quarter and keep the evidence."],
    "monitoring": ["Review alerts daily and classify each as true, false or benign.", "Escalate confirmed incidents to the incident commander.", "Tune the detection rules when false positives repeat."],
    "incident_response": ["Declare the incident and assign a commander.", "Contain, eradicate and recover using the runbook.", "Record detection, containment and recovery times for the after-action review."],
    "breach_notification": ["Decide within the first day whether personal data is affected.", "Notify the regulator inside the shortest applicable deadline.", "Keep a record of the notification and the facts known at that time."],
    "vulnerability_mgmt": ["Scan on the agreed schedule and after significant change.", "Rank findings by severity and exposure.", "Patch within the stated limit and re-scan to prove the fix."],
    "authentication": ["Enforce multi-factor authentication for every account in scope.", "Review accounts and exceptions each quarter.", "Revoke access on leaving or role change."],
    "access_control": ["Grant the least access needed and record the approver.", "Review privileged access each quarter.", "Remove unused accounts."],
    "backup": ["Take backups at the agreed frequency.", "Test a restore each quarter.", "Keep one copy offline or immutable."],
    "risk_assessment": ["Identify assets, threats and vulnerabilities.", "Score likelihood and impact with the approved method.", "Record owner, treatment decision and review date."],
    "ai_governance": ["Register every AI model with owner, purpose and data used.", "Limit autonomy and require human approval for impactful actions.", "Review the model after each change and record the result."],
    "data_minimization": ["Collect only the fields the purpose needs.", "Remove or mask personal data before it leaves the boundary.", "Review collected fields every half year."],
    "network_security": ["Review firewall rules each quarter.", "Deny by default and document every exception.", "Segment management and production networks."],
    "encryption": ["Encrypt data at rest and in transit with approved algorithms.", "Rotate keys on schedule.", "Restrict key access to named roles."],
    "testing": ["Plan a penetration test at least yearly and after major change.", "Track each finding to closure.", "Retest to prove the fix."],
}


def policy_set(control, clauses, topic=None):
    """Executive policy -> control standard -> SOP, each citing the clauses it comes from. Deterministic template."""
    # policy_set(): policy tiers — بيولّد سياسة ومعيار وإجراء من قالب ثابت بالاستشهادات
    by_id = {c["id"]: c for c in clauses}
    used = [by_id[c] for c in control["implements"] if c in by_id]
    cites = [c["id"] for c in used]
    facets = sorted({f for c in used for f in c["facets"]})
    limits = {}
    for c in used:
        for k, (op, v) in c["params"].items():
            old = limits.get(k)
            limits[k] = (op, v) if not old else (op, min(old[1], v) if op == "<=" else max(old[1], v))
    exec_body = (f"Policy statement. {control['name']} is mandatory for all in-scope systems. The {control['owner']} owns it and reports its status to management at least quarterly. "
                 f"It supports: " + "; ".join(f"{c['citation']} ({c['title']})" for c in used) + ".")
    std = ["Requirements:"] + [f"- {c['title']}: {c['text']} [{c['citation']}]" for c in used]
    if limits:
        std.append("Strictest numeric limits across the cited clauses: " + ", ".join(f"{k} {op} {v}" for k, (op, v) in sorted(limits.items())) + ".")
    if control["params"]:
        std.append("Current stated configuration: " + ", ".join(f"{k} = {v}" for k, v in sorted(control["params"].items())) + ".")
    sop, n = [], 1
    for f in facets:
        for step in SOP.get(f, []):
            sop.append(f"{n}. {step} ({f.replace('_', ' ')})")
            n += 1
    if not sop:
        sop = ["1. No standard step template exists for these topics. A human must write the procedure."]
    return [dict(tier="Executive Governance Policy", title=f"Policy: {control['name']}", body=exec_body, clauses=cites),
            dict(tier="Tactical Control Standard", title=f"Standard: {control['name']}", body="\n".join(std), clauses=cites),
            dict(tier="Operational SOP", title=f"SOP: {control['name']}", body="\n".join(sop), clauses=cites)]


# ---- AI model governance (M08-04) ------------------------------------------------------------------------------------------

def model_gaps(m):
    """Governance gaps derived from stated fields only."""
    # model_gaps(): governance gaps — بيطلّع فجوات حوكمة الموديل من الحقول المكتوبة بس
    g = []
    if m["pii_leaves_boundary"]:
        g.append("Personal data leaves the lab boundary: PDPL/GDPR transfer and lawful-basis review required")
    if not m["data_minimization"].strip():
        g.append("No data minimisation statement")
    if m["autonomy"] == "autonomous" and not m["autonomy_limit"].strip():
        g.append("Autonomous action without a stated privilege limit")
    if m["untrusted_input"] and not m["prompt_injection_controls"].strip():
        g.append("Untrusted input without prompt-injection controls")
    if m["status"] == "active" and not m["last_evaluation"].strip():
        g.append("Active model without a recorded evaluation")
    return g
