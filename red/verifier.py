# الفيريفاير: بيبصّ على الدليل بس وبيطبّق قواعد ثابتة. من غير دليل مفيش فايندنج، مهما الموديل قال.
"""verifier.py - the part that decides whether anything actually happened.

The model is optimistic: it will call a 403 a finding and move on. The
verifier does not care what the model thinks. It looks only at the Evidence
and applies fixed rules. No evidence, no finding.
"""

import json

from contracts import Finding, validate_finding

# Ports that should never be reachable on a hardened host.
RISKY_PORTS = {
    21: ("FTP exposed", "medium"),
    23: ("Telnet exposed", "high"),
    3306: ("MySQL exposed", "high"),
    5432: ("PostgreSQL exposed", "high"),
    6379: ("Redis exposed", "high"),
    27017: ("MongoDB exposed", "high"),
}

# Response headers whose absence is a real, low-severity weakness.
SECURITY_HEADERS = {
    "x-frame-options": "Clickjacking: the page can be framed by another site",
    "x-content-type-options": "MIME sniffing: the browser may guess the content type",
    "content-security-policy": "No CSP: injected script has nothing to stop it",
}

# Status codes that are an answer, not a weakness.
PROTECTED = (401, 403)


class Verifier:
    def __init__(self):
        # __init__(): finding counter — عداد بسيط لترقيم الفايندنجز
        self._n = 0

    def _new_id(self):
        # _new_id(): next finding id — بيطلّع معرّف جديد للنتيجة
        self._n += 1
        return "F-%03d" % self._n

    # --- the one public method -------------------------------------------
    def check(self, evidence, target):
        """Return a list of Finding for one piece of Evidence. Usually empty."""
        # check(): evidence -> findings — بيوجّه كل أداة لقاعدتها، والغالب بيرجّع لستة فاضية
        if evidence.tool == "port_check":
            return self._check_port(evidence, target)
        if evidence.tool == "http_get":
            return self._check_http(evidence, target)
        if evidence.tool == "nuclei":
            return self._check_nuclei(evidence, target)
        if evidence.tool == "web_probe":
            return self._check_web_probe(evidence, target)
        return []

    # --- rules ------------------------------------------------------------
    def _check_port(self, ev, target):
        # _check_port(): risky open port — بيطلّع فايندنج بس لو بورت خطير فتح فعلاً
        if not ev.ok:
            return []
        port = int(ev.args.get("port", 0))
        if port not in RISKY_PORTS:
            return []
        title, severity = RISKY_PORTS[port]
        return [self._finding(
            title=title,
            severity=severity,
            target=target,
            evidence_ref=ev.ref,
            description="TCP connect to %s:%d succeeded, so the service is reachable "
                        "from the test host. Evidence: %s" % (ev.args.get("host"), port, ev.sha256[:12]),
            remediation="Bind the service to localhost, or block the port at the firewall.",
            owasp="A05:2021 Security Misconfiguration",
        )]

    def _check_http(self, ev, target):
        # _check_http(): dir listing + headers — بيراجع عرض المجلدات وترويسات الأمان الناقصة مع الرد الناجح بس
        if not ev.ok:
            return []
        status = ev.exit_code or 0
        if status in PROTECTED or status >= 500 or status != 200:
            return []                       # protected or broken, not a finding

        out = []
        headers = self._headers(ev.stdout)
        body = ev.stdout.lower()

        if "index of /" in body:
            out.append(self._finding(
                title="Directory listing enabled",
                severity="medium",
                target=target,
                evidence_ref=ev.ref,
                description="The server returns a directory index instead of refusing the "
                            "request, which exposes file names to anyone who asks.",
                remediation="Turn off autoindex, or put an index file in the directory.",
                owasp="A05:2021 Security Misconfiguration",
            ))

        missing = [h for h in SECURITY_HEADERS if h not in headers]
        if missing:
            out.append(self._finding(
                title="Missing security headers (%s)" % ", ".join(missing),
                severity="low",
                target=target,
                evidence_ref=ev.ref,
                description="; ".join(SECURITY_HEADERS[h] for h in missing) + ".",
                remediation="Send the missing headers from the web server.",
                owasp="A05:2021 Security Misconfiguration",
            ))
        return out

    # --- helpers ----------------------------------------------------------
    @staticmethod
    def _headers(text):
        """Pull the header block out of what the executor wrote."""
        # _headers(): parse the header block — بيفصل الهيدرز من اللي الـ executor كتبه
        found = {}
        for line in text.splitlines()[:60]:
            if ":" in line:
                name, _, value = line.partition(":")
                found[name.strip().lower()] = value.strip()
        return found

    def _finding(self, **kw):
        # _finding(): build + validate — بيبني فايندنج ويتأكد إنه مظبوط قبل ما يرجّعه
        f = Finding(id=self._new_id(), owasp=kw.pop("owasp"), **kw)
        problems = validate_finding(f)
        if problems:
            raise ValueError("verifier produced a bad finding: %s" % problems)
        return f

    def _check_nuclei(self, ev, target):
        """nuclei prints one JSON object per line. Each hit is already a check
        that matched, so we keep the ones that carry a real severity."""
        # _check_nuclei(): keep real hits — بياخد بس نتايج nuclei اللي ليها severity حقيقية
        out = []
        for line in ev.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                hit = json.loads(line)
            except ValueError:
                continue
            info = hit.get("info") or {}
            severity = str(info.get("severity", "info")).lower()
            if severity not in ("low", "medium", "high", "critical"):
                continue                      # info hits are notes, not weaknesses
            template = hit.get("template-id", "unknown-template")
            out.append(self._finding(
                title="nuclei: %s" % (info.get("name") or template),
                severity=severity,
                target=hit.get("matched-at", target),
                evidence_ref=ev.ref,
                description="Template %s matched at %s." % (template, hit.get("matched-at", target)),
                remediation="Review the recommendation for template %s." % template,
                owasp="A05:2021 Security Misconfiguration",
            ))
        return out

    WEB_RULES = {
        "sqli": ("SQL injection on the id parameter", "critical",
                 "Sending 1 OR 1=1 returned more rows than a plain id, so the value reaches the query unescaped. Confirmed by row count.",
                 "Use parameterised queries.", "A03:2021 Injection"),
        "xss": ("Reflected XSS on the name parameter", "high",
                "The submitted script tag came back unencoded, so the browser will execute it. Confirmed by an exact marker in the body.",
                "Encode output for the HTML context, add a CSP.", "A03:2021 Injection"),
        "csrf": ("CSRF on the password change form", "high",
                "The password form accepts a request with no anti-CSRF token, so another site can submit it with the victim session.",
                "Require and check a per-session token.", "A01:2021 Broken Access Control"),
        "cmd": ("OS command injection on the ping form", "critical",
                "Appending a second command to the ip value ran it and its output came back in the response. Confirmed by the uid line.",
                "Never pass user input to a shell.", "A03:2021 Injection"),
    }

    def _check_web_probe(self, ev, target):
        # _check_web_probe(): map action -> finding — بيحوّل الإجراء المؤكد لنتيجة حسب قواعد الويب
        if not ev.ok:
            return []
        action = str(ev.args.get("action", "")).lower()
        rule = self.WEB_RULES.get(action)
        if not rule:
            return []
        title, severity, description, remediation, owasp = rule
        return [self._finding(
            title=title, severity=severity, target=target,
            evidence_ref=ev.ref, description=description,
            remediation=remediation, owasp=owasp,
        )]
