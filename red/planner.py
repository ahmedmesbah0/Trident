# البلانر: جزء الـ AI. بيقرأ الحالة ويقترح خطوة واحدة بس في JSON وبيقف. الحارس هو اللي بيقرّر تحصل ولا لأ.
"""planner.py - the AI part. It proposes exactly one step, and nothing else.

The model never touches the network. It reads the state, answers with one step
in JSON, and stops. The guard decides whether that step happens.
"""

import json
import os
import re
import time
import urllib.request

from contracts import Step

API_URL = None

SYSTEM = """You are assisting an authorized security test of one lab target.
You may use only the tools listed below. You may not propose anything outside the target.

The first two steps are fixed by the harness: fetch the target root, then run nuclei
once against it. After that, plan from what those steps actually showed you.

Never repeat a request that already appears in the history. Do not guess paths.

Return exactly one next step, as JSON, with no other text:
{"tool": "<tool name>", "args": {...}, "reason": "<one short sentence>"}

If the work is finished, or nothing useful is left, return:
{"tool": "done", "args": {}, "reason": "<why>"}
"""


def _extract_json(text):
    """Models sometimes wrap JSON in prose or fences. Take the first object."""
    # _extract_json(): first JSON object — بياخد أول {} حتى لو الموديل لفّه بكلام
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        raise ValueError("no JSON object in the model reply")
    return text[start:end + 1]


class Planner:
    def __init__(self, config, model=None, timeout=120):
        # __init__(): pick model + key + endpoint — بيجهّز النموذج والمفتاح وعنوان الخدمة
        self.config = config
        self.timeout = timeout

        models = [m for m in (config.get("models") or []) if m]
        env_model = model or os.environ.get("TRIDENT_MODEL", "")
        if env_model:
            models = [env_model] + [m for m in models if m != env_model]
        if not models:
            raise RuntimeError("put at least one model id in config.json under models")
        self.models = models
        self.model = models[0]

        self.api_key = (os.environ.get("TRIDENT_API_KEY")
                        or os.environ.get("GROQ_API_KEY")
                        or os.environ.get("OPENROUTER_API_KEY", ""))
        # No key is needed for the seeded chain (it calls no model). The model steps check for the
        # key when they are reached, so a keyless run produces the verified seeded findings and stops.

        base = (config.get("api_base") or "https://api.groq.com/openai/v1").rstrip("/")
        self.api_url = base + "/chat/completions"
        self._last_call = 0.0

    def _post(self, body):
        """One POST to the model endpoint, spaced to respect the free-tier limit."""
        # _post(): one call, rate-limited — نداء واحد بفاصل زمني، ولو 429 بيستنى ويعيد المحاولة
        if not self.api_key:
            raise RuntimeError("set GROQ_API_KEY to call the model")
        gap = 7.0
        for attempt in range(5):
            wait = gap - (time.time() - self._last_call)
            if wait > 0:
                time.sleep(wait)
            self._last_call = time.time()
            req = urllib.request.Request(
                self.api_url,
                data=json.dumps(body).encode("utf-8"),
                headers={
                    "Authorization": "Bearer " + self.api_key,
                    "Content-Type": "application/json",
                    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) trident-lab/1.0",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                detail = ""
                try:
                    detail = exc.read().decode("utf-8", "replace")[:400]
                except Exception:
                    pass
                print("API", exc.code, detail)
                if exc.code == 429 and attempt < 4:
                    pause = 12
                    mm = re.search(r"try again in (\d+)s", detail)
                    if mm:
                        pause = int(mm.group(1)) + 2
                    print("waiting %ds" % pause)
                    time.sleep(pause)
                    continue
                raise

    def build_prompt(self, target, history, limit=8):
        # build_prompt(): target + tools + history — بيبني البرومبت من الهدف والأدوات والتاريخ
        tools = "\n".join(
            "- %s %s" % (t, ARGS.get(t, "")) for t in self.config["allowed_tools"]
            if t in ARGS
        )
        lines = ["Target: %s" % target, "Allowed tools:", tools, "", "History so far:"]
        if not history:
            lines.append("(nothing yet)")
        for i, item in enumerate(history[-limit:], 1):
            item = str(item)
            if len(item) > 400:
                item = item[:400] + " ...(%d chars trimmed)" % (len(item) - 400)
            lines.append("%d. %s" % (i, item))
        return "\n".join(lines)

    def next_step(self, target, history):
        # next_step(): the next step — أول 7 خطوات مزروعة، وبعد كده الموديل بيقترح خطوة واحدة
        # The first two steps are fixed, so every run starts the same way.
        if not any("http_get" in str(h) for h in history):
            return Step.from_model(json.dumps({"tool": "http_get", "args": {"url": target},
                                               "reason": "seed step: fetch the target root once"}))
        if not any("nuclei" in str(h) for h in history):
            return Step.from_model(json.dumps({"tool": "nuclei", "args": {"url": target, "timeout": 300},
                                               "reason": "seed step: run the scanner once against the root"}))
        if not any("web_probe" in str(h) and "login" in str(h) for h in history):
            return Step.from_model(json.dumps({"tool": "web_probe",
                                               "args": {"url": target, "action": "login"},
                                               "reason": "chain step 1: authenticate to the lab app"}))
        if not any("web_probe" in str(h) and "sqli" in str(h) for h in history):
            return Step.from_model(json.dumps({"tool": "web_probe",
                                               "args": {"url": target, "action": "sqli"},
                                               "reason": "chain step 2: test the login-protected page for SQL injection"}))
        if not any("web_probe" in str(h) and "xss" in str(h) for h in history):
            return Step.from_model(json.dumps({"tool": "web_probe",
                                               "args": {"url": target, "action": "xss"},
                                               "reason": "chain step 3: test reflected XSS on the same session"}))
        if not any("web_probe" in str(h) and "csrf" in str(h) for h in history):
            return Step.from_model(json.dumps({"tool": "web_probe",
                                               "args": {"url": target, "action": "csrf"},
                                               "reason": "chain step 4: test the password form for CSRF"}))
        if not any("web_probe" in str(h) and "cmd" in str(h) for h in history):
            return Step.from_model(json.dumps({"tool": "web_probe",
                                               "args": {"url": target, "action": "cmd"},
                                               "reason": "chain step 5: test the ping form for command injection"}))

        if not self.api_key:
            # The seeded chain is done and there is no key for live exploration: stop cleanly.
            return Step.from_model(json.dumps({"tool": "done", "args": {},
                                               "reason": "seeded chain complete; set GROQ_API_KEY to let the model explore further"}))
        body = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": SYSTEM},
                {"role": "user", "content": self.build_prompt(target, history)},
            ],
            "temperature": 0,
        }
        data = self._post(body)
        content = data["choices"][0]["message"]["content"]
        try:
            step = Step.from_model(_extract_json(content))
            tried = " ".join(str(h) for h in history).lower()
            url = str(getattr(step, "args", {}).get("url", "")).lower()
            if url and url in tried:
                return Step.from_model(json.dumps({"tool": "done", "args": {},
                                                   "reason": "that request was already made"}))
            return step
        except ValueError:
            body["messages"].append({"role": "assistant", "content": content})
            body["messages"].append({"role": "user",
                                     "content": "Return only the JSON object, nothing else."})
            data = self._post(body)
            content = data["choices"][0]["message"]["content"]
            return Step.from_model(_extract_json(content))


ARGS = {
    "http_get": '{"url": "..."}',
    "port_check": '{"host": "...", "port": 0}',
    "nuclei": '{"url": "..."}',
    "web_probe": '{"url": "...", "action": "login|sqli|xss"}',
}
