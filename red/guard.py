# الحارس: الموديل بيقترح والحارس بيقرّر. قواعد بسيطة وواضحة، ولو مش متأكد إن الخطوة مسموحة بيرفضها.
"""TRIDENT Red Team - the guard.

The model proposes. The guard decides. The model never touches the network.

The rules are deliberately dumb and readable: a list of allowed hosts, ports and
tools, plus a few forbidden patterns. If a step is not clearly allowed it is
rejected. "Not sure" means no.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from contracts import Step


@dataclass
class Decision:
    allowed: bool
    reason: str


class Guard:
    def __init__(self, config: dict):
        # __init__(): load the allowlists — بيحمّل قوائم الأجهزة والمنافذ والأدوات المسموحة من الإعدادات
        self.allowed_hosts = set(config["allowed_hosts"])
        self.allowed_ports = set(config["allowed_ports"])
        self.allowed_tools = set(config["allowed_tools"])
        self.forbidden = [p.lower() for p in config.get("forbidden_patterns", [])]
        self.max_steps = int(config.get("max_steps", 12))

    # --- the single entry point ---------------------------------------------
    def check(self, step: Step, step_index: int) -> Decision:
        # check(): allow or deny one step — بيتأكد من الحد، الأداة، الأنماط الممنوعة، وبعدين قواعد الأداة
        if step_index >= self.max_steps:
            return Decision(False, "step budget exhausted (%d)" % self.max_steps)

        if step.tool not in self.allowed_tools:
            return Decision(False, "tool '%s' is not in the allowlist" % step.tool)

        blob = json.dumps(step.args, ensure_ascii=False).lower()
        for pattern in self.forbidden:
            if pattern in blob:
                return Decision(False, "argument contains a forbidden pattern: %s" % pattern)

        handler = getattr(self, "_check_" + step.tool, None)
        if handler is None:
            return Decision(False, "no argument rules exist for tool '%s'" % step.tool)
        return handler(step.args)

    # --- per-tool argument rules --------------------------------------------
    def _check_http_get(self, args: dict) -> Decision:
        # _check_http_get(): http(s) url in scope — بيتأكد اللينك http(s) والهوست/البورت في النطاق
        url = str(args.get("url", ""))
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return Decision(False, "http_get needs an http(s) url")
        default = 443 if parsed.scheme == "https" else 80
        return self._check_host_port(parsed.hostname, parsed.port or default)

    def _check_nuclei(self, args: dict) -> Decision:
        # _check_nuclei(): http(s) url in scope — بيتأكد إن الرابط جوه النطاق المسموح
        url = str(args.get("url", ""))
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return Decision(False, "nuclei needs an http(s) url")
        default = 443 if parsed.scheme == "https" else 80
        return self._check_host_port(parsed.hostname, parsed.port or default)

    def _check_port_check(self, args: dict) -> Decision:
        # _check_port_check(): host+port in scope — بيعدّي الهوست والبورت على قاعدة النطاق
        return self._check_host_port(str(args.get("host", "")), args.get("port"))

    def _check_web_probe(self, args: dict) -> Decision:
        # _check_web_probe(): http(s) url in scope — بيتأكد اللينك والهوست/البورت قبل بروب الويب
        url = str(args.get("url", ""))
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return Decision(False, "web_probe needs an http(s) url")
        default = 443 if parsed.scheme == "https" else 80
        return self._check_host_port(parsed.hostname, parsed.port or default)

    def _check_read_file(self, args: dict) -> Decision:
        # _check_read_file(): only under /lab/ — بيمنع قراءة ملفات برّه مجلد المعمل
        path = str(args.get("path", ""))
        if not path.startswith("/lab/"):
            return Decision(False, "read_file is limited to /lab/")
        if ".." in path:
            return Decision(False, "path traversal is not allowed")
        return Decision(True, "path is inside /lab/")

    # --- the shared host and port rule --------------------------------------
    def _check_host_port(self, host, port) -> Decision:
        # _check_host_port(): the shared scope rule — بيرفض أي جهاز أو منفذ مش في قائمة السماح
        if not host or host not in self.allowed_hosts:
            return Decision(False, "host '%s' is outside the engagement scope" % host)
        try:
            port = int(port)
        except (TypeError, ValueError):
            return Decision(False, "port must be a number")
        if port not in self.allowed_ports:
            return Decision(False, "port %d is not in the allowlist" % port)
        return Decision(True, "host and port are in scope")
