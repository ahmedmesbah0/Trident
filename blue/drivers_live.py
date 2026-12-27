"""TDR 5.7 lab adapters. No command-line or HTTP mutation entry point."""

import ipaddress
import os
import re
import subprocess
from uuid import UUID

import httpx

from .directory import ACCOUNT, DISABLED


def client(name):
    # client(): build the per-appliance HTTP client — بيبني عميل لكل جهاز بمفاتيحه وشهادته
    url = os.environ[name + "_URL"]
    if not url.startswith("https://"):
        raise ValueError("TLS required")
    args = {"base_url": url, "timeout": 5, "trust_env": False}
    if name == "OPN":
        args["auth"] = (os.environ["OPN_KEY"], os.environ["OPN_SECRET"])
        if os.getenv("OPN_CA"):
            # self-signed lab certificate pinned exactly; it names the appliance, not the IP, so hostname checks are off
            import ssl

            ctx = ssl.create_default_context(cafile=os.environ["OPN_CA"])
            ctx.check_hostname = False
            args["verify"] = ctx
    else:
        prefix = "Bearer " if name == "FGT" else "PVEAPIToken="
        args["headers"] = {"Authorization": prefix + os.environ[name + "_TOKEN"]}
    return httpx.Client(**args)


class Block:
    intent = "block_ip"

    def __init__(self, api, target):
        # __init__(): validate target inside lab ranges — بيتأكد إن العنوان جوه شبكة المعمل
        self.api = api
        ip = ipaddress.IPv4Address(target)
        if not any(
            ip in ipaddress.ip_network(n)
            for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        ):
            raise ValueError("outside lab")
        self.target = str(ip)

    def precheck(self):
        # precheck(): fail if already blocked — بيوقف لو العنوان محظور خلاص
        if self.readback():
            raise RuntimeError("already blocked")


class FortiGateBlock(Block):
    root = "/api/v2/cmdb/firewall/"
    group = root + "addrgrp/BLUE-QUARANTINE"

    def __init__(self, api, target, incident):
        # __init__(): build object and member paths — بيحضّر أسامي ومسارات الأوبجكت على الفورتي
        super().__init__(api, target)
        self.name = "blue-" + str(UUID(incident))
        self.path = self.root + "address/" + self.name
        self.member = self.group + "/member"
        self.subnet = self.target + " 255.255.255.255"

    def readback(self):
        # readback(): check membership in quarantine group — بيشوف لو الاسم موجود في جروب الحجر
        group = self.api.get(self.group).raise_for_status().json()["results"][0]
        return self.name in {m["name"] for m in group["member"]}

    def precheck(self):
        # precheck(): ensure address slot is free — بيتأكد إن مفيش أوبجكت بنفس الاسم قبل كده
        super().precheck()
        if self.api.get(self.path).status_code != 404:
            raise RuntimeError("address unavailable")

    def apply(self):
        # apply(): create address and add to group — بيعمل الأوبجكت ويحطه في الجروب
        self.api.post(
            self.root + "address", json={"name": self.name, "subnet": self.subnet}
        ).raise_for_status()
        self.api.post(self.member, json={"name": self.name}).raise_for_status()

    def rollback(self):
        # rollback(): remove member then delete address, confirm — بيشيل العضو ويمسح الأوبجكت ويرجّع الوضع
        obj = self.api.get(self.path).raise_for_status().json()["results"][0]
        if obj["subnet"] != self.subnet:
            raise RuntimeError("address changed")
        if self.readback():
            self.api.delete(self.member + "/" + self.name).raise_for_status()
        self.api.delete(self.path).raise_for_status()
        return not self.readback() and self.api.get(self.path).status_code == 404


class OPNsenseBlock(Block):
    root = "/api/firewall/alias_util/"

    def readback(self):
        # readback(): check ip in the alias list — بيشوف لو العنوان في قائمة الحظر
        result = self.api.get(self.root + "list/BLUE_BLOCK").raise_for_status().json()
        return self.target in {row["ip"] for row in result["rows"]}

    def apply(self):
        # apply(): add ip to the alias — بيضيف العنوان لقائمة الحظر
        self.api.post(
            self.root + "add/BLUE_BLOCK", json={"address": self.target}
        ).raise_for_status()

    def rollback(self):
        # rollback(): remove ip from alias, confirm — بيشيل العنوان من قائمة الحظر ويتأكد
        self.api.post(
            self.root + "delete/BLUE_BLOCK", json={"address": self.target}
        ).raise_for_status()
        return not self.readback()


class ProxmoxIsolate:
    intent = "isolate_host"

    def __init__(self, api, node, vmid, expected_name):
        # __init__(): validate node/vm and build config path — بيتأكد من اسم الجهاز ويجهّز مسار الإعدادات
        if not re.fullmatch(r"[A-Za-z0-9.-]+", node) or expected_name not in {
            "LIN01",
            "LIN02",
            "WS01",
        }:
            raise ValueError("unapproved VM")
        self.api = api
        self.target = str(int(vmid))
        self.name = expected_name
        self.path = f"/api2/json/nodes/{node}/qemu/{self.target}/config"

    def config(self):
        # config(): fetch and sanity-check vm config — بيجيب إعدادات الجهاز ويتأكد إنها مطابقة
        data = self.api.get(self.path).raise_for_status().json()["data"]
        if data["name"] != self.name or [
            k for k in data if re.fullmatch("net[0-9]+", k)
        ] != ["net0"]:
            raise RuntimeError("VM configuration mismatch")
        return data

    def readback(self):
        # readback(): check nic link is down — بيشوف لو كارت الشبكة مفصول
        return "link_down=1" in self.config()["net0"].split(",")

    def precheck(self):
        # precheck(): snapshot nic and build down form — بياخد نسخة من الكارت ويحضّر صيغة الفصل
        self.before = self.config()
        if "link_down=1" in self.before["net0"].split(","):
            raise RuntimeError("link already down")
        self.down = (
            ",".join(v for v in self.before["net0"].split(",") if v != "link_down=0")
            + ",link_down=1"
        )

    def apply(self):
        # apply(): push link-down to the vm — بينزل أمر فصل الكارت على الجهاز
        self.api.put(
            self.path, data={"net0": self.down, "digest": self.before["digest"]}
        ).raise_for_status()

    def rollback(self):
        # rollback(): restore original nic line, confirm — بيرجّع إعداد الكارت زي ما كان
        current = self.config()
        if sorted(current["net0"].split(",")) != sorted(self.down.split(",")):
            raise RuntimeError("NIC changed")
        self.api.put(
            self.path, data={"net0": self.before["net0"], "digest": current["digest"]}
        ).raise_for_status()
        return not self.readback()


class ADDisableUser:
    """Sets the disabled flag of one synthetic account. The service account may write this one attribute in one OU."""

    intent = "disable_user"

    def __init__(self, directory, target):
        # __init__(): accept lab test accounts only — بيتأكد إنه حساب تجريبي بس
        if not ACCOUNT.fullmatch(target):
            raise ValueError("lab test accounts only")
        self.directory = directory
        self.target = target

    def readback(self):
        # readback(): check disabled flag set — بيشوف لو فلاج التعطيل مرفوع
        return bool(self.directory.flags(self.target)[1] & DISABLED)

    def precheck(self):
        # precheck(): read flags, fail if disabled — بيقرا الفلاجز ويوقف لو معطّل خلاص
        self.dn, self.before = self.directory.flags(self.target)
        if self.before & DISABLED:
            raise RuntimeError("already disabled")

    def apply(self):
        # apply(): set the disabled bit — بيرفع بِت التعطيل على الحساب
        self.directory.replace(self.dn, self.before, self.before | DISABLED)

    def rollback(self):
        # rollback(): clear the disabled bit, confirm — بيشيل بِت التعطيل ويرجّع الحساب
        dn, held = self.directory.flags(self.target)
        if held & DISABLED:
            self.directory.replace(dn, held, held & ~DISABLED)
        return not self.readback()


class NftIsolate:
    """Runs one fixed root helper on a Linux lab host over SSH. The host removes the rules by itself if the SOC is gone."""

    intent = "isolate_host"

    def __init__(self, target, address):
        # __init__(): validate host and load ssh keys — بيتأكد من الهوست ويجيب مفاتيح الدخول
        if target not in ("LIN01", "LIN02"):
            raise ValueError("Linux lab hosts only")
        self.target = target
        self.address = str(ipaddress.IPv4Address(address))
        self.keys = os.environ["NFT_SSH"]

    def run(self, verb):
        # run(): run fixed root helper over ssh — بيشغّل سكربت الروت الثابت عن بُعد
        return subprocess.check_output(
            [
                "ssh", "-F", "none", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oConnectTimeout=5",
                "-oIdentitiesOnly=yes", "-oHostKeyAlias=" + self.target,
                "-oUserKnownHostsFile=" + self.keys + "/known_hosts", "-i", self.keys + "/id_ed25519",
                "svc-blue@" + self.address, "sudo", "-n", "/usr/local/sbin/blue-isolate", verb,
            ],
            timeout=15,
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()

    def readback(self):
        # readback(): query nft state active/clear — بيسأل عن حالة العزل شغّالة ولا لأ
        status = self.run("status")
        if status not in {"active", "clear"}:
            raise RuntimeError("unknown nft state")
        return status == "active"

    def precheck(self):
        # precheck(): fail if table exists — بيوقف لو الجدول موجود خلاص
        if self.readback():
            raise RuntimeError("table exists")

    def apply(self):
        # apply(): apply isolation rules — بيطبّق قواعد العزل
        self.run("apply")

    def rollback(self):
        # rollback(): release rules, confirm — بيفك قواعد العزل ويرجّع الوضع
        self.run("release")
        return not self.readback()
