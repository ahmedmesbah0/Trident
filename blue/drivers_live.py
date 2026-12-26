"""TDR 5.7 lab adapters. No command-line or HTTP mutation entry point."""

import ipaddress
import os
import re
import subprocess
from uuid import UUID

import httpx


def client(name):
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
        self.api = api
        ip = ipaddress.IPv4Address(target)
        if not any(
            ip in ipaddress.ip_network(n)
            for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
        ):
            raise ValueError("outside lab")
        self.target = str(ip)

    def precheck(self):
        if self.readback():
            raise RuntimeError("already blocked")


class FortiGateBlock(Block):
    root = "/api/v2/cmdb/firewall/"
    group = root + "addrgrp/BLUE-QUARANTINE"

    def __init__(self, api, target, incident):
        super().__init__(api, target)
        self.name = "blue-" + str(UUID(incident))
        self.path = self.root + "address/" + self.name
        self.member = self.group + "/member"
        self.subnet = self.target + " 255.255.255.255"

    def readback(self):
        group = self.api.get(self.group).raise_for_status().json()["results"][0]
        return self.name in {m["name"] for m in group["member"]}

    def precheck(self):
        super().precheck()
        if self.api.get(self.path).status_code != 404:
            raise RuntimeError("address unavailable")

    def apply(self):
        self.api.post(
            self.root + "address", json={"name": self.name, "subnet": self.subnet}
        ).raise_for_status()
        self.api.post(self.member, json={"name": self.name}).raise_for_status()

    def rollback(self):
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
        result = self.api.get(self.root + "list/BLUE_BLOCK").raise_for_status().json()
        return self.target in {row["ip"] for row in result["rows"]}

    def apply(self):
        self.api.post(
            self.root + "add/BLUE_BLOCK", json={"address": self.target}
        ).raise_for_status()

    def rollback(self):
        self.api.post(
            self.root + "delete/BLUE_BLOCK", json={"address": self.target}
        ).raise_for_status()
        return not self.readback()


class ProxmoxIsolate:
    intent = "isolate_host"

    def __init__(self, api, node, vmid, expected_name):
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
        data = self.api.get(self.path).raise_for_status().json()["data"]
        if data["name"] != self.name or [
            k for k in data if re.fullmatch("net[0-9]+", k)
        ] != ["net0"]:
            raise RuntimeError("VM configuration mismatch")
        return data

    def readback(self):
        return "link_down=1" in self.config()["net0"].split(",")

    def precheck(self):
        self.before = self.config()
        if "link_down=1" in self.before["net0"].split(","):
            raise RuntimeError("link already down")
        self.down = (
            ",".join(v for v in self.before["net0"].split(",") if v != "link_down=0")
            + ",link_down=1"
        )

    def apply(self):
        self.api.put(
            self.path, data={"net0": self.down, "digest": self.before["digest"]}
        ).raise_for_status()

    def rollback(self):
        current = self.config()
        if sorted(current["net0"].split(",")) != sorted(self.down.split(",")):
            raise RuntimeError("NIC changed")
        self.api.put(
            self.path, data={"net0": self.before["net0"], "digest": current["digest"]}
        ).raise_for_status()
        return not self.readback()


class ADDisableUser:
    intent = "disable_user"

    def __init__(self, target):
        import winrm

        url = os.environ["AD_URL"]
        if not re.fullmatch("labuser(0[1-9]|1[0-9]|20)", target) or not url.startswith(
            "https://"
        ):
            raise ValueError("test users and TLS only")
        self.target = target
        self.session = winrm.Session(
            url,
            auth=(os.environ["AD_ACCOUNT"], os.environ["AD_PASSWORD"]),
            transport="ntlm",
            server_cert_validation="validate",
            operation_timeout_sec=10,
            read_timeout_sec=15,
        )

    def run(self, command):
        script = """$ErrorActionPreference='Stop'
$ou='OU=Lab-TestUsers,'+(Get-ADDomain).DistinguishedName
$u=Get-ADUser -SearchBase $ou -SearchScope OneLevel -Filter "SamAccountName -eq 'TARGET'"
if (!$u -or $u.adminCount -eq 1) { throw 'OU check failed' }
""".replace("TARGET", self.target).replace(
            "-SearchBase", "-Properties adminCount -SearchBase"
        )
        result = self.session.run_ps(script + command)
        if result.status_code:
            raise RuntimeError("AD operation failed")
        return result.std_out.decode().strip()

    def readback(self):
        status = self.run("Write-Output $u.Enabled")
        if status not in {"True", "False"}:
            raise RuntimeError("ambiguous AD readback")
        return status == "False"

    def precheck(self):
        if self.readback():
            raise RuntimeError("already disabled")
        self.guid = str(UUID(self.run("Write-Output $u.ObjectGUID.Guid")))

    def change(self, verb):
        self.run(
            f"if ($u.ObjectGUID.Guid -ne '{self.guid}') {{ throw 'User changed' }}; {verb}-ADAccount -Identity $u.ObjectGUID"
        )

    def apply(self):
        self.change("Disable")

    def rollback(self):
        self.change("Enable")
        return not self.readback()


class NftIsolate:
    intent = "isolate_host"

    def __init__(self, target):
        if target not in ("LIN01", "LIN02"):
            raise ValueError("Linux lab hosts only")
        self.target = target

    def run(self, verb):
        return subprocess.check_output(
            [
                "ssh",
                "-oBatchMode=yes",
                "-oStrictHostKeyChecking=yes",
                "svc-blue@" + self.target,
                "sudo",
                "-n",
                "/usr/local/sbin/blue-isolate",
                verb,
            ],
            timeout=10,
            text=True,
        ).strip()

    def readback(self):
        status = self.run("status")
        if status not in {"active", "clear"}:
            raise RuntimeError("unknown nft state")
        return status == "active"

    def precheck(self):
        if self.readback():
            raise RuntimeError("table exists")

    def apply(self):
        self.run("apply")

    def rollback(self):
        self.run("release")
        return not self.readback()
