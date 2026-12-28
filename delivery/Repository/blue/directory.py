"""The two directory questions the response needs, without a shell on the domain controller.

LDAP over TLS changes one flag of one synthetic account. Kerberos answers whether an account may log on, without its
password, so the check does not depend on the change it checks. Both use a small BER encoder, no extra package."""

import os
import re
import secrets
import socket
import ssl

ACCOUNT = re.compile(r"labuser(0[1-9]|1[0-9]|20)")  # the synthetic users of OU=Lab-TestUsers, nothing else
DISABLED = 2  # ADS_UF_ACCOUNTDISABLE


def tlv(tag, *parts):
    # tlv(): encode a BER tag-length-value — بيرمّز الوسم والطول والقيمة
    body = b"".join(parts)
    size = len(body)
    if size < 128:
        return bytes([tag, size]) + body
    raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([tag, 128 + len(raw)]) + raw + body


def number(value, tag=2):
    # number(): encode a signed integer TLV — بيرمّز عدد صحيح بإشارته
    return tlv(tag, value.to_bytes(value.bit_length() // 8 + 1, "big", signed=True))


def word(value, tag=4):
    # word(): encode a string as a TLV — بيرمّز النص مع الوسم والطول
    return tlv(tag, value.encode())


def items(data):
    """The TLV elements in a constructed value, as (tag, value)."""
    # items(): parse TLV elements into (tag, value) pairs — بيفكّ عناصر الـ TLV لأزواج تاج وقيمة
    out, at = [], 0
    while at < len(data):
        tag, size, at = data[at], data[at + 1], at + 2
        if size > 127:
            count = size - 128
            size, at = int.from_bytes(data[at : at + count], "big"), at + count
        if at + size > len(data):
            raise ValueError("truncated")
        out.append((tag, data[at : at + size]))
        at += size
    return out


def exactly(sock, size):
    # exactly(): read exactly N bytes or fail — بيقرأ بالظبط N بايت وإلا بيفشل
    data = b""
    while len(data) < size:
        more = sock.recv(size - len(data))
        if not more:
            raise OSError("connection closed")
        data += more
    return data


# ---- Kerberos -------------------------------------------------------------------------------------------------------

def request(account, realm):
    """An AS-REQ without pre-authentication data. It carries no secret and cannot log anyone on."""
    # request(): build an AS-REQ with no pre-auth data — بيبني رسالة AS-REQ من غير بيانات سرية
    name = lambda kind, *parts: tlv(0x30, tlv(0xA0, number(kind)), tlv(0xA1, tlv(0x30, *(word(p, 0x1B) for p in parts))))
    body = tlv(
        0x30,
        tlv(0xA0, tlv(3, b"\0\0\0\0\0")),
        tlv(0xA1, name(1, account)),
        tlv(0xA2, word(realm, 0x1B)),
        tlv(0xA3, name(2, "krbtgt", realm)),
        tlv(0xA5, word("20370913024805Z", 0x18)),
        tlv(0xA7, number(secrets.randbelow(2**31))),
        tlv(0xA8, tlv(0x30, number(18), number(17), number(23))),
    )
    return tlv(0x6A, tlv(0x30, tlv(0xA1, number(5)), tlv(0xA2, number(10)), tlv(0xA4, body)))


def may_log_on(account, host, realm="TRIDENT.LAB", timeout=5):
    """True when the domain controller asks this account for its password, False when the account is disabled or
    locked. None for every other answer, because that proves nothing."""
    # may_log_on(): probe over Kerberos if an account can log on — بيختبر لو الحساب مسموح له يسجّل دخول
    try:
        with socket.create_connection((host, 88), timeout) as sock:
            message = request(account, realm)
            sock.sendall(len(message).to_bytes(4, "big") + message)
            size = int.from_bytes(exactly(sock, 4), "big")
            if size > 65536:
                return None
            ((tag, body),) = items(exactly(sock, size))
            if tag != 0x7E:  # KRB-ERROR is the only expected reply
                return None
            ((_, fields),) = items(body)
            code = next(int.from_bytes(items(v)[0][1], "big") for t, v in items(fields) if t == 0xA6)
    except (OSError, ValueError, IndexError, StopIteration):
        return None
    return {25: True, 18: False}.get(code)  # PREAUTH_REQUIRED, CLIENT_REVOKED


# ---- LDAP -----------------------------------------------------------------------------------------------------------

class Directory:
    """One TLS connection for each question. The certificate of the domain controller is pinned."""

    def __init__(self):
        # __init__(): read AD env config and pin the TLS cert — بيقرا إعدادات الدومين وبيثبّت شهادة الاتصال
        self.host = os.environ["AD_HOST"]
        self.name = os.environ["AD_NAME"]
        self.root = "OU=Lab-TestUsers," + ",".join("DC=" + p for p in self.name.split(".")[1:])
        self.login = os.environ["AD_ACCOUNT"], os.environ["AD_PASSWORD"]
        self.tls = ssl.create_default_context(cafile=os.environ["AD_CA"])

    def ask(self, *operations):
        # ask(): bind then run LDAP operations over TLS — بيتصل بالدليل وبينفّذ العمليات عبر قناة مشفّرة
        out = []
        with socket.create_connection((self.host, 636), 5) as raw, self.tls.wrap_socket(raw, server_hostname=self.name) as sock:
            bind = tlv(0x60, number(3), word(self.login[0]), word(self.login[1], 0x80))
            for i, operation in enumerate((bind, *operations), 1):
                sock.sendall(tlv(0x30, number(i), operation))
                while True:
                    head = exactly(sock, 2)
                    size = head[1]
                    if size > 127:
                        size = int.from_bytes(exactly(sock, size - 128), "big")
                    if size > 1 << 20:
                        raise RuntimeError("oversized directory answer")
                    tag, value = items(exactly(sock, size))[1]
                    if tag == 0x64:
                        out.append(value)
                    elif tag in (0x61, 0x65, 0x67):
                        code = int.from_bytes(items(value)[0][1], "big")
                        if code:
                            raise RuntimeError(f"directory refused, code {code}")
                        break
        return out

    def flags(self, account):
        """Distinguished name and userAccountControl of one lab account directly inside the test OU."""
        # flags(): fetch DN and userAccountControl of a lab account — بيجيب الـ DN وحالة الحساب من الدليل
        if not ACCOUNT.fullmatch(account):
            raise ValueError("lab test accounts only")
        found = self.ask(tlv(
            0x63, word(self.root), number(1, 10), number(0, 10), number(2), number(5), tlv(1, b"\0"),
            tlv(0xA3, word("sAMAccountName"), word(account)), tlv(0x30, word("userAccountControl"), word("adminCount")),
        ))
        if len(found) != 1:
            raise RuntimeError("account not in the test OU")
        (_, dn), (_, attributes) = items(found[0])
        values = {}
        for _, pair in items(attributes):
            (_, key), (_, held) = items(pair)
            values[key.decode().lower()] = [v.decode() for _, v in items(held)]
        if values.get("admincount", ["0"]) != ["0"]:
            raise RuntimeError("privileged account")
        return dn.decode(), int(values["useraccountcontrol"][0])

    def replace(self, dn, old, new):
        """Removes the old value and adds the new one in one step, so a change made meanwhile makes it fail."""
        # replace(): swap old flag value for new atomically — بيبدّل القيمة القديمة بالجديدة في خطوة واحدة
        change = lambda kind, value: tlv(0x30, number(kind, 10), tlv(0x30, word("userAccountControl"), tlv(0x31, word(str(value)))))
        self.ask(tlv(0x66, word(dn), tlv(0x30, change(1, old), change(0, new))))
