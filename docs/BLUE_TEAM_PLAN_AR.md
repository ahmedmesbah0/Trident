# خطة الـ Blue Team بالظبط (FortiGate + Proxmox)

> **State on 2026-12-26.** دي الخطة الأصلية. اللي اتنفذ فعلًا مكتوب في [SRS_COVERAGE](SRS_COVERAGE.md) و[TASKS](TASKS.md). الفايروال التاني بقى OPNsense وشغال، والحجب الحقيقي شغال عليه بموافقة شخص تاني.

الملف ده ملخص بالعربي. التفاصيل والأوامر في [TECHNICAL_WORKFLOW.md](archive/TECHNICAL_WORKFLOW.md)، والتاسكات بأرقامها في [TASKS.md](TASKS.md).

## الفكرة في سطرين
إنت مسؤول عن نظام بيستقبل logs من فايروالين + ويندوز/AD + لينكس، يحطهم في schema واحدة، يكتشف الهجوم بـ rules + ML ويشرح ليه (XAI)، ويعمل containment آمن (block / isolate / disable user) بموافقة بشرية للحاجات الخطيرة، وفي الآخر يبعت incident بالـ MTTD/MTTC/MTTR لـ GRC.
ده بالظبط M05 + M06 + M07 + نصيبك من M01 في الـ SRS.

## الوضع الحالي في الـ repo
- الكود موجود وشغال على fixtures وعلى جهاز ويندوز (Docker Desktop + WSL).
- الـ response driver الحقيقي مش موجود: `blue/drivers.py` بيعمل simulation بس.
- الـ FortiGate listener موجود بس بيرمي الـ IPs والـ device time، وده لازم يتصلح علشان M05-04 وعلشان تعرف تعمل block.
- مفيش فايروال تاني حقيقي (M05-01 بيطلب اتنين على الأقل).

## هتعمل إيه بالترتيب

1. **قرارات قبل أي حاجة (T-0001):** اسأل الدكتور: فيه Cisco متاح؟ لو لأ، ينفع OPNsense (فيه Suricata) يبقى الفندور التاني؟ واكتب إصدار FortiOS (`get system status`) وإصدار Proxmox.
2. **عزل اللاب (T-0002):** الـ trunk بين الـ FortiGate والـ Proxmox يشيل VLANs اللاب بس، ومفيش policy من اللاب للـ wan.
3. **Proxmox (T-0003):** bridge اسمه `vmbr1` VLAN-aware، وتعمل VMs دي:
   - blue-soc (Ubuntu، عليه Docker والسيستم بتاعك) — VLAN 20
   - grc (يوسف) — VLAN 20
   - DC01 + WS01 (ويندوز) — VLAN 30
   - LIN01 + LIN02 (لينكس) — VLAN 40
   - OPNsense بين الـ Red والـ FortiGate — VLAN 60 / 50
   - red-agent (زياد) — VLAN 50
   وبعدين snapshot لكل VM.
4. **FortiGate (T-0004 لـ T-0007):** VLAN interfaces، policies كلها `logtraffic all`، DNS filter بيعمل log لكل domain (علشان DNS tunneling)، syslog لـ blue-soc على UDP 5514، وaddress group اسمه `BLUE-QUARANTINE` عليه deny policy فوق، وAPI user صلاحياته address بس ومسموح له من blue-soc بس.
5. **الفايروال التاني (T-0008):** OPNsense يبعت syslog على 5515، وفيه alias للـ block.
6. **الأجهزة (T-0010, T-0011):** على الـ DC: audit policy لـ 4624/4625/4769/4688 ويوزرز وهميين في OU اسمه `Lab-TestUsers`. على WS01: Sysmon. على اللينكس: قواعد auditd للـ cron والـ sudoers.
7. **شغّل السيستم على blue-soc (T-0012):** نفس خطوات الـ README بس بـ `.venv/bin/`.
8. **الكود اللي ناقص (T-0013 لـ T-0028)، بالأولوية:**
   - صلّح الـ FortiGate parser (الوقت + IPs + devid + raw_log).
   - parser للـ OPNsense.
   - collector يشتغل على الـ VMs ويبعت لـ blue-soc (`--server`).
   - rules للـ 3 سيناريوهات.
   - drivers حقيقية: FortiGate block، OPNsense block، Proxmox isolate (`link_down=1`)، AD disable، nftables.
   - اربطهم بالـ policy الموجودة واعمل probes مستقلة تثبت إن الـ block اشتغل فعلا.
9. **الداتا والـ ML (T-0019, T-0020):** سجّل benign + هجمات من اللاب الحقيقي، اقسمهم train/val/test حسب الـ run، وطلّع confusion matrix وthreshold.
10. **التكامل (T-0029):** API-01..04 مع زياد ويوسف قدام شاهد.
11. **السيناريوهات الـ 3 لايف (T-0030 لـ T-0032):**
    - S1 شبكة: DNS tunneling ← block تلقائي على الـ FortiGate.
    - S2 ويندوز: password spray ← disable user بعد الموافقة.
    - S3 لينكس: cron + sudo ← isolate من Proxmox بعد الموافقة.
12. **التسليم (T-0036 لـ T-0039):** التقرير والفيديو والعرض والـ release.

## حاجات لازم تبقى واخد بالك منها
- الـ DC والـ blue-soc والـ GRC والفايروالات والـ Proxmox ممنوع أي action عليهم (M07-03).
- isolate وdisable user دايما محتاجين موافقة بشرية، حتى لو الـ ML واثق.
- الـ `X-Exercise-Run-ID` عمره ما يدخل الـ ML (DEP-02)، وده هيتسأل عليه في المناقشة.
- الـ API keys في `.env` بس، مش في GitHub.
- كل أمر FortiOS / OPNsense مكتوب عليه [VERIFY] جربه على الإصدار بتاعك الأول.
