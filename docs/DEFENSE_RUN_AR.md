# دليل التشغيل قدّام الدكتور — TRIDENT

الملف ده بيقول لك **ازاي تشغّل الثلاث مشاريع لايف** خطوة بخطوة في المناقشة: Red و Blue و GRC.
للشرح النظري للكود استعمل [دليل المناقشة](DEFENSE_AR.md)، ولخريطة المشروع [STRUCTURE](../STRUCTURE.md).

> كل الداتا صناعية. اللاب معزول. الـ FortiGate الحقيقي بيبعت لوجات مموّهة بس وما بنلمسوش.

---

## 0) قبل ما تبدأ (مرة واحدة)

على اللابتوب اللي فيه مفتاح SSH بتاع اللاب:

```powershell
# يفتح كونسول البلو والـ GRC على اللابتوب عبر نفق SSH (بيقفل بعد ساعة)
powershell -NoProfile -ExecutionPolicy Bypass -File lab\ct\open-soc.ps1
```

- كونسول البلو:  `http://127.0.0.1:18141/telemetry`
- كونسول الـ GRC: `https://localhost:18443/`  (analyst / riskowner / ciso / auditor — الباسوردات على السيرفر)

لو عايز تتأكد إن الخدمات شغّالة على السيرفر:

```bash
ssh -i ~/.ssh/trident_lab root@172.16.1.10 'pct list | grep -E "4110|4113|4114|4120"'
# 4110 blue-soc ، 4113 lin01 ، 4114 trident-grc ، 4120 trident-red
```

### عناوين ثابتة (IP) ومنفذ الـ AI

- كل الأجهزة بعناوين **ستاتيك**: blue-soc `10.41.20.20`، lin01 `10.41.20.41`، GRC `10.41.20.30`،
  **الريد `172.16.1.40`** (كان DHCP وكان بيتعارض مع OPNsense، فاتثبّت). OPNsense WAN `172.16.1.4`
  مثبّت بحجز MAC على الـ FortiGate.
- **مهم للـ FortiGate (إنتاج):** اعمل reserve/exclude للعنوانين `172.16.1.4` (OPNsense) و`172.16.1.40`
  (الريد) في بول الـ DHCP بتاع FortiGate، عشان مفيش جهاز تاني ياخدهم ويرجع التعارض. ده بإيدك إنت.
- الـ AI (Blue broker + GRC) بيطلع للنت عبر OPNsense فقط لـ `openrouter.ai:443` (deny-by-default لأي حاجة تانية).

### فحص صحة سريع قبل المناقشة (مهم: شغّله الأول)

```bash
# 1) الريد عنده نت (Groq) والـ OPNsense عنده نت (openrouter)
ssh -i ~/.ssh/trident_lab root@172.16.1.10 'pct exec 4120 -- getent hosts api.groq.com >/dev/null && echo red-net-OK; \
  pct exec 4110 -- /opt/trident/runtime/bin/python3 -c "import socket;print(\"soc openrouter:\",socket.gethostbyname(\"openrouter.ai\"))"'
# 2) alias الـ AI على الفايروول مش فاضي (لو فاضي: اعمل reconfigure للـ alias في OPNsense)
#    لو الـ Blue/GRC AI رجّع 503 "No validated provider response" — غالباً الـ alias فاضي.
```

لو أي واحدة فشلت، الـ AI الحي مش هيشتغل — راجع قسم المشاكل في آخر الملف.

---

## 1) Blue Team (CNC 411) — الكشف والاستجابة

افتح كونسول البلو، وبعدين شغّل سيناريو هجوم كامل من اللابتوب:

```bash
bash lab/ct/playbook-e2e.sh tunnel
# سيناريوهات تانية: sudoers · cron · spray · kerberoast · arp · lateral
```

ورّي للجنة في الكونسول بالترتيب ده:
1. **Telemetry** — التغذيات الحية وعدّاداتها وحالتها.
2. **Overview / Cases** — الكيس اتفتح من قاعدة ارتباط، ومعاه **الـ brief (XAI)**: الفروق عن الخط الأساسي + تقنية ATT&CK + الإجراء المقترح.
3. **Approvals** — طلب الاحتواء بيستنى موافقة شخص تاني (توقيع)، وبعدها بيتنفّذ إجراء واحد قابل للتراجع ويتأكد منه ببروبين.
4. **الإيصال للـ GRC** — بعد الاستجابة بيتبعت حادثة للـ GRC وتحدّث المخاطر.

نقطة قوة تقولها: **مفيش احتواء تلقائي على داتا مش متأكدين منها** — الموديل بيفشل بأمان (شوف [E02-01 في التغطية](SRS_COVERAGE.md)).

---

## 2) GRC (CNC 419) — المخاطر والامتثال والـ LLM

افتح كونسول الـ GRC وادخل بأدوار مختلفة (analyst / ciso) وورّي:
1. **Risk register / BIA / Optimizer** — الحساب كله من الأدلة والإصدار الأخير للحادثة.
2. **الـ LLM + RAG** — زرار "Analyse with AI" و "ask the regulations": الموديل بيقترح والكود بيتأكد من **كل اقتباس ورقم**، والاقتراحات متعلّم عليها "AI" وما بترفعش التغطية إلا بعد ما بني آدم يأكّد.
3. **Audit chain** — كل نداء LLM وكل قرار متسجّل في سلسلة hash متصلة.

لو عايز تثبت الـ LLM شغّال قدّامهم (بياخد ~7 نداءات للمزوّد):

```bash
bash lab/ct/grc-deploy.sh --ai
# بيطبع RESULT PASS والأسئلة متجاوب عليها باقتباسات. النتيجة متسجّلة في
# evidence/live/T-0040/20261227/
```

---

## 3) Red Team (CNC 418) — الهجوم الحي على DVWA

مرّة واحدة: جهّز بيئة الريد (docker + DVWA على localhost + nuclei + الكود) جوه CT 4120:

```bash
bash lab/ct/red-install.sh
```

وقت المناقشة، شغّل الوكيل لايف على الهدف (محتاج مفتاح Groq في الشِل):

```bash
GROQ_API_KEY=... bash lab/ct/red-run.sh
# ولو عايزه يبعت النتايج للـ GRC كمان:
GROQ_API_KEY=... bash lab/ct/red-run.sh --post
```

> **عن الـ `--post`:** الـ GRC بيسمع على الشبكة الداخلية 10.41.20.x اللي CT 4120 مبيوصلهاش،
> فالسكربت بيحوّل التقرير ويبعته **من جوه CT 4114 (الـ GRC نفسه)** وبيقرا الـ `RED_TOKEN`
> من كونفيج الـ GRC — فمش محتاج تحط التوكن في الشِل. أول إرسال بيرجّع **201 Created**،
> وإعادة إرسال نفس التقرير بترجّع **409 Conflict** (الـ GRC idempotent على `finding_id`
> ومبيعدّش التكرار). شوف [evidence/live/T-0041/](../evidence/live/T-0041/) → `grc-post.txt`.

> **مهم:** أول 7 خطوات مزروعة (login → sqli → xss → csrf → cmd + فحص الهيدرز + nuclei)
> وبتشتغل **من غير أي نداء لـ Groq**، فالديمو بيلاقي SQLi و command injection و XSS و CSRF
> حتى لو المفتاح مش متاح. المفتاح بس بيخلّي الـ planner يكمّل خطوات أبعد من الـ chain المزروع.
> آخر رن حي محفوظ في [evidence/live/T-0041/](../evidence/live/T-0041/) (6 findings).

ورّي للجنة:
1. الوكيل **بيخطّط خطوة خطوة** (planner على Groq)، والـ **guard** بيسمح/يمنع كل خطوة بالـ allowlist.
2. الـ **executor** هو الوحيد اللي بيلمس الهدف، وكل خطوة بتتسجّل كدليل ببصمة.
3. الـ **verifier** بيأكّد الثغرة من الدليل بس — من غير دليل مفيش فايندنج.
4. التقرير بيتحوّل بالـ **grc_adapter** لشكل العقد المسطّح ويتبعت للـ GRC (نفس معرّف التمرين بيربط الريد بالبلو بالحوكمة).

نقطة قوة: الوكيل الذكي **ما بيلمسش الشبكة بنفسه** — بيقترح بس، والحارس بيقرّر.

---

## 4) الاختبارات (لو اتطلب منك)

```bash
python -m unittest discover -s tests          # Blue — 93 اختبار
python -m unittest discover -s grc/tests       # GRC — 68 اختبار
cd red && python3 test_guard.py && python3 test_grc_adapter.py   # Red — الحارس والمحوّل
```

أو على السيرفر مباشرة: `bash lab/ct/unit-check.sh`.

---

## 5) لو حاجة وقعت

| المشكلة | الحل السريع |
|---|---|
| الكونسول مش فاتح | شغّل `open-soc.ps1` تاني؛ النفق بيقفل بعد ساعة |
| الـ LLM مش بيرد | حد التوكنز اليومي خلص أو المزوّد رجّع 429 — الشرح المحلي بيفضل شغّال |
| DVWA مش بيرد | `ssh ... 'pct exec 4120 -- docker restart dvwa'` |
| خدمة GRC/Blue واقعة | أعد التثبيت: `bash lab/ct/grc-deploy.sh` أو `bash lab/ct/response-deploy.sh` (بيرجّعوا النسخة القديمة لو الفحص فشل) |

---

## خريطة سريعة: مين بيشتغل فين

| الجزء | بيشتغل على | الكود |
|---|---|---|
| Blue SOC (كشف/استجابة) | CT 4110 `blue-soc` | [blue/](../blue/README.md) |
| GRC (مخاطر/امتثال/LLM) | CT 4114 `trident-grc` | [grc/](../grc/README.md) |
| Red (وكيل هجوم على DVWA) | CT 4120 `trident-red` | [red/](../red/README.md) |
