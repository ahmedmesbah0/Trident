# TRIDENT Red Team — the code so far

## الملفات
- `contracts.py` — شكل الخطوة (Step)، والدليل (Evidence)، والفايندنج (Finding).
- `guard.py` — الحارس: بياخد الخطوة ويقول allow أو deny مع السبب.
- `executor.py` — المنفّذ: بينفذ الخطوة المسموحة ويسجل Evidence فيها وقت وبصمة sha256.
- `config.json` — نطاق الشغل: العناوين والبورتات والأدوات وأقصى عدد خطوات.
- `test_guard.py` — 8 حالات بتختبر الحارس.

## التشغيل
```
cd trident-red
python3 test_guard.py
```

## تجربة سريعة على DVWA
شغّل DVWA في دوكر على البورت 4280، وبعدها:

```python
import json
from contracts import Step
from guard import Guard
from executor import Executor

cfg = json.load(open("config.json"))
guard, executor = Guard(cfg), Executor(timeout=3)

step = Step("port_check", {"host": "127.0.0.1", "port": 4280})
print(guard.check(step, 0))
ev = executor.run(step, 0, "EV-001")
print(ev.ok, ev.exit_code, ev.sha256[:16])
print(ev.stdout)
```


## البلانر
`planner.py` بينادي موديل على OpenRouter ويرجّع خطوة واحدة. محتاج متغيرين في الشل:

```
export OPENROUTER_API_KEY="مفتاحك"
export TRIDENT_MODEL="معرّف-موديل-من-openrouter"
```

## الناقص
- الفيريفاير
- التقرير
