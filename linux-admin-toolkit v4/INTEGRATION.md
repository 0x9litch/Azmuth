# ربط الـ TUI (أو أي برنامج) بالـ Dashboard

الـ Dashboard مش بتسحب بيانات من السيرفر. أي برنامج على السيرفر **يبعت** بياناته لـ API كل ~5 ثواني:

```
TUI / core / agent.py  ──POST /api/ingest + X-Agent-Key──▶  Backend  ──▶  Supabase  ──▶  Dashboard
```

مفيش فرق عند الـ Backend بين `agent.py` وأي برنامج تاني (C# / Go / C++ ...). المهم **نفس الـ JSON**.

> **الـ TUI الحالية (Azmuth):** مفيش داعي تكتب أي كود. استخدم الجسر الجاهز في `integrations/azmuth/` (شوف README جواه).
> باقي الملف ده لأي برنامج تاني عايز يبعت بياناته مباشرة.

## 1) المفتاح
من الـ Dashboard: Servers ← Add server ← انسخ المفتاح `ak_...` (بيظهر مرة واحدة).
كل سيرفر له مفتاح. المفتاح ده هو الهوية، فما تحطوش في الكود ولا في Git. حطوه في متغير بيئة أو ملف إعدادات.

## 2) الطلب
```
POST {BACKEND_URL}/api/ingest
Header: X-Agent-Key: ak_xxxxx
Header: Content-Type: application/json
```
- نجح: `200`.  مفتاح غلط: `401`.  الحد الأقصى لحجم الطلب 2 MB.
- السيرفر بيظهر **online** بعد أول طلب، ولو سكت 30 ثانية بيتحول **offline**.

## 3) الـ JSON (camelCase)
| الحقل | النوع | ملاحظات |
|---|---|---|
| `hostname`, `os` | string | اختياري |
| `cpuPercent` | number | 0–100 للجهاز كله |
| `cpuCores` | int | |
| `memTotal`, `memUsed` | int (bytes) | `memUsed` = المستخدم فعليًا (من غير الـ cache) |
| `memPercent` | number | 0–100 |
| `disks[]` | `{mount, total, used, percent}` | bytes + نسبة |
| `netRxBps`, `netTxBps` | int | bytes/sec (معدل، مش إجمالي) |
| `uptimeS` | int | ثواني |
| `load1m` | number أو null | |
| `processes[]` | `{pid, name, user, cpu, mem, status}` | `cpu` 0–100 (زي Task Manager)، `mem` bytes (RSS) |
| `connections[]` | `{localAddr, localPort, remoteAddr, remotePort, state, pid, process}` | TCP، `state` زي `ESTABLISHED` / `LISTEN` |

الـ Backend بيقص المدخلات: أقصى 500 process و1000 connection و64 disk، والأرقام بتتقيّد في نطاقها. فمفيش داعي تبعتوا أكتر من كده.
جرّبوا الشكل الحقيقي بأمر واحد: `python agent.py --print-json`

## 4) أمثلة

### Python (لو الـ TUI بـ Python): أسهل طريقة
حطوا `agent.py` جنب الكود، وبعدين:
```python
from agent import Collector, post

c = Collector()                                  # مرة واحدة
while True:
    time.sleep(5)
    data = c.snapshot()                          # نفس الأرقام تتعرض في الـ TUI
    post("http://BACKEND:5000", KEY, data)       # وتتبعت للـ Dashboard
```
كده الـ TUI والـ Dashboard بيعرضوا **نفس الأرقام بالظبط** من نفس المصدر.

### C# / .NET
```csharp
using System.Net.Http.Json;

var http = new HttpClient { BaseAddress = new Uri("http://localhost:5000") };
http.DefaultRequestHeaders.Add("X-Agent-Key", Environment.GetEnvironmentVariable("AGENT_KEY"));

var payload = new {
    hostname = Environment.MachineName, os = "Linux",
    cpuPercent = 42.5, cpuCores = Environment.ProcessorCount,
    memTotal = 16_000_000_000L, memUsed = 7_200_000_000L, memPercent = 45.0,
    disks = new[] { new { mount = "/", total = 500_000_000_000L, used = 300_000_000_000L, percent = 60.0 } },
    netRxBps = 1_250_000L, netTxBps = 320_000L, uptimeS = 86_400L, load1m = 0.8,
    processes = new[] { new { pid = 1, name = "nginx", user = "root", cpu = 1.2, mem = 52_000_000L, status = "sleeping" } },
    connections = new[] { new { localAddr = "0.0.0.0", localPort = 22, remoteAddr = (string?)null,
                                remotePort = (int?)null, state = "LISTEN", pid = (int?)900, process = "sshd" } }
};
var res = await http.PostAsJsonAsync("/api/ingest", payload);   // بيستخدم camelCase تلقائيًا
res.EnsureSuccessStatusCode();
```

### Go
```go
body, _ := json.Marshal(map[string]any{
    "cpuPercent": 42.5, "cpuCores": 8, "memTotal": 16000000000, "memUsed": 7200000000,
    "memPercent": 45.0, "netRxBps": 1250000, "netTxBps": 320000, "uptimeS": 86400,
    "disks": []map[string]any{{"mount": "/", "total": 500000000000, "used": 300000000000, "percent": 60.0}},
})
req, _ := http.NewRequest("POST", backend+"/api/ingest", bytes.NewReader(body))
req.Header.Set("X-Agent-Key", key)
req.Header.Set("Content-Type", "application/json")
resp, err := http.DefaultClient.Do(req)
```

### curl (للتجربة السريعة)
```bash
curl -X POST http://localhost:5000/api/ingest -H "X-Agent-Key: ak_xxx" -H "Content-Type: application/json" \
  -d '{"cpuPercent":50,"cpuCores":4,"memTotal":8000000000,"memUsed":4000000000,"memPercent":50,"netRxBps":0,"netTxBps":0,"uptimeS":100}'
```

## 5) قواعد مهمة للتكامل
1. **لا تبعتوا كل شغلة بسرعة:** كل 5 ثواني كفاية، وأقل من ثانية بيحمّل قاعدة البيانات من غير فايدة.
2. **حساب CPU للعمليات:** قسّموه على عدد الأنوية عشان يبقى 0–100. ومتبعتوش عملية Idle.
3. **لو الـ TUI بتنفّذ أوامر** (kill / restart service): ده من جهة الـ TUI بس. الـ Dashboard للمراقبة فقط وعمدًا مفيهاش تنفيذ أوامر.
4. لو الاتصال فشل، كمّلوا ومتوقفوش البرنامج (زي `agent.py` بيعمل).
