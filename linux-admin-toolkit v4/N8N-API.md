# واجهة n8n (لمكاوي): قراءة الـ Incidents

الـ Backend بيعرض Incidents للقراءة فقط. n8n **مش بيتصل بالسيرفرات ولا بالـ TUI**، بيسحب من الـ Backend بس.

```
Azmuth ──▶ Bridge ──▶ Backend (Supabase) ◀── GET (X-Api-Key) ── n8n
```

## الإعداد
- على الـ Backend: متغير بيئة `N8n__ApiKey` (16 حرف على الأقل، الأفضل 64 عشوائي). **لو فاضي، الواجهة معطّلة (401)**.
- في n8n: Header Auth ← الاسم `X-Api-Key` والقيمة هي المفتاح. استخدم HTTPS لو الـ Backend مش على جهاز واحد مع n8n.

## 1) أحدث الـ Incidents
```
GET {BACKEND}/api/n8n/incidents
```
| بارامتر | معناه |
|---|---|
| `status` | `active` (الافتراضي: مش resolved ومش cleared) / `open` / `investigating` / `resolved` / `all` |
| `severity` | `critical` / `error` / `warning` / `info` |
| `server` | اسم السيرفر |
| `created_since` | ISO (مثلًا `2026-11-27T10:00:00Z`): اللي **اتفتح** بعد الوقت ده |
| `updated_since` | ISO: اللي **اتغيّر** (حالة، عدد أحداث، ...) بعد الوقت ده |
| `limit` | حتى 500 |

الرد:
```json
{ "now": "2026-11-27T10:05:00Z",
  "incidents": [ { "id": "<uuid>", "extId": "INC-0001", "server": "web-srv", "severity": "error",
                   "status": "open", "category": "memory", "title": "OOM killer terminated java",
                   "rootCause": "...", "confidence": "high", "eventCount": 1, "recurring": 0,
                   "firstSeen": "...", "lastSeen": "...", "createdAt": "...", "updatedAt": "..." } ] }
```
**نمط التنبيه بدون ما يفوتك حاجة:** كل تشغيلة ابعت `created_since = now` اللي رجعت في التشغيلة اللي قبلها (خزّنه في Static Data بتاع الـ workflow).

## 2) تفاصيل Incident واحد (للـ AI أو التقرير)
```
GET {BACKEND}/api/n8n/incidents/{id}                         → JSON كامل (affected, checks, evidence)
GET {BACKEND}/api/n8n/incidents/{id}?format=markdown&mask_ips=true   → نص جاهز للـ AI
```
`mask_ips=true` بيستبدل الـ IPs الخاصة بـ `<private-ip>`. استخدمه دايمًا قبل ما تبعت لأي AI خارجي.
`{id}` هو الـ `id` (uuid) مش `extId`.

## قواعد أمان
- الواجهة **قراءة فقط**. مفيش أي طريقة تنفّذ أمر على سيرفر من الـ Backend.
- الـ `checks[].command` المكتوبة جوه الـ Incident هي **اقتراحات نصية** لمسؤول بشري. متنفّذوهاش أوتوماتيك من غير موافقة.
- اللوج الخام مش بيتبعت لـ AI خارجي. استخدم الـ Incident (الـ markdown المقنّع) بس.
- الـ Azmuth بيشيل الأسرار (passwords/tokens) قبل ما البيانات تطلع من الـ TUI.

## تجربة سريعة
```bash
curl -H "X-Api-Key: $KEY" "http://localhost:5000/api/n8n/incidents?status=active"
```
