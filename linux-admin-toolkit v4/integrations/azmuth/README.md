# ربط Azmuth (الـ TUI) بالـ Dashboard

```
سيرفرات Linux ──SSH──▶ Azmuth TUI ──API (127.0.0.1:8765)──▶ azmuth_bridge.py ──POST /api/ingest──▶ Backend ──▶ Dashboard
```

الـ TUI بتجمع البيانات بالـ SSH وبتفتح API للقراءة فقط على نفس الجهاز. الجسر `azmuth_bridge.py` بيقرأ منها كل 5 ثواني
ويبعت لنفس الـ `/api/ingest` اللي بيستخدمه الـ agent. **مفيش تعديل في الـ TUI ولا في الـ Backend**، ومفيش مكتبات تتسطّب (Python فقط).

> الجسر لازم يشتغل **على نفس الجهاز والمستخدم اللي شغال عليه الـ TUI**، لأن الـ API متاحة على `127.0.0.1` فقط
> ولأن التوكن في `~/.config/azmuth/api-token`. أما الـ Backend فممكن يكون في أي مكان (`dashboard_url`).

## إعدادات اختيارية في bridge.json
| المفتاح | الافتراضي | معناه |
|---|---|---|
| `send_logs` | `true` | إرسال اللوج للـ Dashboard |
| `log_level` | `"WARNING"` | أقل مستوى يتبعت: `INFO` / `WARNING` / `ERROR` / `CRITICAL` |
| `max_log_batch` | `500` | أقصى عدد سطور في الطلب الواحد |
| `send_incidents` | `true` | إرسال الـ Incidents |

## الخطوات

1. **في الـ TUI:** وصّل السيرفرات (`C`)، وبعدين اضغط **`A`** لتشغيل الـ API. هيظهر `api: ON :8765` في الشريط العلوي.
2. **على الـ Backend:** حط متغير البيئة `Bridge__ApiKey` (مفتاح طويل عشوائي، 16 حرف على الأقل). من غيره الطريقة دي معطّلة.
3. **أنشئ ملف الإعدادات:**
   ```bash
   cd integrations/azmuth
   python3 azmuth_bridge.py --init --dashboard-url http://BACKEND:5000
   ```
4. **افتح `bridge.json`** وحط قيمة `Bridge__ApiKey` في `"bridge_key"`. (أو بمتغير بيئة `BRIDGE_KEY`.)
   - `"servers": []` = كل سيرفرات Azmuth تتبعت وتتسجّل في الـ Dashboard لوحدها.
   - عايز سيرفرات معينة بس؟ اكتب أسماءها: `"servers": ["web-srv", "db-srv"]`.
   - الطريقة القديمة لسه شغالة: مفتاح لكل سيرفر `"servers": {"web-srv": "ak_..."}` (بيتاخد من تاب Servers ← Add server).
5. **شغّل الجسر:**
   ```bash
   python3 azmuth_bridge.py
   ```
   هيطبع `web-srv: sending to the dashboard.` والسيرفر يظهر **online** في الـ Dashboard خلال ثواني.

للتجربة من غير إرسال: `python3 azmuth_bridge.py --once --dry-run` بيطبع اللي هيتبعت ويخرج.

## إيه اللي بيتنقل

| في الـ Dashboard | المصدر في Azmuth |
|---|---|
| CPU، RAM، Load، Uptime، اسم الجهاز والنظام | `/servers/{name}/metrics` |
| قرص `/` (الجذر) | `disk_root` |
| جدول Processes (أعلى 150 بالـ CPU) | `/servers/{name}/processes` |
| **Logs** (صفحة Logs) | `/servers/{name}/logs` (افتراضيًا WARNING وأعلى، بشكل تدريجي بـ `since`) |
| **Incidents** (صفحة Incidents + n8n) | `/incidents` + `/incidents/{id}` (بيتبعت لما يتغيّر فقط) |
| online / offline | السيرفر `connected` في الـ TUI. لو انقطع الـ SSH أو اتقفل الـ TUI يظهر offline بعد ~30 ثانية |

التنبيهات (CPU/RAM/Disk 90%) بتشتغل في الـ Dashboard على الأرقام دي زي أي سيرفر.

## حدود لازم تعرفها (مش عيب في الجسر)

- **الشبكة (Download/Upload) و TCP Connections فاضية** لأن الـ TUI مش بتجمعها حاليًا. يتحل بإضافة قراءة `/proc/net/dev` و`ss` في `backend/monitoring.py` عند الفريق، وبعدها أضيفها للجسر.
- **قرص واحد فقط** (`/`).
- **نسبة CPU للعمليات** هي نفس قيمة `ps pcpu` اللي بتعرضها الـ TUI: متوسط على عمر العملية كلها (مش لحظي)، وممكن تعدّي 100% لو العملية متعددة الخيوط. متعمّد عشان الأرقام تتطابق في الواجهتين. (الـ CPU الكلي للجهاز لحظي ومحسوب في الـ TUI.)
- **الـ Services** لسه مش في الـ Dashboard. الـ Incidents والـ Logs اتضافوا (صفحتين في الـ Dashboard).
- الـ API بتاعتهم لها حد **600 طلب/دقيقة مشترك** مع أي عميل تاني (مثلًا n8n). الجسر بيستهلك حوالي `12 × (2 + 3 × عدد السيرفرات)` طلب/دقيقة، يعني 5 سيرفرات ≈ 200 (من 600). لو كثّرت السيرفرات زوّد `interval`.

## لو حصلت مشكلة

| الرسالة | السبب والحل |
|---|---|
| `Cannot reach Azmuth ... Is the TUI running with the API on (key A)?` | الـ TUI مقفولة أو الـ API مش شغالة. اضغط `A` |
| `Azmuth rejected the token (401)` | التوكن اتغيّر (`rotate token`). الجسر بيعيد قراءته لوحده في الدورة الجاية |
| `Cannot read the Azmuth API token` | شغّل الجسر بنفس مستخدم الـ TUI، أو حط `AZMUTH_TOKEN=...` كمتغير بيئة |
| `Azmuth refused the Host header (421)` | `azmuth_url` لازم يبقى `http://127.0.0.1:8765` (مش IP الشبكة) |
| `the dashboard rejected the key (401)` | `bridge_key` غلط أو الـ Backend شغال من غير `Bridge__ApiKey`. (لو بتستخدم مفتاح سيرفر: غلط أو اتمسح) |
| `cannot reach the dashboard at ...` | الـ Backend مش شغال، أو `dashboard_url` غلط. لو الجسر داخل **WSL** والـ Backend على Windows، استخدم IP الـ Windows بدل `localhost` |
| `not connected in Azmuth, nothing sent` | السيرفر مش متوصل في الـ TUI (`c`). ده طبيعي ويظهر offline في الـ Dashboard |

## تشغيله دائمًا (اختياري)

```ini
# /etc/systemd/system/azmuth-bridge.service  (غيّر YOU والمسار)
[Unit]
Description=Azmuth to Dashboard bridge
After=network-online.target

[Service]
User=YOU
WorkingDirectory=/home/YOU/linux-admin-toolkit/integrations/azmuth
ExecStart=/usr/bin/python3 azmuth_bridge.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```
لكن الـ TUI نفسها لازم تفضل شغالة والـ API مفعّلة (`A`)، فمفيش فايدة من الخدمة من غيرها.

## الاختبارات
```bash
python3 test_bridge.py     # 25 اختبار بـ Azmuth و Dashboard مزيّفين، من غير شبكة
```

## بديل: ASP.NET يقرأ من الـ API مباشرة
ملف `docs/API.md` عند الـ TUI يقترح إن الـ ASP.NET هو اللي يسحب من `127.0.0.1:8765`. ده يشتغل بس لو الـ Backend على **نفس الجهاز**
مع الـ TUI. الجسر أنسب لأنه بيشتغل جنب الـ TUI ويبعت لأي Backend (حتى على VPS)، ومش بيحتاج تعديل في الكود الحالي.
