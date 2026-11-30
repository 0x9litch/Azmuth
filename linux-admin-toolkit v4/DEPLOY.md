# تشغيل الـ Dashboard من أي جهاز

اختار واحدة من التلاتة حسب احتياجك. كلهم بيشغّلوا نفس الكود.

| الطريقة | تنفع لـ | HTTPS | المجهود |
|---|---|---|---|
| 1) نفس الشبكة (LAN) | تجربة في المعمل / البيت | لا | 5 دقايق |
| 2) نفق مؤقت (Cloudflare Tunnel / ngrok) | عرض المناقشة (Demo) من أي مكان | أيوه | 10 دقايق |
| 3) VPS + دومين | تشغيل دائم "حقيقي" | أيوه (تلقائي) | ساعة |

---
## 1) نفس الشبكة (LAN)
على الجهاز اللي عليه الـ Backend (Windows):
```powershell
# يسمح بدخول بورت 5000 (مرة واحدة، PowerShell كـ Administrator)
New-NetFirewallRule -DisplayName "AdminToolkit" -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow

cd backend\AdminToolkit.Api
$env:ConnectionStrings__Supabase = "..."          # زي ما كنت بتعمل
dotnet run --urls http://0.0.0.0:5000             # 0.0.0.0 = اقبل اتصالات من الشبكة
ipconfig                                           # دوّر على IPv4 Address، مثلًا 192.168.1.10
```
أي جهاز على نفس الواي فاي يفتح `http://192.168.1.10:5000`.
والـ agent على السيرفر: `--url http://192.168.1.10:5000`.

> ⚠️ الشبكة العامة (كافيه/جامعة) غالبًا بتمنع الأجهزة من رؤية بعض. ساعتها استخدم الطريقة 2.

## 2) نفق مؤقت للعرض (الأسهل للمناقشة)
الـ Backend يفضل شغال على `localhost:5000` عندك، والنفق بيعمله رابط HTTPS عام.

**Cloudflare Tunnel (مجاني، من غير حساب):**
```powershell
winget install --id Cloudflare.cloudflared
cloudflared tunnel --url http://localhost:5000
```
هيطلع رابط زي `https://xxxx.trycloudflare.com`. افتحه من أي جهاز، وحطه في `--url` للـ agent.
(ngrok بديل: `ngrok http 5000`.) الرابط بيتغير كل مرة، ويقفل لما تقفل الأمر.

## 3) VPS + دومين (تشغيل دائم)
محتاج: VPS لينكس (أي مزود، 1GB رام تكفي) + دومين A-record بيشاور على الـ IP.

```bash
# على السيرفر
curl -fsSL https://get.docker.com | sh
git clone <مشروعكم> && cd linux-admin-toolkit/deploy
cp .env.example .env && nano .env        # حط DB_CONNECTION و SITE_ADDRESS=دومينك
docker compose up -d --build
docker compose logs -f api               # تتأكد إنه اشتغل
```
Caddy بيجيب شهادة HTTPS لوحده. افتح `https://دومينك`.
افتح بورتات 80 و443 فقط في الـ Firewall (بورت 8080 داخلي ومش متعرّض).

**بدون Docker:** شوف التعليمات في أول `deploy/admin-toolkit-api.service`، وحط Caddy/Nginx قدامه.

---
## قبل ما تفتحه للناس (مهم)
- [ ] **غيّر باسورد قاعدة البيانات** (Supabase ← Project Settings ← Database). الباسورد القديم اتبعت في الشات.
- [ ] **اقفل التسجيل العام:** Authentication ← Sign In / Providers ← *Allow new users to sign up* = OFF. أي يوزر مسجّل يشوف كل السيرفرات.
- [ ] **HTTPS لازم** لأي وصول من برا الشبكة: مفاتيح الـ agents والتوكن بيمشوا في الـ Headers.
- [ ] مفاتيح الـ agents وملف `.env` **مش في Git** (`.gitignore` جاهز).

## مشاكل شائعة
| العَرَض | السبب |
|---|---|
| الصفحة مش بتفتح من جهاز تاني | الـ Firewall، أو الـ Backend شغال على `localhost` بدل `0.0.0.0` |
| `live` بيفضل `connecting…` | الـ proxy مش بيمرّر WebSocket (Caddy بيمرّره تلقائيًا؛ Nginx محتاج `Upgrade` headers) |
| الـ agent بيطبع `HTTP 401` | المفتاح غلط، أو السيرفر اتمسح من الـ Dashboard |
| `password authentication failed` | الباسورد في `DB_CONNECTION` غلط، أو فيه رمز زي `@` `;` (استخدم حروف وأرقام) |
