# تجهيز المعمل على VirtualBox (جهازين + الـ Dashboard)

الفكرة: **جهازك Windows** بيشغّل الـ Backend، و**VM Desktop** بيشغّل الـ TUI (Azmuth) والجسر والمتصفح، و**VM Server** هو السيرفر اللي بيتراقب.

```
VM Server (Ubuntu Server)  ◀──SSH──  VM Desktop: Azmuth TUI + Bridge ──HTTP──▶  Windows: Backend ──▶ Supabase
        (بيتراقب)                         (والمتصفح بيفتح الـ Dashboard)
```

> ⚠️ **الرامات:** جهازك 8GB وبيستهلك تقريبًا 90%. لازم تقفل Chrome والبرامج التقيلة قبل ما تشغّل الجهازين.
> الأرقام الآمنة: **Server = 1GB** و**Desktop = 2.5GB**. لو الجهاز بقى بطيء استخدم **Lubuntu** (أخف) بدل Ubuntu Desktop.

## 1) الملفات اللي هتنزلها (مرة واحدة)
| الملف | الحجم تقريبًا |
|---|---|
| Ubuntu **Server** 24.04 LTS ISO | 3 GB |
| Ubuntu **Desktop** 24.04 LTS ISO (أو **Lubuntu** 24.04 أخف: ~3 GB) | 6 GB (أو 3) |

## 2) شبكة الـ VirtualBox (Host-Only)
1. VirtualBox ← **File ← Tools ← Network Manager** ← تاب **Host-only Networks**.
2. لو مفيش شبكة اضغط **Create**. اتأكد إن **DHCP Server** متفعّل.
3. العنوان الافتراضي لجهازك على الشبكة دي هو **192.168.56.1**. (اتأكد منه بـ `ipconfig` في PowerShell، دوّر على "VirtualBox Host-Only").

## 3) اعمل الـ VM الأولى: السيرفر
- **New**: الاسم `lab-server`، النوع Linux / Ubuntu 64-bit، الـ ISO بتاع Server.
- الرامات **1024 MB**، معالج **1**، قرص **10 GB**.
- قبل التشغيل: **Settings ← Network**:
  - Adapter 1 = **NAT** (للإنترنت).
  - Adapter 2 = **Host-only Adapter** (للتواصل مع باقي الأجهزة).
- شغّلها وسطّب. في الخطوات:
  - اسم المستخدم مثلًا `lab`.
  - ✅ علّم على **Install OpenSSH server**.
  - باقي الشاشات: Next / Done.
- بعد ما تتسطّب وتعمل Reboot، ادخل وشغّل:
  ```bash
  ip -4 a        # دوّر على عنوان 192.168.56.x
  ```
  ده عنوان السيرفر. اكتبه (مثلًا `192.168.56.101`).
  لو مفيش عنوان 192.168.56.x على كارت الشبكة التاني، شغّل: `sudo dhclient enp0s8` (اسم الكارت ممكن يختلف، شوفه من `ip a`).

### إعدادات لازمة للـ Logs على السيرفر
```bash
sudo usermod -aG adm,systemd-journal lab
sudo systemctl enable --now ssh
```
اعمل logout ودخول تاني بعدها.

## 4) اعمل الـ VM التانية: الـ Desktop
- **New**: الاسم `lab-desktop`، Ubuntu Desktop (أو Lubuntu)، الرامات **2560 MB** (2048 لو الجهاز تعبان)، معالج **2**، قرص **20 GB**.
- نفس إعدادات الشبكة: Adapter 1 = **NAT**، Adapter 2 = **Host-only**.
- سطّبها (Normal installation). بعد التسطيب:
  ```bash
  sudo apt update
  sudo apt install -y python3-venv python3-pip openssh-server
  ip -4 a      # اكتب عنوانها 192.168.56.x
  ```
  (الـ `openssh-server` علشان تبعت لها الملفات من Windows بسهولة.)

## 5) شغّل الـ Backend على Windows (بحيث الـ VMs توصله)
افتح PowerShell **كـ Administrator** مرة واحدة وافتح البورت:
```powershell
New-NetFirewallRule -DisplayName "AdminToolkit 5000" -Direction Inbound -Protocol TCP -LocalPort 5000 -Action Allow -Profile Any
```
بعدين في PowerShell عادي (من فولدر `backend\AdminToolkit.Api`):
```powershell
$pw = Read-Host "DB password"
$env:ConnectionStrings__Supabase = "Host=aws-1-eu-central-1.pooler.supabase.com;Port=5432;Database=postgres;Username=postgres.mybwcuhmjahyuvblxthm;Password=$pw;SSL Mode=Require;Trust Server Certificate=true"
$env:Bridge__ApiKey = ([guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N"))   # مفتاح الجسر
$env:N8n__ApiKey = ([guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N"))      # مفتاح مكاوي
$env:Bridge__ApiKey       # انسخه: هتحطه في bridge.json
$env:N8n__ApiKey          # انسخه وادّيه لمكاوي
dotnet run --urls http://0.0.0.0:5000
```
> الباسورد بيتكتب في الـ PowerShell بس. **ماتبعتوش في الشات.** ولو اتبعت قبل كده غيّره من Supabase.
> المفتاحين `Bridge__ApiKey` و`N8n__ApiKey` بيتغيّروا كل مرة تشغّل بالطريقة دي. لو عايزه ثابت حطه مرة في متغيرات النظام.

اختبار من جوه الـ Desktop VM: افتح المتصفح على `http://192.168.56.1:5000` المفروض تظهر صفحة الدخول.

## 6) انقل المشروع و Azmuth للـ Desktop VM
من PowerShell على Windows (غيّر `USER` واسم المستخدم اللي عملته، والعنوان):
```powershell
scp -r "C:\path\to\Azmuth-main\TUI" USER@192.168.56.102:~/azmuth/
scp -r "C:\path\to\linux-admin-toolkit\integrations\azmuth" USER@192.168.56.102:~/bridge/
```

## 7) شغّل الـ TUI (Azmuth) على الـ Desktop VM
```bash
cd ~/azmuth
python3 -m venv .venv && . .venv/bin/activate
pip install -r TUI/requirements.txt
python -m TUI
```
جوه الـ TUI:
1. أول مرة هيعرض عليك تعمل مفتاح SSH: وافق، و**اكتب passphrase** (هتتسأل عنه مرة واحدة كل جلسة).
2. اضغط **`a`** لإضافة سيرفر: اكتب عنوان `lab-server` (192.168.56.101)، المستخدم `lab`، وباسورده. هيعرض الـ fingerprint، اتأكد وأكّد. ده بيركّب المفتاح على السيرفر (الباسورد بيتستخدم مرة واحدة ومش بيتخزن).
3. اضغط **`C`** للاتصال (هيطلب الـ passphrase).
4. اضغط **Shift+A** لتشغيل الـ API. هيظهر `api: ON :8765` فوق.

## 8) اربط الـ Dashboard (بمفتاح واحد، من غير Add server)
في تيرمنال تاني على الـ Desktop VM (والـ TUI شغالة وفيها Shift+A):
```bash
cd ~/bridge
python3 azmuth_bridge.py --init --dashboard-url http://192.168.56.1:5000
nano bridge.json      # حط قيمة Bridge__ApiKey في "bridge_key" (واترك "servers" زي ما هي)
python3 azmuth_bridge.py
```
المفروض يظهر `lab-server: sending to the dashboard.` والسيرفر بيظهر **لوحده** في الـ Dashboard (تاب Servers) و**online**، من غير ما تضيفه بإيدك.
افتح الـ Dashboard من متصفح الـ Desktop VM على `http://192.168.56.1:5000`.

> لو مسحت سيرفر من الـ Dashboard والجسر لسه شغال هيرجع يتسجّل تاني. اقفل الجسر أو شيل الاسم من `servers` (اكتب الأسماء المسموحة بس: `"servers": ["lab-server"]`).

## 9) جرّب Incidents و Logs (على السيرفر)
```bash
# سطر لوج فيه خطأ
logger -p user.err "test error from lab"

# خدمة بتفشل → Incident
printf '[Service]\nExecStart=/bin/false\n' | sudo tee /etc/systemd/system/broken.service
sudo systemctl daemon-reload && sudo systemctl start broken.service

# حمل CPU لمدة قصيرة → Alert في الـ Dashboard
timeout 90 sh -c 'yes > /dev/null & yes > /dev/null; wait'
```
خلال ~دقيقة تظهر الـ Incident في صفحة **Incidents** (وتتحسب في الـ badge)، واللوج في صفحة **Logs**.
الـ Incidents بتتولّد في الـ TUI نفسها (تحليل تلقائي بقواعد). لو مفيش حاجة طلعت، افتح تاب Incidents في الـ TUI وشوف.

## 10) مكاوي (n8n)
شوف `N8N-API.md`. الخلاصة: n8n بيقرأ من الـ Backend (مش من الـ TUI ولا السيرفرات) بمفتاح `X-Api-Key`، وكله GET.

## مشاكل شائعة
| المشكلة | الحل |
|---|---|
| الـ VM بطيئة أو الجهاز بيهنّج | قلّل رامات الـ Desktop لـ 2048، اقفل المتصفح على Windows، أو استخدم Lubuntu |
| الـ Desktop مش بتفتح `192.168.56.1:5000` | الـ Backend لازم يشتغل بـ `--urls http://0.0.0.0:5000`، وقاعدة الـ Firewall (خطوة 5) |
| مفيش عنوان 192.168.56.x | تأكد إن Adapter 2 = Host-only، وبعدين `sudo dhclient <اسم الكارت>` |
| `cannot reach the dashboard` في الجسر | `--dashboard-url` غلط أو الـ Backend واقف |
| السيرفر offline في الـ Dashboard | الـ TUI مش متوصلة (`C`) أو الـ API مش شغالة (Shift+A) |
| الـ Logs فاضية | اتأكد من `usermod -aG adm,systemd-journal` ثم خروج ودخول، ومن `log_level` في bridge.json |
