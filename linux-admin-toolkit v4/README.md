# Linux Admin Toolkit — Web Dashboard + Backend

ASP.NET Core 8 backend + Supabase (Postgres/Auth) + realtime dashboard (SignalR + Chart.js).

```
Linux server ── agent.py (psutil) ──POST /api/ingest──▶  ASP.NET Core API ──▶ Supabase Postgres
                                                              │  ▲
                                          SignalR (live)      ▼  │ REST (Bearer = Supabase Auth token)
                                                         Dashboard (wwwroot)
```

## 1) Supabase (already created)
Project: `linux-admin-toolkit` — ref `mybwcuhmjahyuvblxthm` (region eu-central-1).
Tables, indexes and RLS are already applied: `servers`, `metric_snapshots`, `processes`,
`connections`, `alert_rules`, `alerts`.

Do these 3 things in the Supabase dashboard:

1. **Create your admin user:** Authentication → Users → *Add user* (email + password).
2. **Disable public sign-ups:** Authentication → Sign In / Providers → turn off *Allow new users to sign up*.
   (Any signed-in user can read all data, so don't leave sign-ups open.)
3. **Get the DB connection string:** click **Connect** → *Session pooler* → copy it
   (host looks like `aws-0-eu-central-1.pooler.supabase.com`, user `postgres.mybwcuhmjahyuvblxthm`).
   If you don't remember the DB password: Project Settings → Database → *Reset database password*.

## 2) Run the backend
Requires the .NET 8 SDK.

```bash
cd backend/AdminToolkit.Api

# Linux / macOS
export ConnectionStrings__Supabase="Host=aws-0-eu-central-1.pooler.supabase.com;Port=5432;Database=postgres;Username=postgres.mybwcuhmjahyuvblxthm;Password=YOUR_DB_PASSWORD;SSL Mode=Require;Trust Server Certificate=true"
# Windows PowerShell:  $env:ConnectionStrings__Supabase = "Host=...;Password=..."

dotnet run --urls http://0.0.0.0:5000
```
Open `http://localhost:5000` and sign in with the user from step 1.

Prefer not to use env vars? `dotnet user-secrets init && dotnet user-secrets set "ConnectionStrings:Supabase" "..."`.
**Never commit the DB password.**

## 3) Add a server and run the agent
1. Dashboard → **Servers** → add a name → copy the command shown (the key is displayed once).
2. On the Linux server:
```bash
pip install psutil
python3 agent/agent.py --url http://BACKEND_HOST:5000 --key ak_xxxxxxxx
```
The server turns **online** within ~5 s and charts start moving live.

## API
| Method | Path | Auth |
|---|---|---|
| POST | `/api/ingest` | `X-Agent-Key` header |
| GET/POST/DELETE | `/api/servers`, `/api/servers/{id}` | Supabase token |
| GET | `/api/servers/{id}/metrics/latest` · `/metrics?minutes=60` | Supabase token |
| GET | `/api/servers/{id}/processes?sort=cpu\|mem\|pid\|name&q=` | Supabase token |
| GET | `/api/servers/{id}/connections?state=LISTEN` | Supabase token |
| GET | `/api/alerts?status=open\|resolved` · POST `/api/alerts/{id}/resolve` | Supabase token |
| GET/PUT | `/api/alert-rules`, `/api/alert-rules/{id}` | Supabase token |
| WS | `/hubs/metrics` (events: `metrics`, `alert`, `alertResolved`) | Supabase token |

## Security notes
- Agent keys are stored as SHA-256 hashes only; the plain key is shown once.
- All SQL is parameterised; sort columns come from a whitelist; agent input is clamped/truncated server-side.
- All text from agents is HTML-escaped in the dashboard.
- The dashboard is **read-only** monitoring — no command execution on servers.
- For production put it behind HTTPS (nginx/Caddy) — tokens and agent keys travel in headers.

## Data retention
Metric history older than 24 h is purged hourly (`Retention:Hours` in `appsettings.json`).

## الـ Incidents والـ Logs والـ n8n
- صفحتا **Incidents** و **Logs** في الـ Dashboard (قراءة فقط). البيانات بتيجي من Azmuth عن طريق الجسر `integrations/azmuth`.
- `N8N-API.md`: واجهة القراءة اللي مكاوي (n8n) بيسحب منها الـ Incidents (مفتاح `N8n__ApiKey`).
- `LAB-SETUP.md`: تجهيز معمل VirtualBox (جهازين) خطوة بخطوة.
- ربط Azmuth: مفتاح واحد `Bridge__ApiKey` والسيرفرات بتتسجّل لوحدها (شوف `integrations/azmuth/README.md`).
