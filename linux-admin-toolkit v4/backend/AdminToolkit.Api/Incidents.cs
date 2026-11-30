using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Dapper;
using Microsoft.AspNetCore.SignalR;
using Npgsql;

namespace AdminToolkit.Api;

// ---------- Ingest DTOs (sent by the bridge, X-Agent-Key) ----------
public record LogItem(string? Ts, string? Level, string? Source, string? Unit, int? Pid, string? Message);
public record LogsPayload(List<LogItem>? Entries);

public record CheckItem(string? Title, string? Command);
public record EvidenceItem(string? Ts, string? Source, string? Unit, string? Role, string? Message);

public record IncidentItem(
    string? Id, string? Severity, string? Status, string? Category, string? Title, string? RootCause,
    string? Confidence, string? ConfidenceReason, string? Impact, List<string>? Affected,
    List<CheckItem>? Checks, List<EvidenceItem>? Evidence, int EventCount, int Recurring,
    string? PreviousId, bool Cleared, string? FirstSeen, string? LastSeen, string? CreatedAt);
public record IncidentsPayload(List<IncidentItem>? Incidents);

// ---------- Rows ----------
public class LogRow
{
    public long Id { get; set; }
    public Guid ServerId { get; set; }
    public string? ServerName { get; set; }
    public DateTime Ts { get; set; }
    public string Level { get; set; } = "INFO";
    public string Source { get; set; } = "";
    public string? Unit { get; set; }
    public int? Pid { get; set; }
    public string Message { get; set; } = "";
}

public class IncidentRow
{
    public Guid Id { get; set; }
    public Guid ServerId { get; set; }
    public string? ServerName { get; set; }
    public string ExtId { get; set; } = "";
    public string Severity { get; set; } = "info";
    public string Status { get; set; } = "open";
    public string Category { get; set; } = "";
    public string Title { get; set; } = "";
    public string RootCause { get; set; } = "";
    public string Confidence { get; set; } = "low";
    public string? ConfidenceReason { get; set; }
    public string? Impact { get; set; }
    public string Affected { get; set; } = "[]";
    public string Checks { get; set; } = "[]";
    public string Evidence { get; set; } = "[]";
    public int EventCount { get; set; }
    public int Recurring { get; set; }
    public string? PreviousExtId { get; set; }
    public bool Cleared { get; set; }
    public DateTime? FirstSeen { get; set; }
    public DateTime? LastSeen { get; set; }
    public DateTime? SourceCreatedAt { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime UpdatedAt { get; set; }
}

public class IncidentCounts
{
    public int Open { get; set; }
    public int Critical { get; set; }
    public int Error { get; set; }
    public int Warning { get; set; }
}

public class IncidentRepo(NpgsqlDataSource ds)
{
    const string Cols = @"i.id, i.server_id, s.name as server_name, i.ext_id, i.severity, i.status, i.category, i.title,
        i.root_cause, i.confidence, i.confidence_reason, i.impact, i.affected::text as affected, i.checks::text as checks,
        i.evidence::text as evidence, i.event_count, i.recurring, i.previous_ext_id, i.cleared, i.first_seen, i.last_seen,
        i.source_created_at, i.created_at, i.updated_at";

    /// <summary>Bridge auto-registration: find the server by name or create it (one advisory lock per name, capped total).</summary>
    public async Task<ServerRow?> FindOrCreateServer(string name, int maxServers)
    {
        await using var c = await ds.OpenConnectionAsync();
        await using var tx = await c.BeginTransactionAsync();
        await c.ExecuteAsync("select pg_advisory_xact_lock(hashtext(@k))", new { k = "srv:" + name }, tx);
        var found = await c.QueryFirstOrDefaultAsync<ServerRow>(
            @"select id, name, hostname, os, status, last_seen_at, created_at
              from servers where name = @name order by created_at limit 1", new { name }, tx);
        if (found is null)
        {
            if (await c.ExecuteScalarAsync<int>("select count(*)::int from servers", transaction: tx) >= maxServers) return null;
            // A random key nobody knows: this server is only reachable through the bridge key.
            found = await c.QuerySingleAsync<ServerRow>(
                @"insert into servers (name, agent_key_hash) values (@name, @hash)
                  returning id, name, hostname, os, status, last_seen_at, created_at",
                new { name, hash = Keys.Hash(Keys.NewAgentKey()) }, tx);
        }
        await tx.CommitAsync();
        return found;
    }

    public async Task<int> InsertLogs(Guid serverId, IEnumerable<(DateTime ts, string level, string source, string? unit, int? pid, string msg)> rows)
    {
        await using var c = await ds.OpenConnectionAsync();
        await using var tx = await c.BeginTransactionAsync();
        var n = 0;
        foreach (var r in rows)
        {
            var dedup = Convert.ToHexString(MD5.HashData(Encoding.UTF8.GetBytes(
                $"{r.ts:O}|{r.level}|{r.source}|{r.unit}|{r.msg}"))).ToLowerInvariant();
            n += await c.ExecuteAsync(
                @"insert into log_entries (server_id, ts, level, source, unit, pid, message, dedup)
                  values (@serverId, @ts, @level, @source, @unit, @pid, @msg, @dedup)
                  on conflict (server_id, dedup) do nothing",
                new { serverId, r.ts, r.level, r.source, r.unit, r.pid, r.msg, dedup }, tx);
        }
        await tx.CommitAsync();
        return n;
    }

    public async Task<IEnumerable<LogRow>> Logs(Guid? serverId, string[] levels, string? unit, string? q, int minutes, int limit)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QueryAsync<LogRow>(
            @"select l.id, l.server_id, s.name as server_name, l.ts, l.level, l.source, l.unit, l.pid, l.message
              from log_entries l join servers s on s.id = l.server_id
              where (@serverId::uuid is null or l.server_id = @serverId)
                and l.level = any(string_to_array(@levels, ','))
                and (@unit::text is null or l.unit = @unit)
                and (@q::text is null or l.message ilike '%' || @q || '%')
                and l.ts >= now() - make_interval(mins => @minutes)
              order by l.ts desc, l.id desc
              limit @limit",
            new { serverId, levels = string.Join(',', levels), unit, q = q is null ? null : Regex.Replace(q, @"[\\%_]", m => "\\" + m.Value), minutes, limit });
    }

    /// <summary>Insert new incident or update an existing one. updated_at only moves when something really changed.</summary>
    public async Task<bool> UpsertIncident(Guid serverId, IncidentRow r)
    {
        await using var c = await ds.OpenConnectionAsync();
        var res = await c.QueryAsync<bool>(
            @"insert into incidents (server_id, ext_id, severity, status, category, title, root_cause, confidence,
                  confidence_reason, impact, affected, checks, evidence, event_count, recurring, previous_ext_id,
                  cleared, first_seen, last_seen, source_created_at)
              values (@serverId, @ExtId, @Severity, @Status, @Category, @Title, @RootCause, @Confidence,
                  @ConfidenceReason, @Impact, @Affected::jsonb, @Checks::jsonb, @Evidence::jsonb, @EventCount, @Recurring,
                  @PreviousExtId, @Cleared, @FirstSeen, @LastSeen, @SourceCreatedAt)
              on conflict (server_id, ext_id) do update set
                  severity = excluded.severity, status = excluded.status, category = excluded.category,
                  title = excluded.title, root_cause = excluded.root_cause, confidence = excluded.confidence,
                  confidence_reason = excluded.confidence_reason, impact = excluded.impact,
                  affected = excluded.affected, checks = excluded.checks, evidence = excluded.evidence,
                  event_count = excluded.event_count, recurring = excluded.recurring,
                  previous_ext_id = excluded.previous_ext_id, cleared = excluded.cleared,
                  first_seen = excluded.first_seen, last_seen = excluded.last_seen, updated_at = now()
              where (incidents.status, incidents.severity, incidents.event_count, incidents.last_seen, incidents.cleared,
                     incidents.title, incidents.root_cause, incidents.evidence::text, incidents.affected::text)
                    is distinct from
                    (excluded.status, excluded.severity, excluded.event_count, excluded.last_seen, excluded.cleared,
                     excluded.title, excluded.root_cause, excluded.evidence::text, excluded.affected::text)
              returning (xmax = 0)",
            new
            {
                serverId, r.ExtId, r.Severity, r.Status, r.Category, r.Title, r.RootCause, r.Confidence,
                r.ConfidenceReason, r.Impact, r.Affected, r.Checks, r.Evidence, r.EventCount, r.Recurring,
                r.PreviousExtId, r.Cleared, r.FirstSeen, r.LastSeen, r.SourceCreatedAt
            });
        return res.FirstOrDefault();
    }

    public async Task<IEnumerable<IncidentRow>> List(Guid? serverId, string? status, string? severity, int limit,
        DateTime? createdSince = null, DateTime? updatedSince = null)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QueryAsync<IncidentRow>(
            $@"select {Cols} from incidents i join servers s on s.id = i.server_id
               where (@serverId::uuid is null or i.server_id = @serverId)
                 and (@status::text is null
                      or (@status = 'active' and i.status <> 'resolved' and not i.cleared)
                      or i.status = @status)
                 and (@severity::text is null or i.severity = @severity)
                 and (@createdSince::timestamptz is null or i.created_at > @createdSince)
                 and (@updatedSince::timestamptz is null or i.updated_at > @updatedSince)
               order by case i.severity when 'critical' then 0 when 'error' then 1 when 'warning' then 2 else 3 end,
                        i.last_seen desc nulls last
               limit @limit",
            new { serverId, status, severity, limit, createdSince, updatedSince });
    }

    public async Task<IncidentRow?> Get(Guid id)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QuerySingleOrDefaultAsync<IncidentRow>(
            $"select {Cols} from incidents i join servers s on s.id = i.server_id where i.id = @id", new { id });
    }

    public async Task<IncidentCounts> Counts()
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QuerySingleAsync<IncidentCounts>(
            @"select count(*)::int as open,
                     count(*) filter (where severity = 'critical')::int as critical,
                     count(*) filter (where severity = 'error')::int as error,
                     count(*) filter (where severity = 'warning')::int as warning
              from incidents where status <> 'resolved' and not cleared");
    }

    public async Task Purge(int logHours, int incidentDays)
    {
        await using var c = await ds.OpenConnectionAsync();
        await c.ExecuteAsync("delete from log_entries where ts < now() - make_interval(hours => @logHours)", new { logHours });
        await c.ExecuteAsync(
            @"delete from incidents where (status = 'resolved' or cleared)
                and coalesce(last_seen, updated_at) < now() - make_interval(days => @incidentDays)", new { incidentDays });
    }
}

/// <summary>Validation, mapping and the endpoints for logs, incidents and the n8n read API.</summary>
public static partial class IncidentApi
{
    static readonly string[] Severities = ["critical", "error", "warning", "info"];
    static readonly string[] Statuses = ["open", "investigating", "resolved"];
    static readonly string[] Confidences = ["high", "medium", "low"];
    static readonly string[] LogLevels = ["INFO", "WARNING", "ERROR", "CRITICAL"];

    static string Cut(string? s, int max) => s is null ? "" : (s.Length <= max ? s : s[..max]);
    static string Pick(string? v, string[] allowed, string fallback)
    {
        var x = (v ?? "").Trim().ToLowerInvariant();
        return allowed.Contains(x) ? x : fallback;
    }
    static DateTime? Time(string? s) =>
        DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal, out var t) ? t.UtcDateTime : null;

    static string NormLevel(string? l)
    {
        var x = (l ?? "").Trim().ToUpperInvariant();
        if (x is "WARN") x = "WARNING";
        if (x is "ERR") x = "ERROR";
        if (x is "CRIT" or "FATAL" or "EMERG" or "ALERT") x = "CRITICAL";
        return LogLevels.Contains(x) ? x : "INFO";
    }

    public static IncidentRow? ToRow(IncidentItem i)
    {
        var id = (i.Id ?? "").Trim();
        if (id.Length is 0 or > 64 || !ExtIdRx().IsMatch(id)) return null;
        var jo = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        return new IncidentRow
        {
            ExtId = id,
            Severity = Pick(i.Severity, Severities, "info"),
            Status = Pick(i.Status, Statuses, "open"),
            Category = Cut(i.Category, 64),
            Title = Cut(i.Title, 300),
            RootCause = Cut(i.RootCause, 2000),
            Confidence = Pick(i.Confidence, Confidences, "low"),
            ConfidenceReason = Cut(i.ConfidenceReason, 500),
            Impact = Cut(i.Impact, 1000),
            Affected = JsonSerializer.Serialize((i.Affected ?? new()).Take(50).Select(a => Cut(a, 200)), jo),
            Checks = JsonSerializer.Serialize((i.Checks ?? new()).Take(30)
                .Select(c => new { title = Cut(c.Title, 200), command = Cut(c.Command, 500) }), jo),
            Evidence = JsonSerializer.Serialize((i.Evidence ?? new()).Take(100)
                .Select(e => new { ts = Cut(e.Ts, 40), source = Cut(e.Source, 100), unit = Cut(e.Unit, 200),
                                   role = Cut(e.Role, 32), message = Cut(e.Message, 2000) }), jo),
            EventCount = Math.Clamp(i.EventCount, 0, 10_000_000),
            Recurring = Math.Clamp(i.Recurring, 0, 10_000_000),
            PreviousExtId = i.PreviousId is null ? null : Cut(i.PreviousId, 64),
            Cleared = i.Cleared,
            FirstSeen = Time(i.FirstSeen),
            LastSeen = Time(i.LastSeen),
            SourceCreatedAt = Time(i.CreatedAt),
        };
    }

    [GeneratedRegex(@"^[A-Za-z0-9._\-]+$")] private static partial Regex ExtIdRx();
    [GeneratedRegex(@"\b(10|127)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b|\b192\.168\.\d{1,3}\.\d{1,3}\b|\b172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b")]
    private static partial Regex PrivateIpRx();

    /// <summary>The same shape as Azmuth's export: readable by a person or an AI. Private IPs can be masked.</summary>
    public static string Markdown(IncidentRow r, bool maskIps)
    {
        var sb = new StringBuilder();
        var jo = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        sb.AppendLine($"# {r.ExtId} — {r.Title}").AppendLine();
        sb.AppendLine($"- Server: {r.ServerName}");
        sb.AppendLine($"- Severity: {r.Severity}   Status: {r.Status}");
        sb.AppendLine($"- Category: {r.Category}");
        sb.AppendLine($"- First seen: {r.FirstSeen:O}   Last seen: {r.LastSeen:O}   Events: {r.EventCount}").AppendLine();
        sb.AppendLine("## Root cause").AppendLine(r.RootCause);
        sb.AppendLine($"Confidence: {r.Confidence}" + (string.IsNullOrEmpty(r.ConfidenceReason) ? "" : $" — {r.ConfidenceReason}")).AppendLine();
        if (!string.IsNullOrEmpty(r.Impact)) sb.AppendLine("## Impact").AppendLine(r.Impact).AppendLine();
        var checks = JsonSerializer.Deserialize<List<CheckItem>>(r.Checks, jo) ?? new();
        if (checks.Count > 0)
        {
            sb.AppendLine("## Checks");
            foreach (var c in checks) sb.AppendLine($"- {c.Title}").AppendLine($"  `{c.Command}`");
            sb.AppendLine();
        }
        var ev = JsonSerializer.Deserialize<List<EvidenceItem>>(r.Evidence, jo) ?? new();
        if (ev.Count > 0)
        {
            sb.AppendLine("## Evidence").AppendLine("```");
            foreach (var e in ev) sb.AppendLine($"{e.Ts} [{e.Role}] {e.Source}: {e.Message}");
            sb.AppendLine("```");
        }
        var text = sb.ToString();
        return maskIps ? PrivateIpRx().Replace(text, "<private-ip>") : text;
    }

    static object Summary(IncidentRow r) => new
    {
        r.Id, r.ServerId, server = r.ServerName, r.ExtId, r.Severity, r.Status, r.Cleared, r.Category,
        r.Title, r.RootCause, r.Confidence, r.EventCount, r.Recurring, r.FirstSeen, r.LastSeen, r.CreatedAt, r.UpdatedAt
    };

    static object Detail(IncidentRow r)
    {
        var jo = new JsonSerializerOptions(JsonSerializerDefaults.Web);
        return new
        {
            r.Id, r.ServerId, server = r.ServerName, r.ExtId, r.Severity, r.Status, r.Cleared, r.Category,
            r.Title, r.RootCause, r.Confidence, r.ConfidenceReason, r.Impact,
            affected = JsonSerializer.Deserialize<JsonElement>(r.Affected, jo),
            checks = JsonSerializer.Deserialize<JsonElement>(r.Checks, jo),
            evidence = JsonSerializer.Deserialize<JsonElement>(r.Evidence, jo),
            r.EventCount, r.Recurring, previousId = r.PreviousExtId, r.FirstSeen, r.LastSeen, r.CreatedAt, r.UpdatedAt
        };
    }

    static bool SameKey(string got, string? expected)
    {
        if (string.IsNullOrWhiteSpace(expected) || expected.Length < 16) return false;   // disabled until configured
        return CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(Encoding.UTF8.GetBytes(got)), SHA256.HashData(Encoding.UTF8.GetBytes(expected)));
    }

    static bool KeyOk(HttpRequest req, IConfiguration cfg) => SameKey(req.Headers["X-Api-Key"].ToString(), cfg["N8n:ApiKey"]);

    /// <summary>
    /// Who is sending? Either a server's own X-Agent-Key, or the single bridge key (X-Bridge-Key) together with
    /// X-Server-Name: the server is then created automatically on first contact. Null = not allowed.
    /// </summary>
    public static async Task<ServerRow?> ResolveServer(HttpRequest req, IConfiguration cfg, Repo repo, IncidentRepo inc)
    {
        var key = req.Headers["X-Agent-Key"].ToString();
        if (!string.IsNullOrWhiteSpace(key)) return await repo.FindServerByKeyHash(Keys.Hash(key));

        if (!SameKey(req.Headers["X-Bridge-Key"].ToString(), cfg["Bridge:ApiKey"])) return null;
        var name = req.Headers["X-Server-Name"].ToString().Trim();
        if (name.Length is 0 or > 100 || name.Any(char.IsControl)) return null;
        return await inc.FindOrCreateServer(name, cfg.GetValue("Bridge:MaxServers", 100));
    }

    public static void Map(WebApplication app)
    {
        // ---- bridge -> backend (X-Agent-Key) ----
        app.MapPost("/api/ingest/logs", async (HttpRequest req, LogsPayload body, Repo repo, IncidentRepo inc, IConfiguration cfg) =>
        {
            var server = await ResolveServer(req, cfg, repo, inc);
            if (server is null) return Results.Unauthorized();

            var rows = (body.Entries ?? new()).Take(1000)
                .Where(e => !string.IsNullOrWhiteSpace(e.Message))
                .Select(e => (ts: Time(e.Ts) ?? DateTime.UtcNow, level: NormLevel(e.Level), source: Cut(e.Source, 100),
                              unit: string.IsNullOrEmpty(e.Unit) ? null : Cut(e.Unit, 200), pid: e.Pid,
                              msg: Cut(e.Message, 4000)));
            return Results.Ok(new { stored = await inc.InsertLogs(server.Id, rows) });
        }).WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(4_000_000));

        app.MapPost("/api/ingest/incidents", async (HttpRequest req, IncidentsPayload body, Repo repo, IncidentRepo inc, IConfiguration cfg,
            Microsoft.AspNetCore.SignalR.IHubContext<MetricsHub> hub) =>
        {
            var server = await ResolveServer(req, cfg, repo, inc);
            if (server is null) return Results.Unauthorized();

            int created = 0, processed = 0;
            foreach (var item in (body.Incidents ?? new()).Take(200))
            {
                var row = ToRow(item);
                if (row is null) continue;
                if (await inc.UpsertIncident(server.Id, row)) created++;   // false = updated or unchanged
                processed++;
            }
            if (created > 0)
                await hub.Clients.All.SendAsync("incidentsChanged", new { serverId = server.Id, created });
            return Results.Ok(new { created, processed });
        }).WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(4_000_000));

        // ---- dashboard (Supabase login) ----
        var api = app.MapGroup("/api").RequireAuthorization();

        api.MapGet("/logs", async (Guid? serverId, string? level, string? unit, string? q, int? minutes, int? limit, IncidentRepo r) =>
        {
            var min = NormLevel(level);
            var levels = LogLevels.Skip(Array.IndexOf(LogLevels, min)).ToArray();
            return Results.Ok(await r.Logs(serverId, levels, string.IsNullOrWhiteSpace(unit) ? null : unit,
                string.IsNullOrWhiteSpace(q) ? null : Cut(q, 200), Math.Clamp(minutes ?? 60, 1, 24 * 60 * 7),
                Math.Clamp(limit ?? 200, 1, 1000)));
        });

        api.MapGet("/incidents", async (Guid? serverId, string? status, string? severity, int? limit, IncidentRepo r) =>
        {
            var st = status is "all" ? null : Pick(status, [.. Statuses, "active"], "active");
            var sev = string.IsNullOrWhiteSpace(severity) ? null : Pick(severity, Severities, "");
            if (sev == "") sev = null;
            var rows = await r.List(serverId, st, sev, Math.Clamp(limit ?? 100, 1, 500));
            return Results.Ok(rows.Select(Summary));
        });

        api.MapGet("/incidents/counts", async (IncidentRepo r) => Results.Ok(await r.Counts()));

        api.MapGet("/incidents/{id:guid}", async (Guid id, IncidentRepo r) =>
            await r.Get(id) is { } row ? Results.Ok(Detail(row)) : Results.NotFound());

        // ---- n8n (X-Api-Key, read only, disabled until N8n__ApiKey is set) ----
        var n8n = app.MapGroup("/api/n8n");

        n8n.MapGet("/incidents", async (HttpRequest req, IConfiguration cfg, IncidentRepo r, string? status, string? severity,
            string? server, string? created_since, string? updated_since, int? limit) =>
        {
            if (!KeyOk(req, cfg)) return Results.Unauthorized();
            var now = DateTime.UtcNow;   // taken BEFORE the query: pass it back next run and nothing is missed
            var st = status is "all" ? null : Pick(status, [.. Statuses, "active"], "active");
            var sev = string.IsNullOrWhiteSpace(severity) ? null : Pick(severity, Severities, "");
            if (sev == "") sev = null;
            var rows = (await r.List(null, st, sev, Math.Clamp(limit ?? 100, 1, 500), Time(created_since), Time(updated_since)))
                .Where(x => string.IsNullOrWhiteSpace(server) || string.Equals(x.ServerName, server, StringComparison.OrdinalIgnoreCase));
            return Results.Ok(new { now, incidents = rows.Select(Summary) });
        });

        n8n.MapGet("/incidents/{id:guid}", async (Guid id, HttpRequest req, IConfiguration cfg, IncidentRepo r, string? format, bool? mask_ips) =>
        {
            if (!KeyOk(req, cfg)) return Results.Unauthorized();
            var row = await r.Get(id);
            if (row is null) return Results.NotFound();
            return format == "markdown"
                ? Results.Text(Markdown(row, mask_ips ?? false), "text/markdown")
                : Results.Ok(Detail(row));
        });
    }
}
