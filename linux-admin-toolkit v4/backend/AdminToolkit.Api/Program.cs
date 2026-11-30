using AdminToolkit.Api;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Mvc;
using Npgsql;

var builder = WebApplication.CreateBuilder(args);

// Map snake_case columns (cpu_percent) to PascalCase properties (CpuPercent)
Dapper.DefaultTypeMap.MatchNamesWithUnderscores = true;

var connStr = builder.Configuration.GetConnectionString("Supabase");
if (string.IsNullOrWhiteSpace(connStr))
    throw new InvalidOperationException(
        "Missing connection string. Set env var ConnectionStrings__Supabase (see README).");

builder.Services.AddSingleton(NpgsqlDataSource.Create(connStr));
builder.Services.AddSingleton<Repo>();
builder.Services.AddSingleton<IncidentRepo>();
builder.Services.AddSingleton<Ingestor>();
builder.Services.AddHostedService<Maintenance>();
builder.Services.AddMemoryCache();
builder.Services.AddHttpClient();
builder.Services.AddSignalR();
builder.Services.AddAuthentication("Supabase")
    .AddScheme<AuthenticationSchemeOptions, SupabaseAuthHandler>("Supabase", null);
builder.Services.AddAuthorization();

var app = builder.Build();

app.UseDefaultFiles();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();

app.MapHub<MetricsHub>("/hubs/metrics");

// ---------- Public ----------
app.MapGet("/api/health", () => Results.Ok(new { status = "ok" }));

app.MapGet("/api/config", (IConfiguration c) => Results.Ok(new
{
    supabaseUrl = c["Supabase:Url"],
    anonKey = c["Supabase:AnonKey"]
}));

// ---------- Agent ingest (authenticated by X-Agent-Key) ----------
app.MapPost("/api/ingest", async (HttpRequest req, IngestPayload payload, Ingestor ingestor, Repo repo,
    IncidentRepo inc, IConfiguration cfg) =>
{
    var server = await IncidentApi.ResolveServer(req, cfg, repo, inc);   // X-Agent-Key, or X-Bridge-Key + X-Server-Name
    return server is not null && await ingestor.Handle(server, payload) ? Results.Ok() : Results.Unauthorized();
}).WithMetadata(new RequestSizeLimitAttribute(2_000_000));

// ---------- Dashboard API (authenticated by Supabase Auth token) ----------
var api = app.MapGroup("/api").RequireAuthorization();

api.MapGet("/servers", async (Repo r) => Results.Ok(await r.ListServers()));

api.MapPost("/servers", async (CreateServerRequest body, Repo r) =>
{
    var name = body.Name?.Trim();
    if (string.IsNullOrEmpty(name) || name.Length > 100)
        return Results.BadRequest("Name is required (max 100 chars).");

    var key = Keys.NewAgentKey();
    var server = await r.CreateServer(name, Keys.Hash(key));
    // The plain key is shown exactly once; only its hash is stored.
    return Results.Ok(new { server, agentKey = key });
});

api.MapDelete("/servers/{id:guid}", async (Guid id, Repo r) =>
    await r.DeleteServer(id) ? Results.NoContent() : Results.NotFound());

api.MapGet("/servers/{id:guid}/metrics/latest", async (Guid id, Repo r) =>
    await r.LatestMetric(id) is { } m ? Results.Ok(m) : Results.NotFound());

api.MapGet("/servers/{id:guid}/metrics", async (Guid id, int? minutes, Repo r) =>
    Results.Ok(await r.History(id, minutes ?? 60)));

api.MapGet("/servers/{id:guid}/processes", async (Guid id, string? sort, string? q, int? limit, Repo r) =>
    Results.Ok(await r.Processes(id, sort ?? "cpu", q, limit ?? 100)));

api.MapGet("/servers/{id:guid}/connections", async (Guid id, string? state, Repo r) =>
    Results.Ok(await r.Connections(id, state)));

api.MapGet("/alerts", async (string? status, int? limit, Repo r) =>
{
    var s = status == "resolved" ? "resolved" : "open";
    return Results.Ok(await r.Alerts(s, limit ?? 100));
});

api.MapPost("/alerts/{id:guid}/resolve", async (Guid id, Repo r) =>
    await r.ResolveAlert(id) ? Results.NoContent() : Results.NotFound());

api.MapGet("/alert-rules", async (Repo r) => Results.Ok(await r.Rules()));

api.MapPut("/alert-rules/{id:guid}", async (Guid id, UpdateRuleRequest body, Repo r) =>
{
    if (body.Threshold is < 1 or > 100 || body.DurationS is < 0 or > 3600)
        return Results.BadRequest("Threshold must be 1-100 and duration 0-3600 seconds.");
    return await r.UpdateRule(id, body) ? Results.NoContent() : Results.NotFound();
});

IncidentApi.Map(app);

app.Run();
