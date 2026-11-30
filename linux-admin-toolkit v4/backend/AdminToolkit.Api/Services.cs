using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;

namespace AdminToolkit.Api;

[Authorize]
public class MetricsHub : Hub
{
    public Task Subscribe(Guid serverId) => Groups.AddToGroupAsync(Context.ConnectionId, serverId.ToString());
    public Task Unsubscribe(Guid serverId) => Groups.RemoveFromGroupAsync(Context.ConnectionId, serverId.ToString());
}

public static class Keys
{
    public static string Hash(string key) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key))).ToLowerInvariant();

    public static string NewAgentKey() =>
        "ak_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
                       .Replace('+', '-').Replace('/', '_').TrimEnd('=');
}

/// <summary>Handles one agent report: validate → store → broadcast → evaluate alerts.</summary>
public class Ingestor(Repo repo, IHubContext<MetricsHub> hub, ILogger<Ingestor> log)
{
    public async Task<bool> Handle(string agentKey, IngestPayload raw)
    {
        var server = await repo.FindServerByKeyHash(Keys.Hash(agentKey));
        return server is not null && await Handle(server, raw);
    }

    /// <summary>Same as above for a server that was already authenticated (agent key or bridge key).</summary>
    public async Task<bool> Handle(ServerRow server, IngestPayload raw)
    {
        var p = Sanitize(raw);
        await repo.SaveSnapshot(server.Id, p);

        await hub.Clients.Group(server.Id.ToString()).SendAsync("metrics", new
        {
            serverId = server.Id,
            ts = DateTime.UtcNow,
            p.CpuPercent, p.CpuCores, p.MemTotal, p.MemUsed, p.MemPercent,
            diskList = p.Disks, p.NetRxBps, p.NetTxBps, p.UptimeS, p.Load1m
        });

        try { await EvaluateAlerts(server, p); }
        catch (Exception ex) { log.LogError(ex, "Alert evaluation failed for {Server}", server.Name); }
        return true;
    }

    static string Cut(string? s, int max) => s is null ? "" : (s.Length <= max ? s : s[..max]);
    static double Pct(double v) => double.IsFinite(v) ? Math.Clamp(v, 0, 100) : 0;
    static long NonNeg(long v) => Math.Max(0, v);

    /// <summary>Never trust agent input: clamp numbers, cap list sizes, truncate strings.</summary>
    static IngestPayload Sanitize(IngestPayload r) => r with
    {
        Hostname = Cut(r.Hostname, 255),
        Os = Cut(r.Os, 255),
        CpuPercent = Pct(r.CpuPercent),
        CpuCores = Math.Clamp(r.CpuCores, 1, 4096),
        MemTotal = NonNeg(r.MemTotal),
        MemUsed = NonNeg(r.MemUsed),
        MemPercent = Pct(r.MemPercent),
        NetRxBps = NonNeg(r.NetRxBps),
        NetTxBps = NonNeg(r.NetTxBps),
        UptimeS = NonNeg(r.UptimeS),
        Disks = (r.Disks ?? new()).Take(64)
            .Select(d => new DiskInfo(Cut(d.Mount, 255), NonNeg(d.Total), NonNeg(d.Used), Pct(d.Percent))).ToList(),
        Processes = (r.Processes ?? new()).Take(500)
            .Select(x => new ProcInfo(x.Pid, Cut(x.Name, 255), Cut(x.User, 64),
                                      double.IsFinite(x.Cpu) ? Math.Max(0, x.Cpu) : 0, NonNeg(x.Mem), Cut(x.Status, 32)))
            .ToList(),
        Connections = (r.Connections ?? new()).Take(1000)
            .Select(x => new ConnInfo(Cut(x.LocalAddr, 64), Math.Clamp(x.LocalPort, 0, 65535),
                                      x.RemoteAddr is null ? null : Cut(x.RemoteAddr, 64),
                                      x.RemotePort is null ? null : Math.Clamp(x.RemotePort.Value, 0, 65535),
                                      Cut(x.State, 32).ToUpperInvariant(), x.Pid, x.Process is null ? null : Cut(x.Process, 255)))
            .ToList()
    };

    async Task EvaluateAlerts(ServerRow server, IngestPayload p)
    {
        foreach (var rule in await repo.RulesFor(server.Id))
        {
            double value;
            bool breach;

            if (rule.Metric == "disk")
            {
                value = p.Disks?.Count > 0 ? p.Disks.Max(d => d.Percent) : 0;
                breach = value >= rule.Threshold; // instant check
            }
            else
            {
                value = rule.Metric == "cpu" ? p.CpuPercent : p.MemPercent;
                breach = value >= rule.Threshold &&
                         (rule.DurationS <= 0 || await repo.SustainedBreach(server.Id, rule.Metric, rule.Threshold, rule.DurationS));
            }

            var openId = await repo.OpenAlertId(server.Id, rule.Id);

            if (breach && openId is null)
            {
                var label = rule.Metric switch { "cpu" => "CPU", "memory" => "Memory", _ => "Disk" };
                var alert = await repo.InsertAlert(server.Id, server.Name, rule, value,
                    value >= 95 ? "critical" : "warning",
                    $"High {label} usage: {value:F1}% (threshold {rule.Threshold:F0}%)");
                await hub.Clients.All.SendAsync("alert", alert);
            }
            else if (!breach && openId is not null && value < rule.Threshold)
            {
                await repo.ResolveAlertById(openId.Value);
                await hub.Clients.All.SendAsync("alertResolved", new { id = openId.Value, serverId = server.Id });
            }
        }
    }
}

/// <summary>Marks silent servers offline and purges old metric history.</summary>
public class Maintenance(Repo repo, IncidentRepo incidents, IConfiguration cfg, ILogger<Maintenance> log) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var lastPurge = DateTime.MinValue;
        var hours = cfg.GetValue("Retention:Hours", 24);

        while (!ct.IsCancellationRequested)
        {
            try
            {
                await repo.MarkStaleOffline();
                if (DateTime.UtcNow - lastPurge > TimeSpan.FromHours(1))
                {
                    await repo.PurgeOldMetrics(hours);
                    await incidents.Purge(cfg.GetValue("Retention:LogHours", 72), cfg.GetValue("Retention:IncidentDays", 30));
                    lastPurge = DateTime.UtcNow;
                }
            }
            catch (Exception ex) { log.LogError(ex, "Maintenance tick failed"); }

            try { await Task.Delay(TimeSpan.FromSeconds(15), ct); } catch (OperationCanceledException) { }
        }
    }
}
