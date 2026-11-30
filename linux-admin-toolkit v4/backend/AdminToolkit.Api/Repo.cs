using Dapper;
using Npgsql;

namespace AdminToolkit.Api;

/// <summary>All SQL lives here. Every query is parameterised; ORDER BY columns come from a whitelist.</summary>
public class Repo(NpgsqlDataSource ds)
{
    // ---------------- Servers ----------------
    public async Task<IEnumerable<ServerRow>> ListServers()
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QueryAsync<ServerRow>(
            "select id, name, hostname, os, status, last_seen_at, created_at from servers order by name");
    }

    public async Task<ServerRow?> FindServerByKeyHash(string hash)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QuerySingleOrDefaultAsync<ServerRow>(
            "select id, name, hostname, os, status, last_seen_at, created_at from servers where agent_key_hash = @hash",
            new { hash });
    }

    public async Task<ServerRow> CreateServer(string name, string hash)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QuerySingleAsync<ServerRow>(
            @"insert into servers (name, agent_key_hash) values (@name, @hash)
              returning id, name, hostname, os, status, last_seen_at, created_at",
            new { name, hash });
    }

    public async Task<bool> DeleteServer(Guid id)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.ExecuteAsync("delete from servers where id = @id", new { id }) > 0;
    }

    // ---------------- Ingest ----------------
    public async Task SaveSnapshot(Guid serverId, IngestPayload p)
    {
        await using var c = await ds.OpenConnectionAsync();
        await using var tx = await c.BeginTransactionAsync();

        await c.ExecuteAsync(
            @"update servers set status = 'online', last_seen_at = now(),
                     hostname = coalesce(@hostname, hostname), os = coalesce(@os, os)
              where id = @serverId",
            new { serverId, hostname = p.Hostname, os = p.Os }, tx);

        await c.ExecuteAsync(
            @"insert into metric_snapshots
                (server_id, cpu_percent, cpu_cores, mem_total, mem_used, mem_percent,
                 disks, net_rx_bps, net_tx_bps, uptime_s, load_1m)
              values (@serverId, @cpu, @cores, @memTotal, @memUsed, @memPercent,
                      @disks::jsonb, @rx, @tx, @uptime, @load)",
            new
            {
                serverId,
                cpu = p.CpuPercent,
                cores = p.CpuCores,
                memTotal = p.MemTotal,
                memUsed = p.MemUsed,
                memPercent = p.MemPercent,
                disks = System.Text.Json.JsonSerializer.Serialize(p.Disks ?? new List<DiskInfo>(),
                    new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web)),
                rx = p.NetRxBps,
                tx = p.NetTxBps,
                uptime = p.UptimeS,
                load = p.Load1m
            }, tx);

        // Processes: replace the whole latest snapshot
        await c.ExecuteAsync("delete from processes where server_id = @serverId", new { serverId }, tx);
        var procs = (p.Processes ?? new()).GroupBy(x => x.Pid).Select(g => g.First()).ToList();
        if (procs.Count > 0)
        {
            await c.ExecuteAsync(
                @"insert into processes (server_id, pid, name, username, cpu_percent, mem_bytes, status)
                  select @serverId, t.pid, t.name, t.username, t.cpu, t.mem, t.status
                  from unnest(@pids, @names, @users, @cpus, @mems, @statuses)
                       as t(pid, name, username, cpu, mem, status)",
                new
                {
                    serverId,
                    pids = procs.Select(x => x.Pid).ToArray(),
                    names = procs.Select(x => x.Name).ToArray(),
                    users = procs.Select(x => x.User).ToArray(),
                    cpus = procs.Select(x => x.Cpu).ToArray(),
                    mems = procs.Select(x => x.Mem).ToArray(),
                    statuses = procs.Select(x => x.Status).ToArray()
                }, tx);
        }

        // Connections: replace the whole latest snapshot
        await c.ExecuteAsync("delete from connections where server_id = @serverId", new { serverId }, tx);
        var conns = p.Connections ?? new();
        if (conns.Count > 0)
        {
            await c.ExecuteAsync(
                @"insert into connections (server_id, local_addr, local_port, remote_addr, remote_port, state, pid, process_name)
                  select @serverId, t.la, t.lp, t.ra, t.rp, t.st, t.pid, t.pn
                  from unnest(@la, @lp, @ra, @rp, @st, @pid, @pn) as t(la, lp, ra, rp, st, pid, pn)",
                new
                {
                    serverId,
                    la = conns.Select(x => x.LocalAddr).ToArray(),
                    lp = conns.Select(x => x.LocalPort).ToArray(),
                    ra = conns.Select(x => x.RemoteAddr).ToArray(),
                    rp = conns.Select(x => x.RemotePort).ToArray(),
                    st = conns.Select(x => x.State).ToArray(),
                    pid = conns.Select(x => x.Pid).ToArray(),
                    pn = conns.Select(x => x.Process).ToArray()
                }, tx);
        }

        await tx.CommitAsync();
    }

    // ---------------- Reads ----------------
    public async Task<MetricRow?> LatestMetric(Guid serverId)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QueryFirstOrDefaultAsync<MetricRow>(
            @"select ts, cpu_percent, cpu_cores, mem_total, mem_used, mem_percent,
                     disks::text as disks, net_rx_bps, net_tx_bps, uptime_s, load_1m
              from metric_snapshots where server_id = @serverId order by ts desc limit 1",
            new { serverId });
    }

    public async Task<IEnumerable<PointRow>> History(Guid serverId, int minutes)
    {
        minutes = Math.Clamp(minutes, 5, 1440);
        var bucketSecs = Math.Max(5, minutes * 60 / 300); // ~300 points max
        await using var c = await ds.OpenConnectionAsync();
        return await c.QueryAsync<PointRow>(
            @"select date_bin(make_interval(secs => @bucket), ts, timestamptz '2000-01-01') as ts,
                     avg(cpu_percent)::float8 as cpu_percent,
                     avg(mem_percent)::float8 as mem_percent,
                     avg(net_rx_bps)::float8  as net_rx_bps,
                     avg(net_tx_bps)::float8  as net_tx_bps
              from metric_snapshots
              where server_id = @serverId and ts >= now() - make_interval(mins => @minutes)
              group by 1 order by 1",
            new { serverId, minutes, bucket = (double)bucketSecs });
    }

    public async Task<IEnumerable<ProcRow>> Processes(Guid serverId, string sort, string? q, int limit)
    {
        var order = sort switch
        {
            "mem" => "mem_bytes desc",
            "pid" => "pid asc",
            "name" => "name asc",
            _ => "cpu_percent desc"
        };
        limit = Math.Clamp(limit, 1, 500);
        await using var c = await ds.OpenConnectionAsync();
        return await c.QueryAsync<ProcRow>(
            $@"select pid, name, username, cpu_percent, mem_bytes, status
               from processes
               where server_id = @serverId
                 and (@q::text is null or name ilike '%' || @q || '%' or pid::text = @q)
               order by {order} limit @limit",
            new { serverId, q = string.IsNullOrWhiteSpace(q) ? null : q.Trim(), limit });
    }

    public async Task<IEnumerable<ConnRow>> Connections(Guid serverId, string? state)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QueryAsync<ConnRow>(
            @"select local_addr, local_port, remote_addr, remote_port, state, pid, process_name
              from connections
              where server_id = @serverId and (@state::text is null or state = @state)
              order by state, local_port limit 1000",
            new { serverId, state = string.IsNullOrWhiteSpace(state) ? null : state.ToUpperInvariant() });
    }

    // ---------------- Alerts ----------------
    public async Task<IEnumerable<AlertRow>> Alerts(string status, int limit)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QueryAsync<AlertRow>(
            @"select a.id, a.server_id, s.name as server_name, a.rule_id, a.metric, a.value,
                     a.severity, a.message, a.status, a.created_at, a.resolved_at
              from alerts a join servers s on s.id = a.server_id
              where a.status = @status
              order by a.created_at desc limit @limit",
            new { status, limit = Math.Clamp(limit, 1, 500) });
    }

    public async Task<bool> ResolveAlert(Guid id)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.ExecuteAsync(
            "update alerts set status = 'resolved', resolved_at = now() where id = @id and status = 'open'",
            new { id }) > 0;
    }

    public async Task<IEnumerable<RuleRow>> Rules()
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QueryAsync<RuleRow>(
            "select id, server_id, metric, threshold, duration_s, enabled from alert_rules order by metric");
    }

    public async Task<IEnumerable<RuleRow>> RulesFor(Guid serverId)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.QueryAsync<RuleRow>(
            @"select id, server_id, metric, threshold, duration_s, enabled from alert_rules
              where enabled and (server_id is null or server_id = @serverId)",
            new { serverId });
    }

    public async Task<bool> UpdateRule(Guid id, UpdateRuleRequest r)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.ExecuteAsync(
            "update alert_rules set threshold = @t, duration_s = @d, enabled = @e where id = @id",
            new { id, t = r.Threshold, d = r.DurationS, e = r.Enabled }) > 0;
    }

    /// <summary>True when every sample in the last <paramref name="durationS"/> seconds is above the threshold
    /// and the window is (almost) fully covered by samples.</summary>
    public async Task<bool> SustainedBreach(Guid serverId, string metric, double threshold, int durationS)
    {
        var col = metric == "cpu" ? "cpu_percent" : "mem_percent"; // whitelist
        await using var c = await ds.OpenConnectionAsync();
        var res = await c.ExecuteScalarAsync<bool?>(
            $@"select (count(*) filter (where {col} >= @t) = count(*))
                      and (min(ts) <= now() - make_interval(secs => @d * 0.8))
               from metric_snapshots
               where server_id = @serverId and ts >= now() - make_interval(secs => @d)",
            new { serverId, t = threshold, d = (double)durationS });
        return res ?? false;
    }

    public async Task<Guid?> OpenAlertId(Guid serverId, Guid ruleId)
    {
        await using var c = await ds.OpenConnectionAsync();
        return await c.ExecuteScalarAsync<Guid?>(
            "select id from alerts where server_id = @serverId and rule_id = @ruleId and status = 'open' limit 1",
            new { serverId, ruleId });
    }

    public async Task<AlertRow> InsertAlert(Guid serverId, string serverName, RuleRow rule, double value,
                                            string severity, string message)
    {
        await using var c = await ds.OpenConnectionAsync();
        var row = await c.QuerySingleAsync<AlertRow>(
            @"insert into alerts (server_id, rule_id, metric, value, severity, message)
              values (@serverId, @ruleId, @metric, @value, @severity, @message)
              returning id, server_id, rule_id, metric, value, severity, message, status, created_at, resolved_at",
            new { serverId, ruleId = rule.Id, metric = rule.Metric, value, severity, message });
        row.ServerName = serverName;
        return row;
    }

    public async Task ResolveAlertById(Guid id)
    {
        await using var c = await ds.OpenConnectionAsync();
        await c.ExecuteAsync("update alerts set status = 'resolved', resolved_at = now() where id = @id", new { id });
    }

    // ---------------- Maintenance ----------------
    public async Task MarkStaleOffline()
    {
        await using var c = await ds.OpenConnectionAsync();
        await c.ExecuteAsync(
            "update servers set status = 'offline' where status = 'online' and last_seen_at < now() - interval '30 seconds'");
    }

    public async Task PurgeOldMetrics(int hours)
    {
        await using var c = await ds.OpenConnectionAsync();
        await c.ExecuteAsync(
            "delete from metric_snapshots where ts < now() - make_interval(hours => @hours)", new { hours });
    }
}
