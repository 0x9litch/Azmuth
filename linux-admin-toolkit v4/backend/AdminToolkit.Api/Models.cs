using System.Text.Json;
using System.Text.Json.Serialization;

namespace AdminToolkit.Api;

// ---------- Request DTOs ----------
public record DiskInfo(string Mount, long Total, long Used, double Percent);

public record ProcInfo(int Pid, string Name, string? User, double Cpu, long Mem, string? Status);

public record ConnInfo(string LocalAddr, int LocalPort, string? RemoteAddr, int? RemotePort,
                       string State, int? Pid, string? Process);

public record IngestPayload(
    string? Hostname, string? Os,
    double CpuPercent, int CpuCores,
    long MemTotal, long MemUsed, double MemPercent,
    List<DiskInfo>? Disks,
    long NetRxBps, long NetTxBps, long UptimeS, double? Load1m,
    List<ProcInfo>? Processes,
    List<ConnInfo>? Connections);

public record CreateServerRequest(string Name);

public record UpdateRuleRequest(double Threshold, int DurationS, bool Enabled);

// ---------- Row classes (Dapper) ----------
public class ServerRow
{
    public Guid Id { get; set; }
    public string Name { get; set; } = "";
    public string? Hostname { get; set; }
    public string? Os { get; set; }
    public string Status { get; set; } = "offline";
    public DateTime? LastSeenAt { get; set; }
    public DateTime CreatedAt { get; set; }
}

public class MetricRow
{
    public DateTime Ts { get; set; }
    public double CpuPercent { get; set; }
    public int CpuCores { get; set; }
    public long MemTotal { get; set; }
    public long MemUsed { get; set; }
    public double MemPercent { get; set; }
    [JsonIgnore] public string Disks { get; set; } = "[]";
    public long NetRxBps { get; set; }
    public long NetTxBps { get; set; }
    public long UptimeS { get; set; }
    public double? Load1m { get; set; }

    public JsonElement DiskList => JsonSerializer.Deserialize<JsonElement>(Disks);
}

public class PointRow
{
    public DateTime Ts { get; set; }
    public double CpuPercent { get; set; }
    public double MemPercent { get; set; }
    public double NetRxBps { get; set; }
    public double NetTxBps { get; set; }
}

public class ProcRow
{
    public int Pid { get; set; }
    public string Name { get; set; } = "";
    public string? Username { get; set; }
    public double CpuPercent { get; set; }
    public long MemBytes { get; set; }
    public string? Status { get; set; }
}

public class ConnRow
{
    public string LocalAddr { get; set; } = "";
    public int LocalPort { get; set; }
    public string? RemoteAddr { get; set; }
    public int? RemotePort { get; set; }
    public string State { get; set; } = "";
    public int? Pid { get; set; }
    public string? ProcessName { get; set; }
}

public class RuleRow
{
    public Guid Id { get; set; }
    public Guid? ServerId { get; set; }
    public string Metric { get; set; } = "";
    public double Threshold { get; set; }
    public int DurationS { get; set; }
    public bool Enabled { get; set; }
}

public class AlertRow
{
    public Guid Id { get; set; }
    public Guid ServerId { get; set; }
    public string? ServerName { get; set; }
    public Guid? RuleId { get; set; }
    public string Metric { get; set; } = "";
    public double Value { get; set; }
    public string Severity { get; set; } = "warning";
    public string Message { get; set; } = "";
    public string Status { get; set; } = "open";
    public DateTime CreatedAt { get; set; }
    public DateTime? ResolvedAt { get; set; }
}
