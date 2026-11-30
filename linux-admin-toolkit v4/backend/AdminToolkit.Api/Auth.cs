using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;

namespace AdminToolkit.Api;

/// <summary>
/// Validates the Supabase Auth access token by asking Supabase itself (GET /auth/v1/user).
/// Works for any JWT signing setup (legacy HS256 or new asymmetric keys). Results are cached for 5 minutes.
/// </summary>
public class SupabaseAuthHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IHttpClientFactory httpFactory,
    IMemoryCache cache,
    IConfiguration cfg) : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        string? token = null;
        var header = Request.Headers.Authorization.ToString();
        if (header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            token = header[7..].Trim();
        else if (Request.Path.StartsWithSegments("/hubs") && Request.Query.TryGetValue("access_token", out var qt))
            token = qt.ToString(); // SignalR WebSocket handshake

        if (string.IsNullOrEmpty(token)) return AuthenticateResult.NoResult();

        var cacheKey = "tok:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));
        if (!cache.TryGetValue(cacheKey, out ClaimsPrincipal? principal) || principal is null)
        {
            var url = cfg["Supabase:Url"]!.TrimEnd('/') + "/auth/v1/user";
            using var req = new HttpRequestMessage(HttpMethod.Get, url);
            req.Headers.Add("apikey", cfg["Supabase:AnonKey"]);
            req.Headers.Authorization = new("Bearer", token);

            using var res = await httpFactory.CreateClient().SendAsync(req);
            if (!res.IsSuccessStatusCode) return AuthenticateResult.Fail("Invalid or expired token");

            using var doc = await JsonDocument.ParseAsync(await res.Content.ReadAsStreamAsync());
            var id = doc.RootElement.GetProperty("id").GetString() ?? "";
            var email = doc.RootElement.TryGetProperty("email", out var e) ? e.GetString() ?? "" : "";

            principal = new ClaimsPrincipal(new ClaimsIdentity(
                new[] { new Claim(ClaimTypes.NameIdentifier, id), new Claim(ClaimTypes.Email, email) },
                Scheme.Name));
            cache.Set(cacheKey, principal, TimeSpan.FromMinutes(5));
        }

        return AuthenticateResult.Success(new AuthenticationTicket(principal, Scheme.Name));
    }
}
