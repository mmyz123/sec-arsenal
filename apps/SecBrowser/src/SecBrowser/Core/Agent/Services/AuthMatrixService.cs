using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;

namespace SecBrowser.Core.Agent;

/// <summary>
/// scan.authMatrix：对每个端点用多个命名角色会话各发一次请求，比较状态码/响应体，
/// 给出越权线索。判定只是排序依据，不是最终漏洞结论。
/// </summary>
internal sealed class AuthMatrixService
{
    private readonly AgentContext Owner;
    internal AuthMatrixService(AgentActions owner) => Owner = new AgentContext(owner);

    public async Task<object> RunAsync(JsonNode? args, CancellationToken ct)
    {
        var a = new RpcArgs(args);
        var endpoints = a.Strings("endpoints");
        if (endpoints.Count == 0)
        {
            throw RpcException.Invalid("endpoints 必须是非空数组", "endpoints");
        }

        var roles = new List<(string Name, string Session)>();
        foreach (var node in a.Arr("roles") ?? new JsonArray())
        {
            string name = node?["name"]?.GetValue<string>() ?? "";
            string session = node?["session"]?.GetValue<string>() ?? "";
            if (name.Length == 0 || session.Length == 0)
            {
                throw RpcException.Invalid("每个 role 必须有 name 与 session", "roles");
            }

            roles.Add((name, session));
        }

        if (roles.Count < 2)
        {
            throw RpcException.Invalid("至少需要两个角色", "roles");
        }

        string method = (a.Str("method") ?? "GET").ToUpperInvariant();
        int delayMs = a.Int("delayMs", 0);
        var findings = new List<object>();
        var results = new List<object>();

        foreach (string endpoint in endpoints.Take(200))
        {
            var perRole = new List<RoleResult>();
            foreach (var role in roles)
            {
                if (!RoleCookie(role.Session, endpoint, out string cookie))
                {
                    continue;
                }

                var reqArgs = new JsonObject { ["url"] = endpoint, ["method"] = method };
                if (a.Raw("headers")?.DeepClone() is JsonNode headers) reqArgs["headers"] = headers;
                if (a.Str("body") is string body) reqArgs["body"] = body;
                var request = AgentContext.BuildReplayRequest(reqArgs);
                var headersBag = new NameValueCollection(request.Headers ?? new NameValueCollection()) { ["Cookie"] = cookie };
                request = request with { Headers = headersBag };
                var response = await Owner._replay.SendAsync(request, ct).ConfigureAwait(false);
                perRole.Add(new RoleResult(role.Name, response.StatusCode, BodyHash(response.ResponseBodyText),
                    response.ResponseBodyText?.Length ?? 0));
                if (delayMs > 0)
                {
                    await Task.Delay(delayMs, ct).ConfigureAwait(false);
                }
            }

            if (perRole.Count < 2)
            {
                continue;
            }

            var baseline = perRole[0];
            foreach (var other in perRole.Skip(1))
            {
                string? category = null;
                string severity = "low";
                if (IsSuccess(other.Status) && IsForbidden(baseline.Status))
                {
                    category = "access_control_bypass";
                    severity = "high";
                }
                else if (other.Status != baseline.Status)
                {
                    category = "status_mismatch";
                    severity = "medium";
                }
                else if (other.Hash != baseline.Hash)
                {
                    category = "body_diff";
                }

                if (category != null)
                {
                    findings.Add(new
                    {
                        endpoint,
                        baselineRole = baseline.Name,
                        baselineStatus = baseline.Status,
                        role = other.Name,
                        status = other.Status,
                        category,
                        severity,
                        hint = category == "access_control_bypass"
                            ? "低权角色可访问基线角色被拒的资源，需人工确认"
                            : "差异线索，需人工确认是否构成越权",
                    });
                }
            }

            results.Add(new { endpoint, roles = perRole.Select(r => new { role = r.Name, status = r.Status, bodyLength = r.Length, hash = r.Hash }).ToArray() });
        }

        return new
        {
            ok = true,
            @checked = results.Count,
            findingCount = findings.Count,
            findings,
            results,
            hint = "角色会话需先 session.save；verdict 仅为线索，不是最终漏洞判定",
        };
    }

    private bool RoleCookie(string session, string endpoint, out string cookie)
    {
        cookie = "";
        lock (Owner._sessions)
        {
            if (!Owner._sessions.TryGetValue(session, out var node) || node == null)
            {
                throw RpcException.NotFound($"未找到命名会话 {session}（先 session.save）", "roles");
            }

            string host = Uri.TryCreate(endpoint, UriKind.Absolute, out var uri) ? uri.Host : "";
            var stats = RepeaterService.BuildSessionCookieStats(node, host);
            cookie = stats.cookieHeader;
            return true;
        }
    }

    private sealed record RoleResult(string Name, int Status, string Hash, int Length);

    private static string BodyHash(string? body)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(body ?? ""))).ToLowerInvariant()[..16];

    private static bool IsSuccess(int status) => status is >= 200 and < 300;
    private static bool IsForbidden(int status) => status is 401 or 403;
}
