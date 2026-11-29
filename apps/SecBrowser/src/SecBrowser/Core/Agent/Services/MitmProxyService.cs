using System;
using System.Collections.Concurrent;
using System.Collections.Specialized;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using SecBrowser.Core.Logging;
using Titanium.Web.Proxy;
using Titanium.Web.Proxy.EventArguments;
using Titanium.Web.Proxy.Http;
using Titanium.Web.Proxy.Models;

namespace SecBrowser.Core.Agent;

/// <summary>
/// 内置 MITM 代理（第一层）：进程内 HTTP/HTTPS 正向代理，可拦任意支持代理的客户端。
///
/// 安全边界：
/// - 只监听 127.0.0.1，不自動改系统代理设置；
/// - 根证书只生成、不自动信任；必须显式调用 mitm.cert.trust 才会安装到用户信任库；
/// - decryptSsl=false 时只做 CONNECT 透传（不改变 TLS），不生成证书。
/// </summary>
internal sealed class MitmProxyService
{
    private readonly object _gate = new();
    private ProxyServer? _proxy;
    private ExplicitProxyEndPoint? _endpoint;
    private string _state = "stopped";
    private int _port;
    private bool _decryptSsl;
    private string? _error;
    private long _requests;
    private long _nextFrameId = 1;
    private bool _interceptEnabled;
    private readonly ConcurrentDictionary<long, HeldFrame> _held = new();
    private readonly List<MitmRule> _rules = new();
    private long _nextRuleId = 1;

    internal sealed class MitmRule
    {
        public long Id { get; set; }
        public bool Enabled { get; set; } = true;
        public string Scope { get; set; } = "request";
        public string Target { get; set; } = "url";
        public string Name { get; set; } = "";
        public string Find { get; set; } = "";
        public string Replace { get; set; } = "";
        public bool IsRegex { get; set; }
        public bool CaseSensitive { get; set; }
    }

    private sealed class HeldFrame
    {
        public long Id { get; init; }
        public string Method { get; init; } = "";
        public string Url { get; init; } = "";
        public string Body { get; init; } = "";
        public DateTimeOffset HeldAt { get; init; }
        public TaskCompletionSource<FrameDecision> Decision { get; } =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public sealed record FrameDecision(bool Drop, string? NewUrl, string? NewBody);
    }

    public object Start(JsonNode? args)
    {
        var a = new RpcArgs(args);
        int port = a.Int("port", 8899);
        if (port < 1024 || port > 65535)
        {
            throw RpcException.Invalid("port 必须在 1024..65535", "port");
        }

        bool decryptSsl = a.NullableBool("decryptSsl") ?? true;

        lock (_gate)
        {
            if (_proxy != null)
            {
                return new { ok = false, code = "ALREADY_RUNNING", state = _state, port = _port, hint = "先 mitm.stop 再重启" };
            }

            BootLog.Step("mitm_start", "begin port=" + port + " decryptSsl=" + decryptSsl);
            // 关键：默认构造会把根证书自动装进信任库（Start 内部 EnsureRootCertificate），
            // 在交互桌面上可能卡在证书存储操作。这里显式关闭自动信任，只生成不安装。
            var proxy = new ProxyServer(
                userTrustRootCertificate: false,
                machineTrustRootCertificate: false,
                trustRootCertificateAsAdmin: false);
            try
            {
                BootLog.Step("mitm_start", "proxy_created");
                if (decryptSsl)
                {
                    // 只创建根证书，不安装到信任库；信任必须由 mitm.cert.trust 显式完成。
                    proxy.CertificateManager.CreateRootCertificate(true);
                    BootLog.Step("mitm_start", "root_cert_ready");
                }

                proxy.BeforeRequest += OnBeforeRequestAsync;
                proxy.BeforeResponse += OnBeforeResponseAsync;

                var endpoint = new ExplicitProxyEndPoint(IPAddress.Loopback, port, decryptSsl);
                proxy.AddEndPoint(endpoint);
                BootLog.Step("mitm_start", "endpoint_added");
                proxy.Start(false);
                BootLog.Step("mitm_start", "start_returned");

                _proxy = proxy;
                _endpoint = endpoint;
                _port = port;
                _decryptSsl = decryptSsl;
                _state = "running";
                _error = null;
                return new { ok = true, state = _state, port, decryptSsl, hint = Hint(decryptSsl) };
            }
            catch (Exception ex)
            {
                try { proxy.Dispose(); } catch { /* best effort */ }
                _error = ex.Message;
                return new { ok = false, code = "PROXY_START_FAILED", state = "stopped", port, decryptSsl, error = ex.Message };
            }
        }
    }

    public object Stop(JsonNode? args)
    {
        lock (_gate)
        {
            if (_proxy == null)
            {
                return new { ok = false, code = "NOT_RUNNING", state = _state, hint = "MITM 代理未启动" };
            }

            try
            {
                ReleaseAllHeld();
                _held.Clear();
                _interceptEnabled = false;
                _proxy.Stop();
                _proxy.Dispose();
            }
            catch (Exception ex)
            {
                _error = ex.Message;
            }
            finally
            {
                _proxy = null;
                _endpoint = null;
                _state = "stopped";
            }

            return new { ok = true, state = _state, port = _port, error = _error };
        }
    }

    /// <summary>
    /// 代理请求入口：拦截开启时把请求挂起，等 mitm.intercept.forward/drop 给出决定；
    /// 关闭时直接放行。事件本身由 Titanium await，所以不需要碰 CEF 的 IRequestCallback。
    /// </summary>
    private async Task OnBeforeRequestAsync(object? sender, SessionEventArgs e)
    {
        Interlocked.Increment(ref _requests);
        try
        {
            await ApplyRequestRulesAsync(e).ConfigureAwait(false);
            if (!_interceptEnabled || _proxy == null)
            {
                return;
            }

            string body = "";
            try
            {
                body = await e.GetRequestBodyAsString().ConfigureAwait(false);
            }
            catch
            {
                // 无 body 的请求不是错误，继续按空体处理。
            }

            var frame = new HeldFrame
            {
                Id = Interlocked.Increment(ref _nextFrameId),
                Method = e.HttpClient.Request.Method,
                Url = e.HttpClient.Request.Url,
                Body = body ?? "",
                HeldAt = DateTimeOffset.Now,
            };
            _held[frame.Id] = frame;
            BootLog.Step("mitm_hold", "id=" + frame.Id + " " + frame.Method + " " + frame.Url);

            var decision = await frame.Decision.Task.ConfigureAwait(false);
            _held.TryRemove(frame.Id, out _);

            if (decision.Drop)
            {
                e.Ok("<!-- SecBrowser MITM: dropped -->");
                return;
            }

            if (!string.IsNullOrEmpty(decision.NewUrl))
            {
                e.HttpClient.Request.Url = decision.NewUrl!;
            }

            if (decision.NewBody != null)
            {
                e.SetRequestBodyString(decision.NewBody);
            }
        }
        catch (Exception ex)
        {
            // 代理线程不能因单个请求的拦截逻辑异常而崩掉；失败一律放行。
            BootLog.Step("mitm_hold_error", ex.Message);
        }
    }

    public object InterceptSetEnabled(JsonNode? args)
    {
        bool enabled = new RpcArgs(args).RequireBool("enabled");
        lock (_gate)
        {
            if (_proxy == null)
            {
                throw RpcException.State("MITM 代理未启动", "先 mitm.start");
            }

            _interceptEnabled = enabled;
            if (!enabled)
            {
                ReleaseAllHeld();
            }

            return new { ok = true, enabled, held = _held.Count, hint = enabled
                ? "之后的请求会被挂起，直到 forward/drop；请尽快处理，否则客户端会等待"
                : "已放行所有挂起请求" };
        }
    }

    public object InterceptList(JsonNode? args)
    {
        lock (_gate)
        {
            var items = _held.Values.OrderBy(f => f.Id).Select(f => new
            {
                id = f.Id,
                method = f.Method,
                url = f.Url,
                heldAt = f.HeldAt,
            }).ToArray();
            return new { ok = true, enabled = _interceptEnabled, held = items.Length, items };
        }
    }

    public object InterceptGet(JsonNode? args)
    {
        long id = new RpcArgs(args).RequireLong("id");
        lock (_gate)
        {
            if (!_held.TryGetValue(id, out var f))
            {
                throw RpcException.NotFound($"挂起请求 {id} 不存在（可能已被放行或丢弃）", "id");
            }

            return new { ok = true, id = f.Id, method = f.Method, url = f.Url, body = f.Body, heldAt = f.HeldAt };
        }
    }

    public object InterceptForward(JsonNode? args)
    {
        var a = new RpcArgs(args);
        long id = a.RequireLong("id");
        string? newUrl = a.Str("url");
        string? newBody = a.Str("body");
        lock (_gate)
        {
            if (!_held.TryGetValue(id, out var f))
            {
                throw RpcException.NotFound($"挂起请求 {id} 不存在", "id");
            }

            f.Decision.TrySetResult(new HeldFrame.FrameDecision(false, newUrl, newBody));
            return new { ok = true, id, url = newUrl, modifiedBody = newBody != null };
        }
    }

    public object InterceptDrop(JsonNode? args)
    {
        long id = new RpcArgs(args).RequireLong("id");
        lock (_gate)
        {
            if (!_held.TryGetValue(id, out var f))
            {
                throw RpcException.NotFound($"挂起请求 {id} 不存在", "id");
            }

            f.Decision.TrySetResult(new HeldFrame.FrameDecision(true, null, null));
            return new { ok = true, id };
        }
    }

    private void ReleaseAllHeld()
    {
        foreach (var f in _held.Values)
        {
            f.Decision.TrySetResult(new HeldFrame.FrameDecision(false, null, null));
        }
    }

    private async Task ApplyRequestRulesAsync(SessionEventArgs e)
    {
        List<MitmRule> rules;
        lock (_gate)
        {
            rules = _rules.Where(r => r.Enabled && r.Scope == "request").ToList();
        }

        if (rules.Count == 0)
        {
            return;
        }

        try
        {
            string url = e.HttpClient.Request.Url;
            string newUrl = ApplyRules(rules, "url", url);
            if (!string.Equals(url, newUrl, StringComparison.Ordinal))
            {
                e.HttpClient.Request.Url = newUrl;
            }

            ApplyHeaderRules(rules, e.HttpClient.Request.Headers);

            string body = await e.GetRequestBodyAsString().ConfigureAwait(false);
            string newBody = ApplyRules(rules, "body", body ?? "");
            if (!string.Equals(body, newBody, StringComparison.Ordinal))
            {
                e.SetRequestBodyString(newBody);
            }
        }
        catch (Exception ex)
        {
            BootLog.Step("mitm_rule_error", "request: " + ex.Message);
        }
    }

    private async Task OnBeforeResponseAsync(object? sender, SessionEventArgs e)
    {
        List<MitmRule> rules;
        lock (_gate)
        {
            rules = _rules.Where(r => r.Enabled && r.Scope == "response").ToList();
        }

        if (rules.Count == 0)
        {
            return;
        }

        try
        {
            ApplyHeaderRules(rules, e.HttpClient.Response.Headers);
            string body = await e.GetResponseBodyAsString().ConfigureAwait(false);
            string newBody = ApplyRules(rules, "body", body ?? "");
            if (!string.Equals(body, newBody, StringComparison.Ordinal))
            {
                e.SetResponseBodyString(newBody);
            }
        }
        catch (Exception ex)
        {
            BootLog.Step("mitm_rule_error", "response: " + ex.Message);
        }
    }

    internal static void ApplyHeaderRules(IEnumerable<MitmRule> rules, HeaderCollection? headers)
    {
        if (headers == null)
        {
            return;
        }

        foreach (var rule in rules.Where(r => r.Target == "header" && r.Name.Length > 0 && r.Find.Length > 0))
        {
            var targets = headers.GetHeaders(rule.Name);
            if (targets == null)
            {
                continue;
            }

            foreach (var header in targets.ToList())
            {
                string current = header.Value;
                string changed = rule.IsRegex
                    ? Regex.Replace(current, rule.Find, rule.Replace)
                    : current.Replace(rule.Find, rule.Replace, StringComparison.OrdinalIgnoreCase);
                if (string.Equals(current, changed, StringComparison.Ordinal))
                {
                    continue;
                }

                headers.RemoveHeader(header);
                headers.AddHeader(header.Name, changed);
            }
        }
    }

    internal static string ApplyRules(List<MitmRule> rules, string target, string input)
    {
        foreach (var rule in rules.Where(r => r.Target == target && r.Find.Length > 0))
        {
            if (rule.IsRegex)
            {
                var options = rule.CaseSensitive ? RegexOptions.None : RegexOptions.IgnoreCase;
                input = Regex.Replace(input, rule.Find, rule.Replace, options);
            }
            else
            {
                var comparison = rule.CaseSensitive ? StringComparison.Ordinal : StringComparison.OrdinalIgnoreCase;
                input = input.Replace(rule.Find, rule.Replace, comparison);
            }
        }

        return input;
    }

    public object RuleAdd(JsonNode? args)
    {
        var a = new RpcArgs(args);
        string scope = (a.Str("scope") ?? "request").ToLowerInvariant();
        string target = (a.Str("target") ?? "url").ToLowerInvariant();
        if (scope != "request" && scope != "response")
        {
            throw RpcException.Invalid("scope 必须是 request 或 response", "scope");
        }

        if (target != "url" && target != "body" && target != "header")
        {
            throw RpcException.Invalid("target 支持 url/body/header", "target");
        }

        string find = a.RequireString("find");
        var rule = new MitmRule
        {
            Id = Interlocked.Increment(ref _nextRuleId),
            Scope = scope,
            Target = target,
            Name = a.Str("name") ?? "",
            Find = find,
            Replace = a.Str("replace") ?? "",
            IsRegex = a.NullableBool("isRegex") ?? false,
            CaseSensitive = a.NullableBool("caseSensitive") ?? false,
        };
        lock (_gate)
        {
            _rules.Add(rule);
        }

        return new { ok = true, id = rule.Id, scope, target, find = rule.Find, replace = rule.Replace };
    }

    public object RuleList(JsonNode? args)
    {
        lock (_gate)
        {
            var items = _rules.Select(r => new
            {
                id = r.Id, enabled = r.Enabled, scope = r.Scope, target = r.Target, name = r.Name,
                find = r.Find, replace = r.Replace, isRegex = r.IsRegex, caseSensitive = r.CaseSensitive,
            }).ToArray();
            return new { ok = true, count = items.Length, items };
        }
    }

    public object RuleRemove(JsonNode? args)
    {
        long id = new RpcArgs(args).RequireLong("id");
        lock (_gate)
        {
            int removed = _rules.RemoveAll(r => r.Id == id);
            return new { ok = removed > 0, id, removed };
        }
    }

    public object RuleClear(JsonNode? args)
    {
        lock (_gate)
        {
            int count = _rules.Count;
            _rules.Clear();
            return new { ok = true, removed = count };
        }
    }

    public object Status(JsonNode? args)
    {
        lock (_gate)
        {
            return new
            {
                ok = true,
                state = _state,
                running = _proxy != null,
                port = _proxy == null ? 0 : _port,
                decryptSsl = _proxy != null && _decryptSsl,
                interceptEnabled = _interceptEnabled,
                held = _held.Count,
                rules = _rules.Count,
                requests = System.Threading.Interlocked.Read(ref _requests),
                error = _error,
            };
        }
    }

    public object CertStatus(JsonNode? args)
    {
        lock (_gate)
        {
            var proxy = _proxy;
            var cert = proxy?.CertificateManager.RootCertificate;
            return new
            {
                ok = true,
                running = proxy != null,
                hasRootCertificate = cert != null,
                subject = cert?.Subject,
                issuer = cert?.Issuer,
                thumbprint = cert?.Thumbprint,
                notAfter = cert?.NotAfter.ToString("o"),
                hint = proxy == null ? "先 mitm.start 才会生成/加载根证书" : null,
            };
        }
    }

    public object CertRegenerate(JsonNode? args)
    {
        lock (_gate)
        {
            var proxy = _proxy;
            if (proxy == null)
            {
                throw RpcException.State("MITM 代理未启动", "先 mitm.start");
            }

            bool created = proxy.CertificateManager.CreateRootCertificate(true);
            return new { ok = created, hint = created
                ? "根证书已重新生成；已信任的旧证书需重新安装才生效"
                : "根证书生成失败，检查 %LOCALAPPDATA%\\Titanium.Web.Proxy 写权限" };
        }
    }

    public object CertExportPem(JsonNode? args)
    {
        lock (_gate)
        {
            var cert = _proxy?.CertificateManager.RootCertificate;
            if (cert == null)
            {
                throw RpcException.State("没有可导出的根证书", "先 mitm.start");
            }

            return new { ok = true, subject = cert.Subject, pem = cert.ExportCertificatePem(), hint = "仅导出公钥证书；pfx 私钥不要外发" };
        }
    }

    public object CertVerifyTrust(JsonNode? args)
    {
        lock (_gate)
        {
            var proxy = _proxy;
            if (proxy == null)
            {
                throw RpcException.State("MITM 代理未启动", "先 mitm.start");
            }

            bool trusted = false;
            try
            {
                var cert = proxy.CertificateManager.RootCertificate;
                if (cert != null)
                {
                    using var store = new System.Security.Cryptography.X509Certificates.X509Store(
                        System.Security.Cryptography.X509Certificates.StoreName.Root,
                        System.Security.Cryptography.X509Certificates.StoreLocation.CurrentUser);
                    store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly);
                    trusted = store.Certificates.Find(
                        System.Security.Cryptography.X509Certificates.X509FindType.FindByThumbprint,
                        cert.Thumbprint, false).Count > 0;
                }
            }
            catch (Exception ex)
            {
                return new { ok = false, code = "VERIFY_FAILED", error = ex.Message };
            }

            return new { ok = true, trusted, hint = trusted ? "根证书已被当前用户信任" : "根证书尚未被当前用户信任" };
        }
    }

    public object CertTrust(JsonNode? args)
    {
        bool machine = new RpcArgs(args).NullableBool("machine") ?? false;
        lock (_gate)
        {
            var proxy = _proxy;
            if (proxy == null)
            {
                throw RpcException.State("MITM 代理未启动，无法安装根证书", "先 mitm.start 再调用 mitm.cert.trust");
            }

            try
            {
                proxy.CertificateManager.TrustRootCertificate(machine);
                return new
                {
                    ok = true,
                    machine,
                    hint = machine
                        ? "根证书已安装到本机信任库（需管理员权限）"
                        : "根证书已安装到当前用户信任库；仅对当前用户生效",
                };
            }
            catch (Exception ex)
            {
                return new { ok = false, code = "CERT_TRUST_FAILED", machine, error = ex.Message };
            }
        }
    }

    /// <summary>供 CEF 启动链使用：代理运行时返回可直接填进 --proxy-server 的地址。</summary>
    internal string? CefProxyAddress
    {
        get
        {
            lock (_gate)
            {
                return _proxy == null ? null : $"http://127.0.0.1:{_port}";
            }
        }
    }

    private static string? Hint(bool decryptSsl) => decryptSsl
        ? "HTTPS 解密已开启；客户端需信任根证书（mitm.cert.trust），否则会报证书错误"
        : "仅 CONNECT 透传，不解密 HTTPS";
}
