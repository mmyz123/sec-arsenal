using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using CefSharp;
using CefSharp.WinForms;
using SecBrowser.Core.Cef;
using SecBrowser.Core.Graphql;
using SecBrowser.Core.Handoff;
using SecBrowser.Core.Interop;
using SecBrowser.Core.Intercept;
using SecBrowser.Core.Logging;
using SecBrowser.Core.Packets;
using SecBrowser.Core.Replay;
using SecBrowser.Core.Seed;
using SecBrowser.Core.Sources;
using SecBrowser.Core.Whitebox;
using SecBrowser.Core.WsProxy;

namespace SecBrowser.Core.Agent;

public sealed partial class AgentActions
{
    public object Status()
    {
        // P5：currentUrl 处于 chrome-error 时附 pageDead:true（恢复后自然消失）；正常态不出现该键
        string currentUrl = _loginGuard.CurrentUrl;
        var st = new Dictionary<string, object?>
        {
            ["state"] = _automation.State.ToString(),
            ["onLoginPage"] = _loginGuard.IsOnLoginPage,
            ["currentUrl"] = currentUrl,
            ["packetCount"] = _packetStore.Count,
            ["interceptEnabled"] = _intercept.Enabled,
            ["heldIntercepts"] = _intercept.HeldCount,
            ["evalAwaitPromise"] = true,
            ["evidenceCount"] = _packetStore.MaxIssuedId,
            ["throttle"] = ThrottleSnapshot(),
            ["tasks"] = _projectService.BuildTaskList(),
            ["headless"] = Core.Cef.CefHost.Headless,
            ["storePersist"] = BuildStorePersistSnapshot(), // P0-1：持久化状态一屏可见
        };
        if (!string.IsNullOrEmpty(currentUrl) && currentUrl.StartsWith("chrome-error://", StringComparison.OrdinalIgnoreCase))
        {
            st["pageDead"] = true;
        }

        return st;
    }

    private object? BuildStorePersistSnapshot()
    {
        var p = _packetStore.Persistence;
        if (p == null || !p.Enabled)
        {
            return null; // 关闭时不出现该键（与 pageDead 同口径）
        }

        return new
        {
            enabled = true,
            path = p.Path,
            bodyHashOnly = p.BodyHashOnly,
            restoredCount = p.RestoredCount,
            writeFailures = p.WriteFailures,
        };
    }

    /// <summary>健康探针：进程/版本/模式/保活状态一屏返回（替代调用方手写 curl 探活 /json/version）。</summary>
    public object Health()
    {
        var proc = System.Diagnostics.Process.GetCurrentProcess();
        double uptime = Math.Max(0, (DateTime.Now - proc.StartTime).TotalSeconds);
        return new
        {
            ok = true,
            pid = proc.Id,
            uptime_sec = (long)uptime,
            version = typeof(AgentActions).Assembly.GetName().Version?.ToString() ?? "unknown",
            headless = Core.Cef.CefHost.Headless,
            keepalive = Core.Cef.CefHost.KeepAliveMonitor,
            // O3（2026-10-24）：调用方在采集**之前**就能判读本实例寿命，而不是等 1 分钟后连接被拒。
            //   supervised=true  → launch.ps1 -KeepAlive 监督中，进程意外死亡会被拉回
            //   supervised=false → 裸启动，进程随调用方会话/Job 回收一起消失
            //   expectedLifetimeSec → 启动方显式声明的预期存活秒数；null=未声明（不预期自动消失）
            supervised = Core.Cef.CefHost.Supervised,
            expectedLifetimeSec = Core.Cef.CefHost.ExpectedLifetimeSec,
            packetCount = _packetStore.Count,
        };
    }

    // ===== Navigation controls (back / forward / refresh) =====

    public object Back(JsonNode? args = null)
    {
        var tab = GetTab(args);
        tab?.GoBack();
        return new { ok = true };
    }

    public object Forward(JsonNode? args = null)
    {
        var tab = GetTab(args);
        tab?.GoForward();
        return new { ok = true };
    }

    public object Refresh(JsonNode? args = null)
    {
        var tab = GetTab(args);
        tab?.Reload();
        return new { ok = true };
    }

    // ===== Tab management =====

    internal static string TryHost(string url)
    {
        try
        {
            return new Uri(url).DnsSafeHost;
        }
        catch
        {
            return "";
        }
    }

    /// <summary>P2-d 会话作用域：设当前会话名，此后入册的包带该 Session 戳；
    /// evidence.export {sessionId} 按此过滤。空串=清除（回到无会话态）。</summary>
    public object SetSession(JsonNode? args)
    {
        string? name = new RpcArgs(args).Str("name");
        if (name != null && name.Length > 64)
        {
            throw new ArgumentException("name 最长 64 字符");
        }

        _packetStore.CurrentSession = name ?? "";
        return new
        {
            ok = true,
            session = _packetStore.CurrentSession,
            hint = string.IsNullOrEmpty(_packetStore.CurrentSession)
                ? "已清除会话戳；此前入册的包保持原 Session 不变"
                : "此后入册的包带该 Session；evidence.export {sessionId} 可按此过滤（防多台账串轮）",
        };
    }

    // ===== P0-1 store 持久化（2026-10-14） =====

    public object SetStorePersistence(JsonNode? args)
    {
        var a = new RpcArgs(args);
        bool? enable = a.NullableBool("enabled");
        bool restore = a.Bool("restore");
        string? path = a.Str("path");
        bool bodyHashOnly = a.Bool("bodyHashOnly", true);

        if (enable == false || (enable == null && path == null && !restore))
        {
            _packetStore.DisablePersistence();
            return new
            {
                ok = true,
                enabled = false,
                restored = 0,
                hint = "已关闭持久化；此前入册的包仍在内存，关闭后不再落盘",
            };
        }

        if (restore && _packetStore.Persistence != null && _packetStore.Persistence.Enabled)
        {
            int n = _packetStore.RestoreFromPersistence();
            return new
            {
                ok = true,
                enabled = true,
                restored = true,
                restoredCount = n,
                truncated = _packetStore.LastRestoreTruncated,
                path = _packetStore.Persistence.Path,
                bodyHashOnly = _packetStore.Persistence.BodyHashOnly,
                writeFailures = _packetStore.Persistence.WriteFailures,
                hint = n > 0 ? $"已恢复 {n} 条包（restored:true）" : "无可恢复条目",
            };
        }

        if (string.IsNullOrEmpty(path))
        {
            path = System.IO.Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SecBrowser",
                "packet-store.jsonl");
        }

        // PII 打码委托与 RedactPii 同口径（持久化落盘体若非 hash-only 须同策略）
        _packetStore.EnablePersistence(path, bodyHashOnly, s => RedactPii(s) ?? s);

        return new
        {
            ok = true,
            enabled = true,
            path = _packetStore.Persistence!.Path,
            bodyHashOnly,
            hint = "此后入册的包 append JSONL；agent.setStorePersistence {restore:true} 可恢复；bodyHashOnly=true 体只存哈希（省盘防 PII 落盘）",
        };
    }

    public object GetStorePersistence()
    {
        var p = _packetStore.Persistence;
        if (p == null || !p.Enabled)
        {
            return new { ok = true, enabled = false };
        }

        return new
        {
            ok = true,
            enabled = true,
            path = p.Path,
            bodyHashOnly = p.BodyHashOnly,
            restoredCount = p.RestoredCount,
            lastRestoredId = p.LastRestoredId,
            writeFailures = p.WriteFailures,
        };
    }

    /// <summary>P1-c（2026-10-13）：轻量 TCP 连通性探测。navigate 预检单次 1.5s 在本机会把
    /// ~2s 才到的 refused 误判成 timeout（WSL2 loopback 转发/沙箱网络栈延迟，known-issues #24），
    /// 本方法用宽松超时（默认 5s）单独取证 refused 归类，不改 navigate 预检语义。</summary>
    public async Task<object> ConnectProbeAsync(JsonNode? args, CancellationToken ct)
    {
        string host = new RpcArgs(args).RequireString("host");
        int port = new RpcArgs(args).RequireInt("port");
        if (port < 1 || port > 65535)
        {
            throw new ArgumentException("port 必须是 1..65535");
        }

        int timeoutMs = (new RpcArgs(args).NullableInt("timeoutMs") ?? (5000));
        if (timeoutMs < 100 || timeoutMs > 60000)
        {
            timeoutMs = 5000;
        }

        System.Net.IPAddress[] addrs;
        bool literal = System.Net.IPAddress.TryParse(host, out var literalAddr);
        if (literal)
        {
            addrs = new[] { literalAddr! };
        }
        else
        {
            try
            {
                addrs = await System.Net.Dns.GetHostAddressesAsync(host).WaitAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (SocketException)
            {
                return new { ok = false, host, port, verdict = "dns_fail", ms = 0L,
                    hint = "DNS 解析失败：重试无用，核对域名拼写与解析记录" };
            }

            if (addrs.Length == 0)
            {
                return new { ok = false, host, port, verdict = "dns_fail", ms = 0L,
                    hint = "DNS 返回 0 条记录：重试无用，核对域名拼写与解析记录" };
            }
        }

        var target = addrs.OrderBy(a => a.AddressFamily == AddressFamily.InterNetwork ? 0 : 1).First();
        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            using var client = new TcpClient(target.AddressFamily);
            await client.ConnectAsync(target, port)
                .WaitAsync(TimeSpan.FromMilliseconds(timeoutMs), ct).ConfigureAwait(false);
            sw.Stop();
            return new { ok = true, host, port, verdict = "open", ms = sw.ElapsedMilliseconds,
                resolved = target.ToString(),
                hint = "端口开放（TCP 握手完成）" };
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (TimeoutException)
        {
            sw.Stop();
            return new { ok = false, host, port, verdict = "timeout", ms = sw.ElapsedMilliseconds,
                resolved = target.ToString(),
                hint = "连接超时（SYN 无应答）：本机防火墙对关端口静默丢弃亦呈此态；timeoutMs 可加大复测" };
        }
        catch (SocketException sx) when (sx.SocketErrorCode == SocketError.ConnectionRefused)
        {
            sw.Stop();
            return new { ok = false, host, port, verdict = "refused", ms = sw.ElapsedMilliseconds,
                resolved = target.ToString(),
                hint = "端口明确拒绝（RST）：目标在线但该端口无服务，不是超时，重试无用" };
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new { ok = false, host, port, verdict = "error", ms = sw.ElapsedMilliseconds,
                resolved = target.ToString(), hint = ex.Message };
        }
    }

    /// <summary>S13：agent 级 PII 打码配置。pii 默认 true（合规护栏默认开）。</summary>
    public object SetRedaction(JsonNode? args)
    {
        bool pii = (new RpcArgs(args).NullableBool("pii") ?? (true));
        string mask = (new RpcArgs(args).Str("mask") ?? ("partial"));
        if (mask != "partial" && mask != "full")
        {
            throw new ArgumentException("mask 必须是 partial 或 full");
        }

        var custom = new List<Regex>();
        if (args?["patterns"] is System.Text.Json.Nodes.JsonArray arr)
        {
            foreach (var node in arr)
            {
                string? pat = node?.GetValue<string>();
                if (string.IsNullOrEmpty(pat))
                {
                    continue;
                }

                try
                {
                    custom.Add(RegexCache.Get(pat, RegexOptions.Compiled | RegexOptions.IgnoreCase));
                }
                catch (ArgumentException ex)
                {
                    throw RpcException.Invalid($"patterns 含非法正则 {pat}: {ex.Message}", "patterns");
                }
            }
        }

        _piiRedaction = pii;
        _piiMask = mask;
        lock (_customPii)
        {
            _customPii.Clear();
            _customPii.AddRange(custom);
        }

        return new
        {
            ok = true,
            pii,
            mask,
            patternCount = custom.Count,
            hint = pii
                ? (string?)null
                : "已关闭 PII 脱敏，注意证据合规风险（台账/导出可能含手机号、身份证、邮箱、银行卡）",
        };
    }

    internal string? RedactPii(string? s) => RedactPii(s, out _);

    internal string? RedactPii(string? s, out int count)
    {
        int hits = 0;
        if (!_piiRedaction || string.IsNullOrEmpty(s))
        {
            count = 0;
            return s;
        }

        string result = s;
        foreach (var re in DefaultPii)
        {
            result = re.Replace(result, m =>
            {
                hits++;
                return MaskSpan(m.Value, _piiMask);
            });
        }

        Regex[] custom;
        lock (_customPii)
        {
            custom = _customPii.ToArray();
        }

        foreach (var re in custom)
        {
            result = re.Replace(result, m =>
            {
                hits++;
                return MaskSpan(m.Value, _piiMask);
            });
        }

        count = hits;
        return hits > 0 ? result : s;
    }

    private static string MaskSpan(string v, string mode)
    {
        if (mode == "full")
        {
            return new string('*', Math.Max(v.Length, 1));
        }

        if (v.Length <= 7)
        {
            return new string('*', v.Length);
        }

        return v[..3] + new string('*', v.Length - 7) + v[^4..];
    }

    private object ThrottleSnapshot() => new
    {
        enabled = _throttleEnabled,
        currentStrategy = _throttleStrategy,
        baseMs = _throttleBaseMs,
        maxMs = _throttleMaxMs,
        perHost = _throttlePerHost,
        maxRetries = ThrottleMaxRetries,
        // O62: 快照允许弱一致（ConcurrentDictionary 枚举本身是线程安全的快照语义）
        perHostState = _throttlePerHost
            ? (object)_throttleHostStreak.ToDictionary(kv => kv.Key, kv => kv.Value)
            : new Dictionary<string, int> { ["global"] = Volatile.Read(ref _throttleGlobalStreak) },
        probeWindows = _throttleHostWindowSec.ToDictionary(kv => kv.Key, kv => kv.Value),
    };

    public object SetThrottle(JsonObject? args)
    {
        if (args == null || args.Count == 0)
        {
            throw new ArgumentException("缺少参数（enabled/baseMs/maxMs/strategy/perHost 至少一个）");
        }

        var a = new RpcArgs(args);

        // patch 语义：字段缺省（或显式 null）＝不改；给了就必须合法。
        // 旧写法 `args["x"] is JsonValue v && v.TryGetValue<T>(out _)` 在类型错时整条不执行，
        // 调用方收到 {ok:true} 却什么都没改——改的是限速参数，静默不生效等于限速没开。
        if (args["enabled"] is not null)
        {
            _throttleEnabled = a.RequireBool("enabled");
        }

        if (args["baseMs"] is not null)
        {
            int b = a.RequireInt("baseMs");
            if (b < 0 || b > 60000)
            {
                throw new ArgumentException("baseMs 必须在 0..60000");
            }

            _throttleBaseMs = b;
        }

        if (args["maxMs"] is not null)
        {
            int mx = a.RequireInt("maxMs");
            if (mx < 0 || mx > 300000)
            {
                throw new ArgumentException("maxMs 必须在 0..300000");
            }

            _throttleMaxMs = mx;
        }

        if (args["strategy"] is not null)
        {
            string st = a.RequireString("strategy");
            if (st != "expo" && st != "fixed")
            {
                throw new ArgumentException("strategy 必须为 expo 或 fixed");
            }

            _throttleStrategy = st;
        }

        if (_throttleMaxMs < _throttleBaseMs)
        {
            _throttleMaxMs = _throttleBaseMs;
        }

        if (args["perHost"] is not null)
        {
            _throttlePerHost = a.RequireBool("perHost");
        }

        return new { ok = true, throttle = ThrottleSnapshot() };
    }

    /// <summary>S9：单次退避时长。Retry-After(秒) 优先，否则 expo/fixed 策略，一律不超过 maxMs。</summary>
    internal int ThrottleDelayMs(int retryIndex, string? retryAfter)
    {
        int delay;
        if (!string.IsNullOrEmpty(retryAfter) && int.TryParse(retryAfter.Trim(), out int sec) && sec > 0)
        {
            delay = sec * 1000;
        }
        else if (_throttleStrategy == "fixed")
        {
            delay = _throttleBaseMs;
        }
        else
        {
            delay = (int)Math.Min((double)_throttleBaseMs * Math.Pow(2, retryIndex), _throttleMaxMs);
        }

        return Math.Clamp(delay, 0, _throttleMaxMs);
    }

    internal void ThrottleHit(string host)
    {
        // O62: 原子自增，避免并发 navigate/repeater.send/ratelimitProbe 丢计数
        Interlocked.Increment(ref _throttleGlobalStreak);
        if (_throttlePerHost && host.Length > 0)
        {
            BumpThrottleHost(host, 1);
        }
    }

    internal void ThrottleReset(string host)
    {
        Interlocked.Exchange(ref _throttleGlobalStreak, 0);
        if (_throttlePerHost && host.Length > 0)
        {
            _throttleHostStreak.TryRemove(host, out _);
        }
    }

    /// <summary>O62: per-host 计数累加；键数超上限时先淘汰一个旧键（目标可控 host，防无界增长）。</summary>
    internal void BumpThrottleHost(string host, int delta)
    {
        if (_throttleHostStreak.Count >= MaxThrottleHostKeys && !_throttleHostStreak.ContainsKey(host))
        {
            foreach (var key in _throttleHostStreak.Keys)
            {
                _throttleHostStreak.TryRemove(key, out _);
                break;
            }
        }

        _throttleHostStreak.AddOrUpdate(host, delta, (_, v) => v + delta);
    }

    /// <summary>S10：显式关闭某标签（或当前标签）的 stealth——撤销注册并刷新当前页，
    /// 使 agent.fingerprint 回到 native 结论。</summary>
    public async Task<object> StealthReset(JsonNode? args, CancellationToken ct)
    {
        if (!_automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = GetTab(args);
        if (tab == null)
        {
            throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        }

        bool cleared = await _devToolsService.ClearStealthAsync(tab, ct).ConfigureAwait(false);
        if (cleared)
        {
            tab.Reload();
            await Task.Delay(800, ct).ConfigureAwait(false);
        }

        return new
        {
            ok = true,
            tabId = tab.Id,
            cleared,
            hint = cleared
                ? "已撤销 stealth 注册并刷新；agent.fingerprint 复核应为 stealth=false/native"
                : "该标签当前无 stealth 注册（幂等成功，无需处理）",
        };
    }

    /// <summary>S10：当前上下文指纹特征。tlsJa3 在 CEF 内不可测量/仿真，恒 null 并在 limitations 注明。</summary>
    public async Task<object> FingerprintAsync(JsonNode? args, CancellationToken ct)
    {
        if (!_automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        var tab = GetTab(args);
        if (tab == null)
        {
            throw RpcException.State("没有活动的标签页", "先调用 browser.openTab 或 browser.navigate 打开标签页");
        }

        var fp = await FingerProbeAsync(tab, ct).ConfigureAwait(false);
        return new
        {
            ok = fp.ok,
            tabId = tab.Id,
            webdriver = fp.webdriver,
            tlsJa3 = (string?)null,
            headlessLikelihood = HeadlessLikelihood(fp.webdriver, fp.stealth, fp.plugins, fp.ua),
            canvasRandomized = fp.canvas,
            stealth = fp.stealth,
            fp.plugins,
            fp.ua,
            limitations = "tlsJa3/JA3、HTTP/2 设置帧、WebGL 指纹在 CEF 内不可仿真（见 known-issues S10）；tlsJa3 恒为 null",
        };
    }

    internal static string HeadlessLikelihood(bool webdriver, bool stealth, int plugins, string ua)
        => webdriver || ua.Contains("HeadlessChrome", StringComparison.OrdinalIgnoreCase)
            ? "high"
            : (!stealth && plugins == 0) ? "mid" : "low";

    /// <summary>S7：按状态码 + WAF 特征对拦截响应分类，hint 按类差异化。
    /// 判定顺序：WAF 信号 → ratelimit → app(4xx) → unknown；status<400 回 (null,null)。</summary>
    internal static (string? blockClass, string? hint) ClassifyBlock(int status,
        System.Collections.Specialized.NameValueCollection? headers, string? body)
    {
        if (status < 400)
        {
            return (null, null);
        }

        bool waf = false;
        if (headers != null)
        {
            foreach (string? key in headers.AllKeys)
            {
                if (key == null)
                {
                    continue;
                }

                string k = key.ToLowerInvariant();
                string v = headers[key] ?? "";
                if (k is "cf-ray" or "cf-mitigated" or "x-sucuri-id" or "x-sucuri-cache"
                    or "x-iinfo" or "x-amzn-waf-id" or "x-akamai-transform" or "x-akamai-request-id")
                {
                    waf = true;
                    break;
                }

                if (k == "server" &&
                    (v.Contains("cloudflare", StringComparison.OrdinalIgnoreCase)
                     || v.Contains("akamai", StringComparison.OrdinalIgnoreCase)
                     || v.Contains("sucuri", StringComparison.OrdinalIgnoreCase)
                     || v.Contains("incapsula", StringComparison.OrdinalIgnoreCase)
                     || v.Contains("imperva", StringComparison.OrdinalIgnoreCase)))
                {
                    waf = true;
                    break;
                }
            }
        }

        if (!waf && !string.IsNullOrEmpty(body))
        {
            string probe = body.Length > 4096 ? body[..4096] : body;
            probe = probe.ToLowerInvariant();
            waf = probe.Contains("just a moment") || probe.Contains("checking your browser")
                || probe.Contains("cf-browser-verification") || probe.Contains("_cf_chl")
                || probe.Contains("attention required") || probe.Contains("captcha");
        }

        if (waf)
        {
            return ("waf",
                $"边缘 WAF 拦截（blockClass=waf，HTTP {status}）。同源目标改用 repeater.sendInPage（页内 fetch，自带浏览器指纹与 Cookie）或 browser.eval 页内 fetch(url,{{credentials:'include'}}) 拿基线；ok:true 只代表请求完成，不代表拿到正常业务响应");
        }

        if (status == 429 || status == 503 || !string.IsNullOrEmpty(headers?["Retry-After"]))
        {
            return ("ratelimit",
                $"限速（blockClass=ratelimit，HTTP {status}），建议按 Retry-After/指数退避后重试（agent.setThrottle / intruder autoThrottle），避免一次撞死封 IP");
        }

        if (status is >= 400 and < 500)
        {
            return ("app",
                $"疑似应用层拒绝（blockClass=app，HTTP {status}，含越权 403），属漏洞证据，勿绕过；如需基线请另取正常账号对比");
        }

        return ("unknown",
            $"无法定性的失败响应（blockClass=unknown，HTTP {status}），先看响应体与 requestEcho 再判断拦截来源");
    }

    internal static Dictionary<string, string> TruncateHeaders(System.Collections.Specialized.NameValueCollection? h, int max)
    {
        var d = new Dictionary<string, string>();
        if (h != null)
        {
            foreach (string? k in h.AllKeys)
            {
                if (k != null)
                {
                    var v = h[k] ?? "";
                    if (max > 0 && v.Length > max)
                    {
                        v = v.Substring(0, max);
                    }

                    d[k] = v;
                }
            }
        }

        return d;
    }

    internal static T ParseEnum<T>(string? value, T fallback) where T : struct
    {
        if (string.IsNullOrEmpty(value))
        {
            return fallback;
        }

        return Enum.TryParse<T>(value, ignoreCase: true, out var v) ? v : fallback;
    }

    // ===== Cookies =====

    internal async Task<List<CefSharp.Cookie>> GetAllCookiesAsync(string? domain, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<List<CefSharp.Cookie>>(TaskCreationOptions.RunContinuationsAsynchronously);
        await CefHost.Instance.RunOnCefThreadAsync(() =>
        {
            var cm = CefSharp.Cef.GetGlobalCookieManager();
            cm.VisitAllCookies(new CookieCollector(tcs, domain));
            return 0;
        });

        try
        {
            return await tcs.Task.WaitAsync(TimeSpan.FromSeconds(3), ct);
        }
        catch (TimeoutException)
        {
            return new List<CefSharp.Cookie>();
        }
    }

    // 抽取 CookieImport / SessionImport 共用 cookie 数组解析逻辑，避免重复代码（语义等价）
    internal static List<(string domain, string name, string value, string path, bool secure, bool httpOnly, DateTime? exp)> ParseCookieItems(JsonArray arr)
    {
        var items = new List<(string domain, string name, string value, string path, bool secure, bool httpOnly, DateTime? exp)>();
        foreach (var c in arr)
        {
            string? domain = c?["domain"]?.GetValue<string>();
            string? name = c?["name"]?.GetValue<string>();
            if (string.IsNullOrEmpty(domain) || string.IsNullOrEmpty(name))
            {
                continue;
            }

            DateTime? exp = null;
            var expStr = c?["expires"]?.GetValue<string>();
            if (!string.IsNullOrEmpty(expStr) && DateTime.TryParse(expStr, out var dt))
            {
                exp = dt;
            }

            items.Add((domain, name, c?["value"]?.GetValue<string>() ?? "", c?["path"]?.GetValue<string>() ?? "/",
                c?["secure"]?.GetValue<bool>() ?? false, c?["httpOnly"]?.GetValue<bool>() ?? false, exp));
        }

        return items;
    }

    /// <summary>对象 header 到字符串；null 表示该值不可用（跳过并计入未解析），数字/布尔/JSON 文本保留</summary>
    internal static string? HeaderValueText(JsonNode? node)
    {
        if (node == null)
        {
            return null;
        }

        if (node is JsonValue jv)
        {
            if (jv.TryGetValue<string>(out var s))
            {
                return s;
            }

            var json = jv.ToJsonString();
            return json == "null" ? null : json;
        }

        return node.ToJsonString();
    }

    internal static (List<string> added, List<string> removed, int unchanged) DiffLines(string a, string b)
    {
        var la = a.Replace("\r\n", "\n").Split('\n');
        var lb = b.Replace("\r\n", "\n").Split('\n');
        int n = la.Length, m = lb.Length;
        var dp = new int[n + 1, m + 1];
        for (int i = n - 1; i >= 0; i--)
        {
            for (int j = m - 1; j >= 0; j--)
            {
                dp[i, j] = la[i] == lb[j]
                    ? dp[i + 1, j + 1] + 1
                    : Math.Max(dp[i + 1, j], dp[i, j + 1]);
            }
        }

        var added = new List<string>();
        var removed = new List<string>();
        int unchanged = 0;
        int i2 = 0, j2 = 0;
        while (i2 < n && j2 < m)
        {
            if (la[i2] == lb[j2])
            {
                unchanged++;
                i2++;
                j2++;
            }
            else if (dp[i2 + 1, j2] >= dp[i2, j2 + 1])
            {
                removed.Add(la[i2]);
                i2++;
            }
            else
            {
                added.Add(lb[j2]);
                j2++;
            }
        }

        while (i2 < n)
        {
            removed.Add(la[i2++]);
        }

        while (j2 < m)
        {
            added.Add(lb[j2++]);
        }

        return (added, removed, unchanged);
    }

    // ===== Render a response/HTML as a page (XSS/HTML PoC preview) =====

    private static System.Text.RegularExpressions.Regex GetGrepRegex(string pattern) =>
        RegexCache.Get(pattern, System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    internal static (bool matched, List<string> hits, List<object> grepContext) GrepLines(
        string text, string pattern, bool regex, int ctx)
    {
        var lines = text.Replace("\r\n", "\n").Split('\n');
        Regex? re = regex ? GetGrepRegex(pattern) : null;
        bool IsMatch(int i) => regex
            ? re!.IsMatch(lines[i])
            : lines[i].Contains(pattern, StringComparison.OrdinalIgnoreCase);

        // 每行只评估一次匹配，避免命中行在第二段被重复跑正则（大响应体下省 O(hits) 次匹配）。
        var matched = new bool[lines.Length];
        for (int i = 0; i < lines.Length; i++)
        {
            matched[i] = IsMatch(i);
        }

        var hitLines = new HashSet<int>();
        for (int i = 0; i < lines.Length; i++)
        {
            if (matched[i])
            {
                int s = Math.Max(0, i - ctx);
                int e = Math.Min(lines.Length - 1, i + ctx);
                for (int j = s; j <= e; j++)
                {
                    hitLines.Add(j);
                }
            }
        }

        var hits = new List<string>();
        var gc = new List<object>();
        bool any = false;
        foreach (int j in hitLines.OrderBy(x => x))
        {
            bool isMatch = matched[j];
            if (isMatch)
            {
                any = true;
            }

            hits.Add(lines[j]);
            gc.Add(new { lineNo = j + 1, text = lines[j], isMatch });
        }

        return (any, hits, gc);
    }

    // ===== F7 智能限速（辅助：构造探测参数） =====

    internal static Dictionary<string, string> ToDict(System.Collections.Specialized.NameValueCollection headers)
    {
        var dict = new Dictionary<string, string>();
        if (headers != null)
        {
            foreach (string? key in headers.AllKeys)
            {
                if (key != null)
                {
                    dict[key] = headers[key] ?? "";
                }
            }
        }

        return dict;
    }

    // ===== N1 全局 token 经济开关 =====

    public object SetEconomy(JsonNode? args)
    {
        bool enabled = (new RpcArgs(args).NullableBool("enabled") ?? (false));
        Economy.Enabled = enabled;
        if (args?["maxBodyLen"] != null)
        {
            Economy.MaxBodyLen = Math.Clamp(new RpcArgs(args).Int("maxBodyLen"), 0, 1_000_000);
        }

        if (args?["stripBase64"] != null)
        {
            Economy.StripBase64 = new RpcArgs(args).Bool("stripBase64");
        }

        if (args?["maxHeadersLen"] != null)
        {
            Economy.MaxHeadersLen = Math.Clamp(new RpcArgs(args).Int("maxHeadersLen"), 1, 65_536);
        }

        if (args?["stripCookieValues"] != null)
        {
            Economy.StripCookieValues = new RpcArgs(args).Bool("stripCookieValues");
        }

        if (args?["defaultFields"] is JsonArray df)
        {
            var list = new List<string>();
            foreach (var f in df)
            {
                var s = f?.GetValue<string>();
                if (!string.IsNullOrEmpty(s))
                {
                    list.Add(s);
                }
            }

            if (list.Count > 0)
            {
                Economy.DefaultFields = list.ToArray();
            }
        }

        return new
        {
            ok = true,
            enabled = Economy.Enabled,
            effective = new { maxBodyLen = Economy.MaxBodyLen, stripBase64 = Economy.StripBase64, defaultFields = Economy.DefaultFields, maxHeadersLen = Economy.MaxHeadersLen, stripCookieValues = Economy.StripCookieValues },
            savedBytes = Economy.SavedBytes,
            savedSince = Economy.SavedSince == null ? null : Economy.SavedSince.Value.ToString("o"),
        };
    }

    public object GetEconomy() => new
    {
        ok = true,
        enabled = Economy.Enabled,
        effective = new { maxBodyLen = Economy.MaxBodyLen, stripBase64 = Economy.StripBase64, defaultFields = Economy.DefaultFields, maxHeadersLen = Economy.MaxHeadersLen, stripCookieValues = Economy.StripCookieValues },
        savedBytes = Economy.SavedBytes,
        savedSince = Economy.SavedSince == null ? null : Economy.SavedSince.Value.ToString("o"),
    };

    // ===== P0-2 响应体硬上限（进程保护，与 bodyMaxLen 回显截断两层独立） =====

    public object SetResponseLimit(JsonNode? args)
    {
        if (args?["maxResponseBytes"] != null)
        {
            long v = new RpcArgs(args).Long("maxResponseBytes");
            // 下限 64KB 防误设过小打断正常流；上限 512MB 防内存打爆
            Core.Replay.ReplayEngine.MaxResponseBytes = Math.Clamp(v, 64 * 1024, 512L * 1024 * 1024);
        }

        return new
        {
            ok = true,
            maxResponseBytes = Core.Replay.ReplayEngine.MaxResponseBytes,
            hint = "硬上限：超限停止读取并 truncated:true + hashScope:truncated；与 bodyMaxLen（回显截断）独立",
        };
    }

    public object GetResponseLimit() => new
    {
        ok = true,
        maxResponseBytes = Core.Replay.ReplayEngine.MaxResponseBytes,
    };

    // ===== O6 原生侦察摘要 =====

    /// <summary>includeStorage: one round trip that reports whether localStorage /
    /// sessionStorage hold anything. Returns null when the option is off, the tab is
    /// gone, or the eval fails.</summary>
    private async Task<object?> CollectStorageKeysAsync(bool includeStorage, CancellationToken ct)
    {
        object? storageKeys = null;
        if (includeStorage)
        {
            var tab = _currentTab();
            if (tab != null)
            {
                try
                {
                    const string js = "(function(){try{return JSON.stringify({local:Object.keys(localStorage),session:Object.keys(sessionStorage)});}catch(e){return JSON.stringify({local:[],session:[]});}})();";
                    string? raw = await EvalScriptAsync(tab, js, ct);
                    if (raw != null)
                    {
                        storageKeys = JsonNode.Parse(raw);
                    }
                }
                catch
                {
                    storageKeys = null;
                }
            }
        }

        return storageKeys;
    }

    /// <summary>includeRecentPackets: the most recent packets as a compact
    /// id/method/url/status list. Returns null when the option is off.</summary>
    private object? CollectRecentPackets(int recent)
    {
        object? recentPackets = null;
        if (recent > 0)
        {
            recentPackets = _packetStore.Snapshot(null, 200)
                .OrderByDescending(p => p.Id)
                .Take(recent)
                .Select(p => new { id = p.Id, method = p.Method, url = p.Url, status = p.StatusCode })
                .ToList();
        }

        return recentPackets;
    }

    /// <summary>includeForms: one round trip that reports "are there forms, and do they
    /// carry a token" without echoing any input value. Reports action, method,
    /// hasFormhash, hasCsrfToken and the input names. Returns null when the option is
    /// off, the tab is gone, or the eval fails.</summary>
    private async Task<JsonNode?> CollectFormsAsync(bool includeForms, CancellationToken ct)
    {
        JsonNode? forms = null;
        if (includeForms)
        {
            var tab = _currentTab();
            if (tab != null)
            {
                try
                {
                    const string js = "(function(){try{var out=[];var fs=document.querySelectorAll('form');" +
                        "for(var i=0;i<fs.length;i++){var f=fs[i];var names=[];var els=f.querySelectorAll('input[name],textarea[name],select[name]');" +
                        "for(var j=0;j<els.length;j++){names.push(els[j].getAttribute('name'));}" +
                        "var hf=false,hc=false;" +
                        "for(var k=0;k<names.length;k++){var n=names[k]||'';if(/formhash/i.test(n))hf=true;" +
                        "if(/(csrf|xsrf|_token|authenticity_token|requestverificationtoken|antiforgery)/i.test(n))hc=true;}" +
                        "out.push({action:f.getAttribute('action')||'',method:(f.method||'get').toLowerCase(),hasFormhash:hf,hasCsrfToken:hc,inputNames:names.slice(0,30)});}" +
                        "return JSON.stringify({forms:out});}catch(e){return JSON.stringify({forms:[]});}})();";
                    string? raw = await EvalScriptAsync(tab, js, ct);
                    if (raw != null)
                    {
                        forms = JsonNode.Parse(raw)?["forms"];
                    }
                }
                catch
                {
                    forms = null;
                }
            }
        }

        return forms;
    }

    /// <summary>Assemble the recon summary response. The forms key only appears when
    /// includeForms was set, so the two shapes stay key-for-key identical otherwise.</summary>
    private object BuildReconSummaryResponse(
        string state, bool onLoginPage, string currentUrl, int packetCount,
        List<string> cookieNames, object? storageKeys, object? recentPackets,
        bool includeForms, JsonNode? forms)
    {
        if (includeForms)
        {
            return new
            {
                ok = true,
                status = new { state, onLoginPage, currentUrl, packetCount },
                cookies = new { count = cookieNames.Count, names = cookieNames },
                session = cookieNames.Count > 0,
                tabs = ListTabs(),
                storageKeys,
                recentPackets,
                forms,
            };
        }

        return new
        {
            ok = true,
            status = new { state, onLoginPage, currentUrl, packetCount },
            cookies = new { count = cookieNames.Count, names = cookieNames },
            session = cookieNames.Count > 0,
            tabs = ListTabs(),
            storageKeys,
            recentPackets,
        };
    }

    public async Task<object> ReconSummary(JsonNode? args, CancellationToken ct)
    {
        bool includeStorage = (new RpcArgs(args).NullableBool("includeStorage") ?? (false));
        bool includeForms = (new RpcArgs(args).NullableBool("includeForms") ?? (false));
        int recent = Math.Max(0, (new RpcArgs(args).NullableInt("includeRecentPackets") ?? (0)));

        string state = _automation.State.ToString();
        bool onLoginPage = _loginGuard.IsOnLoginPage;
        string currentUrl = _loginGuard.CurrentUrl;
        int packetCount = _packetStore.Count;

        var cookies = await GetAllCookiesAsync(null, ct);
        var cookieNames = cookies
            .Select(c => c.Name)
            .Where(n => !string.IsNullOrEmpty(n))
            .ToList()!;

        object? storageKeys = await CollectStorageKeysAsync(includeStorage, ct).ConfigureAwait(false);
        object? recentPackets = CollectRecentPackets(recent);
        JsonNode? forms = await CollectFormsAsync(includeForms, ct).ConfigureAwait(false);

        return BuildReconSummaryResponse(state, onLoginPage, currentUrl, packetCount,
            cookieNames, storageKeys, recentPackets, includeForms, forms);
    }

    // ===== recon.fingerprint 技术栈指纹识别 =====

    /// <summary>recon.fingerprint：解析 host —— 缺省时取当前已捕获会话的主机，仍缺失则 PARAM_MISSING。</summary>
    private string ResolveReconHost(JsonNode? args)
    {
        string? host = new RpcArgs(args).Str("host");

        // host 缺省时取当前已捕获会话的主机
        if (string.IsNullOrWhiteSpace(host))
        {
            var cur = _loginGuard.CurrentUrl;
            if (!string.IsNullOrWhiteSpace(cur))
            {
                try
                {
                    host = new Uri(cur).Host;
                }
                catch
                {
                    host = null;
                }
            }
        }

        if (string.IsNullOrWhiteSpace(host))
        {
            throw new RpcException(
                "PARAM_MISSING",
                "缺少 host 或当前无已捕获会话",
                "传入 host 参数（如 \"127.0.0.1\"），或先 browser.navigate 到目标再调用",
                "recon.fingerprint",
                jsonRpcCode: -32602);
        }

        return NormalizeHost(host!);
    }

    /// <summary>前置条件：该主机必须已有捕获数据（包或 source.tree），否则 PRECONDITION。</summary>
    private void AssertReconDataCaptured(string host, IReadOnlyList<PacketModel> packets)
    {
        bool hasPacket = packets.Any(p => string.Equals(p.Host, host, StringComparison.OrdinalIgnoreCase));
        bool hasSource = _sources.GetRoots().Any(r =>
            string.Equals(r.Path, host, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(r.Name, host, StringComparison.OrdinalIgnoreCase));
        if (!hasPacket && !hasSource)
        {
            throw new RpcException(
                "PRECONDITION",
                "请先 navigate 目标并完成一次捕获",
                " browser.navigate 访问目标，待其产生请求（source.tree 非空）后再调 recon.fingerprint",
                "recon.fingerprint",
                jsonRpcCode: -32602);
        }
    }

    /// <summary>响应头（按 host 过滤，合并同名头）+ 请求 URL 列表。</summary>
    private static void CollectReconHeaders(string host, IReadOnlyList<PacketModel> packets, FingerRules.Input input)
    {
        foreach (var p in packets)
        {
            if (!string.Equals(p.Host, host, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (string? k in p.ResponseHeaders.AllKeys)
            {
                if (k == null)
                {
                    continue;
                }

                var v = p.ResponseHeaders[k] ?? "";
                if (!input.ResponseHeaders.TryGetValue(k, out var list))
                {
                    list = new List<string>();
                    input.ResponseHeaders[k] = list;
                }

                if (!list.Contains(v))
                {
                    list.Add(v);
                }
            }

            input.RequestUrls.Add(p.Url);
        }
    }

    /// <summary>Cookie（按 host 域匹配；空则退化为全部按域名包含匹配），只收进非空的 Cookie 名。</summary>
    private async Task CollectReconCookiesAsync(string host, FingerRules.Input input, CancellationToken ct)
    {
        var cookies = await GetAllCookiesAsync(host, ct);
        if (cookies.Count == 0)
        {
            var all = await GetAllCookiesAsync(null, ct);
            // O41：双向 Contains 等价合一——按长度拆分（d 较长或等长只查 d⊇host，d 较短只查 host⊇d）：
            // 与旧版 d.Contains(host)||host.Contains(d) 逐对真值等价，比较次数减半；d 为空串仍恒真。
            cookies = all.Where(c =>
            {
                var d = c.Domain ?? "";
                return d.Length >= host.Length
                    ? d.Contains(host, StringComparison.OrdinalIgnoreCase)
                    : host.Contains(d, StringComparison.OrdinalIgnoreCase);
            }).ToList();
        }

        foreach (var c in cookies)
        {
            if (!string.IsNullOrEmpty(c.Name))
            {
                input.CookieNames.Add(c.Name);
            }
        }
    }

    /// <summary>源码（HTML/JS/CSS 内容 + JS 文件名），按 host 目录收集，限长避免超量正则。</summary>
    private void CollectReconSources(string host, FingerRules.Input input)
    {
        var root = _sources.GetRoots().FirstOrDefault(r =>
            string.Equals(r.Path, host, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(r.Name, host, StringComparison.OrdinalIgnoreCase));
        if (root == null)
        {
            return;
        }

        int budget = 2_000_000;
        SourceService.CollectSource(root, input, ref budget);
    }

    /// <summary>所有命中类目的证据条目数（evidenceCount 字段）。</summary>
    private static int CountFingerprintEvidence(FingerRules.Result result)
    {
        return result.Server.Count + result.Component.Count + result.Technology.Count +
               result.Framework.Count + result.Security.Count + result.Os.Count +
               result.Panel.Count + result.Cdn.Count + result.Builder.Count +
               result.Analytics.Count + result.Cms.Count + result.JsLibs.Count +
               result.VersionHints.Count + result.Waf.Count;
    }

    /// <summary>
    /// 基于已捕获数据（响应体/ cookie / source.tree / 请求 URL）做技术栈指纹识别
    /// 不主动发任何新请求（deepScan 仅决定是否更彻底扫描已捕获的 JS 内容，默认 false）。
    /// 规则引擎读 FingerRules（移除 SnowEyes + CMS/JS/WAF 扩展）。
    /// </summary>
    public async Task<object> ReconFingerprintAsync(JsonNode? args, CancellationToken ct)
    {
        if (!_automation.WaitForPermission(ct))
        {
            throw RpcException.State("Agent 已被终止", "agent 已终止，需重新启动后再调用");
        }

        string host = ResolveReconHost(args);
        bool deepScan = (new RpcArgs(args).NullableBool("deepScan") ?? (false));

        var packets = _packetStore.Snapshot(null, int.MaxValue);
        AssertReconDataCaptured(host, packets);

        var input = new FingerRules.Input();
        CollectReconHeaders(host, packets, input);
        await CollectReconCookiesAsync(host, input, ct);
        CollectReconSources(host, input);

        var result = FingerRules.Run(input);
        int evidence = CountFingerprintEvidence(result);

        return new
        {
            server = result.Server,
            component = result.Component,
            technology = result.Technology,
            framework = result.Framework,
            security = result.Security,
            os = result.Os,
            panel = result.Panel,
            cdn = result.Cdn,
            builder = result.Builder,
            analytics = result.Analytics,
            cms = result.Cms,
            jsLibs = result.JsLibs,
            versionHints = result.VersionHints,
            waf = result.Waf,
            evidenceCount = evidence,
            savedBytes = 0,
            deepScan,
        };
    }

    private static string NormalizeHost(string host)
    {
        host = host.Trim();
        if (host.Contains("://", StringComparison.OrdinalIgnoreCase))
        {
            try
            {
                return new Uri(host).Host;
            }
            catch
            {
                // fall through
            }
        }

        // 去掉端口
        int colon = host.IndexOf(':');
        if (colon > 0 && (colon + 1 >= host.Length || char.IsDigit(host[colon + 1])))
        {
            host = host.Substring(0, colon);
        }

        return host;
    }

}
