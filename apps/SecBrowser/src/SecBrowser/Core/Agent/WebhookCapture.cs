using System.Collections.Concurrent;
using System.Net;
using System.Text;
using SecBrowser.Core.Logging;

using static SecBrowser.Core.Constants;

namespace SecBrowser.Core.Agent;

/// <summary>
/// Minimal local HTTP receiver so the Agent can simulate / capture async callbacks
/// (webhooks, OAuth redirects, SSRF/blind-XSS out-of-band probes that call back to
/// the tester's machine). Started on demand via `webhook.start`; the returned URL is
/// handed to the target as the callback endpoint.
/// </summary>
public sealed class WebhookCapture
{
    private static readonly Lazy<WebhookCapture> _instance = new(() => new WebhookCapture());
    public static WebhookCapture Instance => _instance.Value;

    private readonly object _gate = new();
    private readonly List<WebhookEntry> _entries = new();

    /// <summary>O53(2026-10-16): 快照上限——盲打/SSRF OOB 探测与循环回调原为无界 List，
    /// 可无限撑大；超界丢最早记录（内存安全优先），List() 返回即有界。</summary>
    private const int MaxEntries = 1000;
    private HttpListener? _listener;
    private Thread? _thread;
    private bool _running;
    private int _port;
    private string _url = "";

    public object Start(int port)
    {
        lock (_gate)
        {
            if (_listener != null && _listener.IsListening)
            {
                return new { ok = true, url = _url, port = _port, alreadyRunning = true };
            }

            _port = port;
            _url = $"http://{LocalHost}:{port}/";
            try
            {
                var l = new HttpListener();
                l.Prefixes.Add(_url);
                l.Start();
                _listener = l;
                _running = true;
                _thread = new Thread(Loop) { IsBackground = true, Name = "WebhookCapture" };
                _thread.Start();
                return new { ok = true, url = _url, port, alreadyRunning = false };
            }
            catch (Exception ex)
            {
                _listener = null;
                return new { ok = false, error = ex.Message, hint = "若提示权限不足，请管理员运行或执行：netsh http add urlacl url=" + _url + " user=Everyone" };
            }
        }
    }

    public object Stop()
    {
        lock (_gate)
        {
            _running = false;
            try { _listener?.Stop(); } catch (Exception ex) { LogService.Warn($"[webhook] 停止监听失败: {ex.Message}"); }
            try { _listener?.Close(); } catch (Exception ex) { LogService.Warn($"[webhook] 关闭监听失败: {ex.Message}"); }
            _listener = null;
            return new { ok = true };
        }
    }

    public object List()
    {
        lock (_gate)
        {
            return new { ok = true, url = _url, count = _entries.Count, callbacks = _entries.ToArray() };
        }
    }

    public object Clear()
    {
        lock (_gate)
        {
            _entries.Clear();
            return new { ok = true, count = 0 };
        }
    }

    private void Loop()
    {
        while (_running)
        {
            HttpListenerContext? ctx = null;
            try
            {
                ctx = _listener?.GetContext();
            }
            catch
            {
                if (!_running)
                {
                    break;
                }

                continue;
            }

            if (ctx == null)
            {
                break;
            }

            var c = ctx;
            BackgroundWork.Run("webhook-handle", () =>
            {
                Handle(c);
                return Task.CompletedTask;
            });
        }
    }

    private void Handle(HttpListenerContext ctx)
    {
        try
        {
            var req = ctx.Request;
            string body = "";
            if (req.InputStream != null)
            {
                using var r = new StreamReader(req.InputStream, Encoding.UTF8, true);
                body = r.ReadToEnd();
            }

            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string key in req.Headers.Keys)
            {
                headers[key] = req.Headers[key] ?? "";
            }

            var entry = new WebhookEntry
            {
                id = Interlocked.Increment(ref _seq),
                timestamp = DateTime.Now.ToString("o"),
                method = req.HttpMethod,
                path = req.Url?.AbsolutePath ?? "",
                query = req.Url?.Query ?? "",
                remoteIp = req.RemoteEndPoint?.Address?.ToString() ?? "",
                headers = headers,
                body = body,
            };

            lock (_gate)
            {
                _entries.Add(entry);
                while (_entries.Count > MaxEntries)
                {
                    _entries.RemoveAt(0);
                }
            }

            var resp = ctx.Response;
            resp.StatusCode = HttpOk;
            var buf = Encoding.UTF8.GetBytes("ok");
            resp.OutputStream.Write(buf, 0, buf.Length);
            resp.OutputStream.Close();
        }
        catch
        {
            try { ctx.Response.StatusCode = HttpServerError; ctx.Response.Close(); } catch (Exception ex) { LogService.Warn($"[webhook] 响应错误状态时失败: {ex.Message}"); }
        }
    }

    private int _seq;

    private sealed class WebhookEntry
    {
        public int id { get; set; }
        public string timestamp { get; set; } = "";
        public string method { get; set; } = "";
        public string path { get; set; } = "";
        public string query { get; set; } = "";
        public string remoteIp { get; set; } = "";
        public Dictionary<string, string> headers { get; set; } = new();
        public string body { get; set; } = "";
    }
}
