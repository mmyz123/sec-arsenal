using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using SecBrowser.Core.Packets;

namespace SecBrowser.Core.Agent;

/// <summary>
/// 全局抓包过滤（服务端）：命中后 packetList 只返回匹配包；不影响抓包入册本身。
/// 进程内静态状态，随 agent 生命周期。
/// </summary>
internal static class CaptureFilterState
{
    private static readonly object Gate = new();
    private static bool _enabled;
    private static string _host = "";
    private static string _mime = "";
    private static int _minStatus;
    private static int _maxStatus = 999;

    public static void Set(string? host, string? mime, int? minStatus, int? maxStatus)
    {
        lock (Gate)
        {
            _enabled = true;
            _host = host ?? "";
            _mime = mime ?? "";
            _minStatus = minStatus ?? 0;
            _maxStatus = maxStatus ?? 999;
        }
    }

    public static void Clear()
    {
        lock (Gate)
        {
            _enabled = false;
            _host = "";
            _mime = "";
            _minStatus = 0;
            _maxStatus = 999;
        }
    }

    public static object Status()
    {
        lock (Gate)
        {
            return new { ok = true, enabled = _enabled, host = _host, mime = _mime, minStatus = _minStatus, maxStatus = _maxStatus };
        }
    }

    public static List<PacketModel> Apply(List<PacketModel> packets)
    {
        lock (Gate)
        {
            if (!_enabled)
            {
                return packets;
            }

            return packets.Where(p =>
                (_host.Length == 0 || (p.Host ?? "").Contains(_host, StringComparison.OrdinalIgnoreCase))
                && (_mime.Length == 0 || (p.MimeType ?? "").Contains(_mime, StringComparison.OrdinalIgnoreCase))
                && p.StatusCode >= _minStatus && p.StatusCode <= _maxStatus).ToList();
        }
    }
}

internal sealed class CaptureFilterService
{
    public object Set(JsonNode? args)
    {
        var a = new RpcArgs(args);
        int? min = a.NullableInt("minStatus");
        int? max = a.NullableInt("maxStatus");
        if (min < 0 || min > 999 || max < 0 || max > 999)
        {
            throw RpcException.Invalid("minStatus/maxStatus 必须在 0..999", "minStatus");
        }

        CaptureFilterState.Set(a.Str("host"), a.Str("mime"), min, max);
        return new { ok = true, filter = CaptureFilterState.Status() };
    }

    public object Clear(JsonNode? args)
    {
        CaptureFilterState.Clear();
        return new { ok = true };
    }

    public object Status(JsonNode? args) => CaptureFilterState.Status();
}
