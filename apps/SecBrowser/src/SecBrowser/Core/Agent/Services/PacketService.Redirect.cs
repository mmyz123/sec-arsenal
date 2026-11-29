using System;
using System.Collections.Generic;
using SecBrowser.Core.Packets;

namespace SecBrowser.Core.Agent;

internal sealed partial class PacketService
{
    private static Dictionary<(string Type, string Url), List<PacketModel>> BuildRedirectHopsByTarget(
        IReadOnlyList<PacketModel> all,
        Dictionary<string, List<long>> nonHopIdsByType)
    {
        var hopsByTarget = new Dictionary<(string Type, string Url), List<PacketModel>>(new TypeUrlKeyComparer());
        foreach (var n in all)
        {
            string type = n.ResourceType ?? "";
            if (n.IsRedirectHop)
            {
                string target = ResolveLocationUrl(n);
                if (target.Length == 0)
                {
                    continue;
                }

                var key = (type, target);
                if (!hopsByTarget.TryGetValue(key, out var list))
                {
                    list = new List<PacketModel>();
                    hopsByTarget[key] = list;
                }

                list.Add(n);
            }
            else
            {
                if (!nonHopIdsByType.TryGetValue(type, out var ids))
                {
                    ids = new List<long>();
                    nonHopIdsByType[type] = ids;
                }

                ids.Add(n.Id);
            }
        }

        return hopsByTarget;
    }

    private static List<PacketModel> WalkRedirectHops(
        PacketModel start,
        Dictionary<(string Type, string Url), List<PacketModel>> hopsByTarget,
        Dictionary<string, List<long>> nonHopIdsByType)
    {
        var hops = new List<PacketModel>();
        var cursor = start;
        while (true)
        {
            string type = cursor.ResourceType ?? "";
            if (!hopsByTarget.TryGetValue((type, cursor.Url), out var candidates))
            {
                break;
            }

            PacketModel? prev = null;
            for (int i = candidates.Count - 1; i >= 0; i--)
            {
                var h = candidates[i];
                if (h.Id >= cursor.Id)
                {
                    continue;
                }

                if (HasNonHopBetween(nonHopIdsByType, type, h.Id, cursor.Id))
                {
                    continue;
                }

                prev = h;
                break;
            }

            if (prev == null)
            {
                break;
            }

            hops.Add(prev);
            cursor = prev;
        }

        hops.Reverse();
        return hops;
    }
}

