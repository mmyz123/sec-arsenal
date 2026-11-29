using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;

namespace SecBrowser.Core.Agent;

/// <summary>
/// scan.sequencer：对令牌样本做随机性启发式分析。熵为字符级 Shannon 估计，
/// verdict 只是排序线索，不等同于密码学强度证明。
/// </summary>
internal sealed class SequencerService
{
    private readonly AgentContext Owner;
    internal SequencerService(AgentActions owner) => Owner = new AgentContext(owner);

    public object Analyze(JsonNode? args)
    {
        var a = new RpcArgs(args);
        var tokens = a.Strings("tokens").ToList();
        string? header = a.Str("header");
        long afterId = a.NullableLong("afterId") ?? 0;
        string? sessionId = a.Str("sessionId");

        if (tokens.Count == 0)
        {
            tokens = CollectFromPackets(header, afterId, sessionId);
        }

        int minSamples = a.Int("minSamples", 10);
        if (minSamples < 2 || minSamples > 1000)
        {
            throw RpcException.Invalid("minSamples 必须在 2..1000", "minSamples");
        }

        if (tokens.Count == 0)
        {
            throw RpcException.State("没有可供分析的令牌", "传 tokens 数组，或先抓包让响应带 Set-Cookie");
        }

        var stats = Compute(tokens);
        var warnings = new List<string>();
        if (tokens.Count < minSamples)
        {
            warnings.Add($"样本仅 {tokens.Count} 个，低于 minSamples={minSamples}，结论不可靠");
        }

        string verdict = "strong";
        if (stats.UniqueRatio < 0.9 || stats.EntropyPerChar < 2.0 || stats.AdjacentDuplicates > tokens.Count * 0.1)
        {
            verdict = "weak";
            warnings.Add("重复率过高或字符熵过低，疑似可预测令牌");
        }
        else if (stats.EntropyPerChar < 3.5)
        {
            verdict = "moderate";
            warnings.Add("字符熵中等，建议扩大样本量后再判读");
        }

        return new
        {
            ok = true,
            count = tokens.Count,
            unique = stats.Unique,
            uniqueRatio = Math.Round(stats.UniqueRatio, 4),
            duplicateRate = Math.Round(1 - stats.UniqueRatio, 4),
            adjacentDuplicates = stats.AdjacentDuplicates,
            avgLength = Math.Round(stats.AvgLength, 2),
            minLength = stats.MinLength,
            maxLength = stats.MaxLength,
            entropyBitsPerChar = Math.Round(stats.EntropyPerChar, 4),
            estimatedEntropyBits = Math.Round(stats.EntropyPerChar * stats.AvgLength, 2),
            digitRatio = Math.Round(stats.DigitRatio, 4),
            letterRatio = Math.Round(stats.LetterRatio, 4),
            verdict,
            warnings = warnings.ToArray(),
            hint = "启发式统计，不等于密码学强度证明；仅用于授权测试",
        };
    }

    private List<string> CollectFromPackets(string? header, long afterId, string? sessionId)
    {
        var values = new List<string>();
        string wanted = header ?? "Set-Cookie";
        foreach (var p in Owner._packetStore.Snapshot()
            .Where(p => p.Id > afterId && (sessionId == null || p.Session == sessionId)))
        {
            var vals = p.ResponseHeaders?.GetValues(wanted);
            if (vals == null)
            {
                continue;
            }

            foreach (string? v in vals)
            {
                if (string.IsNullOrEmpty(v))
                {
                    continue;
                }

                string token = v.Split(';')[0].Split('=').Last().Trim();
                if (token.Length > 0)
                {
                    values.Add(token);
                }
            }
        }

        return values;
    }

    private sealed record Stats(int Unique, double UniqueRatio, int AdjacentDuplicates,
        double AvgLength, int MinLength, int MaxLength, double EntropyPerChar,
        double DigitRatio, double LetterRatio);

    private static Stats Compute(List<string> tokens)
    {
        var counts = tokens.GroupBy(t => t, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.Count());
        int adjacent = 0;
        for (int i = 1; i < tokens.Count; i++)
        {
            if (tokens[i] == tokens[i - 1])
            {
                adjacent++;
            }
        }

        var freq = new Dictionary<char, int>();
        long totalChars = 0;
        long digits = 0;
        long letters = 0;
        foreach (string t in tokens)
        {
            foreach (char c in t)
            {
                freq[c] = freq.TryGetValue(c, out int n) ? n + 1 : 1;
                totalChars++;
                if (char.IsDigit(c)) digits++;
                if (char.IsLetter(c)) letters++;
            }
        }

        double entropy = 0;
        if (totalChars > 0)
        {
            foreach (int n in freq.Values)
            {
                double p = (double)n / totalChars;
                entropy -= p * Math.Log2(p);
            }
        }

        int minLen = tokens.Min(t => t.Length);
        int maxLen = tokens.Max(t => t.Length);
        return new Stats(
            counts.Count,
            (double)counts.Count / tokens.Count,
            adjacent,
            tokens.Average(t => t.Length),
            minLen,
            maxLen,
            entropy,
            totalChars == 0 ? 0 : (double)digits / totalChars,
            totalChars == 0 ? 0 : (double)letters / totalChars);
    }
}
