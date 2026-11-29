using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace SecBrowser.Core.Agent;

/// <summary>
/// 技术栈指纹规则引擎（recon.fingerprint）。
/// 基线移植自 SnowEyes 的 FINGERPRINT_CONFIG / SCANNER_CONFIG.FINGER，并补齐
/// SnowEyes 缺失的 CMS / JS 库版本 / WAF 三类（§4）。规则与代码分离，便于增删。
/// 仅消费已捕获数据（响应头 / cookie / source.tree / 请求 URL），不主动发新请求。
/// </summary>
internal static class FingerRules
{
    public sealed record Entry(
        [property: JsonPropertyName("type")] string Type,
        [property: JsonPropertyName("name")] string Name,
        [property: JsonPropertyName("version")] string? Version = null,
        [property: JsonPropertyName("evidence")] string? Evidence = null,
        [property: JsonPropertyName("description")] string? Description = null,
        [property: JsonPropertyName("confidence")] string? Confidence = null);

    public sealed record HeaderRule(string Header, string Pattern, string Type, string Name,
        int VersionGroup = 0, string? ExtType = null, string? ExtName = null, string? Description = null);

    public sealed record CookieRule(string Pattern, string Type, string Name);

    public sealed record AnalyticsRule(string Pattern, string Name, string? Version = null, string? Description = null);

    public sealed record PageRule(string Pattern, string Type, string Name,
        string? Description = null, string? ExtType = null, string? ExtName = null);

    public sealed record CmsRule(string Pattern, string Name, string? VersionPattern = null, string? Evidence = null);

    public sealed record JsLibRule(string FilePattern, string? ContentPattern, string Name, int VersionGroup = 1);

    public sealed record WafRule(string Pattern, string Name, string? Evidence = null);

    public sealed class Input
    {
        public Dictionary<string, List<string>> ResponseHeaders { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<string> CookieNames { get; } = new();
        public List<string> RequestUrls { get; } = new();
        public string SourceText { get; set; } = "";
        public List<string> JsFileNames { get; } = new();
    }

    public sealed class Result
    {
        public List<Entry> Server { get; } = new();
        public List<Entry> Component { get; } = new();
        public List<Entry> Technology { get; } = new();
        public List<Entry> Framework { get; } = new();
        public List<Entry> Security { get; } = new();
        public List<Entry> Os { get; } = new();
        public List<Entry> Panel { get; } = new();
        public List<Entry> Cdn { get; } = new();
        public List<Entry> Builder { get; } = new();
        public List<Entry> Analytics { get; } = new();
        public List<Entry> Cms { get; } = new();
        public List<Entry> JsLibs { get; } = new();
        public List<Entry> VersionHints { get; } = new();
        public List<Entry> Waf { get; } = new();
    }

    private static readonly RegexOptions Opt = RegexOptions.IgnoreCase | RegexOptions.Compiled;

    // ===== 3.1 HEADERS（移植 SnowEyes FINGERPRINT_CONFIG.HEADERS，41 条，去重 cookie 类）=====
    private static readonly HeaderRule[] HeaderRules =
    {
        new("server", @"apache\/?([\d.]+)?", "server", "Apache", 1),
        new("server", @"apache-(coyote)\/?([\d.]+)?", "server", "Apache Tomcat", 2, "technology", "Java"),
        new("server", @"nginx\/?([\d.]+)?", "server", "Nginx", 1),
        new("server", @"microsoft-iis\/?([\d.]+)?", "server", "IIS", 1, "os", "Windows"),
        new("server", @"jetty\s?\/?\(?([0-9a-zA-Z.-]*)\)?", "server", "Jetty", 1, "technology", "Java"),
        new("server", @"resin\/?([\d.]+)?", "server", "Resin", 1),
        new("server", @"cloudflare\/?([\d.]+)?", "server", "Cloudflare", 1),
        new("server", @"varnish\/?([\d.]+)?", "server", "Varnish", 1),
        new("server", @"openresty\/?([\d.]+)?", "server", "OpenResty", 1, "server", "Nginx"),
        new("server", @"tengine\/?([\d.]+)?", "server", "Tengine", 1),
        new("server", @"bws\/?([\d.]+)?", "server", "BWS", 1),
        new("server", @"zeus\/?([\d.]+)?", "server", "Zeus", 1),
        new("server", @"waf|server\/?([\d.]+)?", "server", "Server", 1),
        new("server", @"openssl\s?\/?\(?([0-9a-zA-Z.-]*)\)?", "component", "OpenSSL", 1),
        new("server", @"mod_wsgi+\s?\/?\(?([0-9a-zA-Z.-]*)\)?", "component", "Mod_wsgi", 1),
        new("server", @"mod_fcgid+\s?\/?\(?([0-9a-zA-Z.-]*)\)?", "component", "Mod_fcgid", 1),
        new("server", @"mod_log_rotate+\s?\/?\(?([0-9a-zA-Z.-]*)\)?", "component", "Mod_log_rotate", 1),
        new("server", @"win64|win32|win10|win7|win8|win11", "os", "Windows"),
        new("server", @"ubuntu", "os", "Ubuntu"),
        new("server", @"unix", "os", "Unix"),
        new("x-application-context", @"([a-zA-Z0-9.\-]+):([a-zA-Z0-9\-]+):(\d+)", "framework", "Spring", 0, "technology", "Java"),
        new("server", @"jfinal\s?\/?([\d.]+)?", "framework", "JFinal", 1, "technology", "Java"),
        new("x-aspnet-version", @"[0-9.]+", "framework", "ASP.NET", 1),
        new("x-powered-by", @"asp\.net", "framework", "ASP.NET"),
        new("x-aspnetmvc-version", @"[0-9.]+", "framework", "ASP.NET MVC", 1),
        new("x-powered-by", @"express", "framework", "Express", 0, "technology", "Node.js"),
        new("x-powered-by", @"php\/?([\d.]+)?", "technology", "PHP", 1),
        new("x-powered-by", @"java", "technology", "Java"),
        new("server", @"python\/?([\d.]+)?", "technology", "Python", 1),
        new("x-powered-by", @"^waf\/?([\d.]+)?$", "security", "安全狗", 1),
        new("x-powered-by", @"janusec", "security", "Janusec"),
        new("x-safe-firewall", @"([a-zA-Z0-9\-\.]+)\s([0-9.]+)\s([A-Za-z0-9]+)$", "security", "360", 2),
        new("strict-transport-security", @"max-age=(\d+)", "security", "HSTS", 1),
        new("x-powered-by", @"plesk", "panel", "Plesk"),
    };

    // ===== 3.1 COOKIES（SnowEyes COOKIES，3 条；cookie 名匹配）=====
    private static readonly CookieRule[] CookieRules =
    {
        new(@"PHPSESSID", "technology", "PHP"),
        new(@"ASP\.NET_SessionId|ASPSESSIONID", "framework", "ASP.NET"),
        new(@"JSESSIONID|jeesite", "technology", "Java"),
    };

    // ===== 3.3 ANALYTICS（SnowEyes ANALYTICS，3 条；按已捕获请求 URL 匹配）=====
    private static readonly AnalyticsRule[] AnalyticsRules =
    {
        new(@"hm\.baidu\.com", "百度统计", "Baidu Analytics", "通过网络请求识别到百度统计服务"),
        new(@"analytics\.yahoo\.com", "雅虎统计", "Yahoo Analytics", "通过网络请求识别到雅虎统计服务"),
        new(@"google-analytics\.com|gtag/js", "谷歌统计", "Google Analytics", "通过网络请求识别到谷歌统计服务"),
    };

    // ===== 3.2 PAGE SIGNATURES（SnowEyes SCANNER_CONFIG.FINGER.PATTERNS）=====
    private static readonly PageRule[] PageRules =
    {
        new(@"webpackJsonp|__webpack_require__|webpack-dev-server", "builder", "Webpack", "构建工具，用于前端资源打包"),
        new(@"(?:chunk|main|app|vendor|common)s?(?:[-.][a-f0-9]{8,20})+\.(?:css|js)", "builder", "Webpack", "构建工具，用于前端资源打包"),
        new(@"visual\sstudio", "builder", "Visual Studio", "开发工具，用于网页开发"),
        new(@"cdnjs\.cloudflare\.com", "cdn", "Cloudflare CDN", "服务，用于网页加速"),
        new(@"cdn\.jsdelivr\.net", "cdn", "jsDelivr CDN", "服务，用于网页加速"),
        new(@"csrfmiddlewaretoken", "framework", "Django", "框架", "technology", "Python"),
        new(@"<link[^>]+href=[""']https?://fonts\.googleapis\.com[^""']*[""']|fonts\.gstatic\.com", "cdn", "Google Font API", "通过 <link> 引用 Google Fonts"),
    };

    // ===== 4.1 CMS（SnowEyes 缺失；扩展）=====
    private static readonly CmsRule[] CmsRules =
    {
        new(@"<meta[^>]+name=[""']generator[""'][^>]*wordpress\s+([\d.]+)", "WordPress", @"wordpress\s+([\d.]+)", "Meta generator: WordPress"),
        new(@"(?:wp-content|wp-includes|wp-login\.php|wp-json|/wp-admin)", "WordPress", null, "路径特征: /wp-content/ /wp-includes/ wp-login.php"),
        new(@"<meta[^>]+name=[""']generator[""'][^>]*drupal\s+([\d.]+)", "Drupal", @"drupal\s+([\d.]+)", "Meta generator: Drupal"),
        new(@"(?:drupal\.settings|sites/default/|X-Generator:\s*Drupal)", "Drupal", null, "drupal.settings / sites/default"),
        new(@"<meta[^>]+name=[""']generator[""'][^>]*joomla\s+([\d.]+)", "Joomla", @"joomla[cms]*\s*([\d.]+)", "Meta generator: Joomla"),
        new(@"(?:/components/|/templates/|mj_|Joomla\!)", "Joomla", null, "路径特征: /components/ /templates/"),
        new(@"phpmyadmin", "phpMyAdmin", null, "phpMyAdmin 管理界面"),
        new(@"discuz", "Discuz!", null, "Discuz! 论坛"),
        new(@"(用友|ufida|通达\s*oa|td\s*oa|tongda)", "国内OA/ERP", null, "用友/通达 OA 等国内常见靶标"),
        new(@"dedecms|织梦", "DedeCMS", null, "DedeCMS 织梦"),
        new(@"thinkphp", "ThinkPHP", null, "ThinkPHP 框架"),
        new(@"<meta[^>]+name=[""']generator[""'][^>]*typo3\s+([\d.]+)", "TYPO3", @"typo3\s+([\d.]+)", "Meta generator: TYPO3"),
        new(@"(?:typo3|tpid|/typo3/)", "TYPO3", null, "路径特征: /typo3/"),
        new(@"(?:phpbb|/phpbb/)", "phpBB", null, "phpBB 论坛"),
        new(@"(?:magento|/magento/|x-magento)", "Magento", null, "Magento 电商"),
        new(@"(?:vbulletin|/vb/|/forum/)", "vBulletin", null, "vBulletin 论坛"),
        new(@"(?:xenforo|/xf/|xf_csrf)", "XenForo", null, "XenForo 论坛"),
        new(@"(?:dotnetnuke|dnn|/desktopmodules/)", "DotNetNuke", null, "DNN / DotNetNuke"),
        new(@"(?:sitecore|/sitecore/)", "Sitecore", null, "Sitecore (.NET CMS)"),
        new(@"(?:umbraco|/umbraco/)", "Umbraco", null, "Umbraco (.NET CMS)"),
        new(@"(?:shopify|/cdn\.shopify\.com/)", "Shopify", null, "Shopify 电商 SAAS"),
        new(@"(?:jekyll|/jekyll/|github\.io)", "Jekyll/GitHub Pages", null, "静态站点生成器"),
    };

    // ===== 4.2 JS 库版本（SnowEyes 缺失；利用 source.tree 文件名 + 内容）=====
    // FilePattern：词边界 + 容忍 min/umd/字母版本（d3.v7 / chart.umd / bootstrap-5.3.0.min）
    private static readonly JsLibRule[] JsLibRules =
    {
        new(@"\bjquery(?:[.\-]([\d.]+))?(?:\.min)?\.js", @"jQuery(?:\.fn\.jquery|\.version)\s*=\s*[""']([\d.]+)""", "jQuery", 1),
        new(@"\bvue(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"Vue\.version\s*=\s*[""']([\d.]+)""", "Vue", 1),
        new(@"\breact(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"React\.version\s*=\s*[""']([\d.]+)""", "React", 1),
        new(@"\bangular(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"angular\.version\s*=\s*[""']([\d.]+)""", "Angular", 1),
        new(@"\bbootstrap(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"Bootstrap\.version\s*=\s*[""']([\d.]+)""|v?([\d.]+)\s*\(?Bootstrap|bootstrap\s+v?([\d.]+)", "Bootstrap", 1),
        new(@"\baxios(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"axios", "Axios", 0),
        new(@"\blodash(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"lodash", "Lodash", 0),
        new(@"\bmoment(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"moment", "Moment.js", 0),
        new(@"\becharts(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"echarts", "ECharts", 0),
        new(@"\bd3(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"d3\.(?:version|select|scale)\b", "D3.js", 0),
        new(@"\bchart(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"Chart\.version\s*=\s*[""']([\d.]+)""", "Chart.js", 0),
        new(@"\bthree(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"THREE\.(?:REVISION|WebGLRenderer|Scene)", "Three.js", 0),
        new(@"\bsocket\.io(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"io\(|socket\.io|SocketIo", "Socket.IO", 0),
        new(@"\bprototype(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"Prototype\s*=|var Prototype", "Prototype", 0),
        new(@"\bdojo(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"dojo\.(?:require|byId|version)", "Dojo", 0),
        new(@"\bmootools(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"MooTools|Class\.create", "MooTools", 0),
        new(@"\bext(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"Ext\.(?:version|onReady|define)", "ExtJS", 0),
        new(@"\brequire(?:js)?(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"require\.config|define\.amd", "RequireJS", 0),
        new(@"\bbackbone(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"Backbone\.(?:version|Model|View)", "Backbone.js", 0),
        new(@"\bember(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"Ember\.(?:VERSION|Application)", "Ember.js", 0),
        new(@"\bknockout(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"ko\.(?:observable|applyBindings)|Knockout", "Knockout.js", 0),
        new(@"\brxjs?(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"rxjs|Rx\.(?:Observable|from)", "RxJS", 0),
        new(@"\bgsap(?:[.\-]([\d.]+))?(?:[.\-][a-z0-9._]+)*\.js", @"gsap|GreenSock", "GSAP", 0),
        new(@"\bsweetalert2?\.js", @"sweetalert|Swal\.", "SweetAlert", 0),
        new(@"\bfont-?awesome(?:[.\-](\d+\.\d+\.\d+))?(?:[.\-][a-z0-9._]+)*\.css", @"font\s*awesome\s+(\d+\.\d+\.\d+)", "Font Awesome", 1),
        new(@"\bjquery-ui(?:[.\-](\d+\.\d+\.\d+))?(?:[.\-][a-z0-9._]+)*\.(?:js|css)", @"ui\.version\s*=\s*[""']([\d.]+)""", "jQuery UI", 1),
        new(@"\bjquery\.sparkline(?:[.\-](\d+\.\d+\.\d+))?(?:[.\-][a-z0-9._]+)*\.js", @"\$\.sparkline|jquery\.fn\.sparkline", "jQuery Sparklines", 1),
    };

    // ===== 4.3 WAF（SnowEyes 漏了主流 WAF；扩展）=====
    private static readonly WafRule[] WafRules =
    {
        new(@"cloudflare|__cf_bm|cf-ray", "Cloudflare", "cf-ray / __cf_bm cookie"),
        new(@"akamaized\.net|x-akamai|akamai", "Akamai", "akamaized.net / x-akamai"),
        new(@"x-amzn-requestid|awswaf|aws-waf", "AWS WAF", "x-amzn-requestid / AWS WAF"),
        new(@"(?:alisllb|aliyun|阿里云|云盾|yundun)", "阿里云盾", "阿里云 WAF / 云盾"),
        new(@"(?:yunjiasu|baidu.*yunjiasu|yd\.cdn)", "百度云加速", "百度云加速"),
        new(@"(?:tencent-cdn|x-waf-[a-z]*tencent|waf\.qcloud|tencentcloud-waf|tsec-waf|stgw-waf)", "腾讯云 WAF", "腾讯云 WAF 专属头/域名"),
        new(@"(?:安全狗|safedog)", "安全狗", "安全狗 WAF"),
        new(@"(?:360wzws|qianxin|websafe)", "360/奇安信", "360 网站卫士 / 奇安信"),
        new(@"janusec", "Janusec", "Janusec WAF"),
        new(@"(?:incap_|visid_incap|x-iinfo|__incap|imperva)", "Imperva", "incap_* cookie / x-iinfo 头"),
        new(@"(?:sucuri|x-sucuri-id)", "Sucuri", "x-sucuri-id 头 / sucuri cookie"),
        new(@"(?:bigipserver|bigip|ts01|bypassurl)", "F5 BIG-IP", "BIGipServer / TS01 cookie"),
        new(@"(?:mod_security|modsecurity|owasp)", "ModSecurity", "ModSecurity / OWASP 规则"),
        new(@"(?:wordfence|wfvt_|wpscan)", "Wordfence", "wordfence / wfvt_ cookie"),
        new(@"(?:barracuda|barra_counter_session)", "Barracuda", "Barracuda WAF"),
        new(@"(?:denyall|sessioncookie)", "DenyAll", "DenyAll WAF"),
        new(@"(?:citrix|ns_af|citrixadc)", "Citrix", "Citrix ADC / ns_af"),
        new(@"(?:solidwall|sophos)", "Sophos", "Sophos WAF / SolidWall"),
        new(@"(?:fortiwaf|fortigate|fgtheader)", "FortiWeb", "FortiWeb / FortiGate"),
        new(@"(?:stackpath|stk_session)", "StackPath", "StackPath WAF"),
    };

    /// <summary>
    /// OP3 去重收集器：按 type|name 唯一化；保留最高优先级来源
    /// （文件名/响应头/元信息=3 > 内容特征=2 > 弱信号=1）。
    /// 同优先级时优先保留带版本且更长的版本串，避免 file/content 双源出现两条重复项。
    /// </summary>
    private sealed class Collector
    {
        private readonly Dictionary<string, (Entry e, int rank)> _items = new();

        public void Emit(string type, string name, string? version, int rank,
            string? evidence, string? description = null, string? confidence = null)
        {
            if (version is { Length: 0 }) version = null;
            var key = type + "|" + name;
            var cand = new Entry(type, name, version, evidence, description, confidence);
            if (_items.TryGetValue(key, out var cur))
            {
                bool better =
                    (version != null && cur.e.Version == null) ||
                    (rank > cur.rank) ||
                    (rank == cur.rank && version != null && cur.e.Version != null && version.Length > cur.e.Version.Length);
                if (better) _items[key] = (cand, rank);
            }
            else
            {
                _items[key] = (cand, rank);
            }
        }

        public IEnumerable<(Entry e, int rank)> Snapshot() => _items.Values.ToList();

        public IEnumerable<Entry> Entries => _items.Values.Select(x => x.e);
    }

    /// <summary>从捕获组 1..n 里取第一个非空版本串。</summary>
    private static string? FirstVersion(GroupCollection g)
    {
        for (int i = 1; i < g.Count; i++)
        {
            if (g[i].Value is { Length: > 0 }) return g[i].Value;
        }

        return null;
    }

    /// <summary>
    /// 抽取"按捕获组取版本号"的重复逻辑：头规则与 JS 文件名规则都需从 m.Groups[VersionGroup] 取版本，
    /// 原两处写法语义相同，统一到这里避免重复且更易核对边界（group&lt;=0 或越界返回 null）。
    /// </summary>
    private static string? GroupVersion(Match m, int group)
    {
        if (group > 0 && group < m.Groups.Count && m.Groups[group].Value is { Length: > 0 })
        {
            return m.Groups[group].Value;
        }

        return null;
    }

    /// <summary>头规则（rank 3）：响应头名 + 值双匹配，支持派生类型。</summary>
    private static void ScanHeaders(Input input, Collector collector)
    {
        foreach (var kv in input.ResponseHeaders)
        {
            foreach (var value in kv.Value)
            {
                foreach (var r in HeaderRules)
                {
                    if (!string.Equals(r.Header, kv.Key, StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    var m = RegexCache.Get(r.Pattern, Opt).Match(value ?? "");
                    if (!m.Success)
                    {
                        continue;
                    }

                    string? version = GroupVersion(m, r.VersionGroup);
                    collector.Emit(r.Type, r.Name, version, 3, $"{r.Header}: {value}", r.Description);
                    if (r.ExtType != null && r.ExtName != null)
                    {
                        collector.Emit(r.ExtType, r.ExtName, null, 3, $"派生自 {r.Name}");
                    }
                }
            }
        }
    }

    /// <summary>Cookie 规则（rank 3）：仅匹配 cookie 名。</summary>
    private static void ScanCookies(Input input, Collector collector)
    {
        foreach (var name in input.CookieNames)
        {
            foreach (var r in CookieRules)
            {
                if (RegexCache.Get(r.Pattern, Opt).IsMatch(name ?? ""))
                {
                    collector.Emit(r.Type, r.Name, null, 3, $"cookie: {name}");
                }
            }
        }
    }

    /// <summary>Analytics 规则（rank 3）：按已捕获请求 URL 匹配。</summary>
    private static void ScanAnalytics(Input input, Collector collector)
    {
        foreach (var url in input.RequestUrls)
        {
            foreach (var r in AnalyticsRules)
            {
                if (RegexCache.Get(r.Pattern, Opt).IsMatch(url ?? ""))
                {
                    collector.Emit("analytics", r.Name, r.Version, 3, $"url: {url}", r.Description);
                }
            }
        }
    }

    /// <summary>页面签名（rank 2，内容特征）+ CMS（rank 3：meta/header 特征）。</summary>
    private static void ScanPageAndCms(Input input, Collector collector, string text)
    {
        foreach (var r in PageRules)
        {
            if (RegexCache.Get(r.Pattern, Opt).IsMatch(text))
            {
                collector.Emit(r.Type, r.Name, null, 2, "页面/JS 内容匹配", r.Description);
                if (r.ExtType != null && r.ExtName != null)
                {
                    collector.Emit(r.ExtType, r.ExtName, null, 2, $"派生自 {r.Name}");
                }
            }
        }

        foreach (var r in CmsRules)
        {
            if (RegexCache.Get(r.Pattern, Opt).IsMatch(text))
            {
                string? version = null;
                if (r.VersionPattern != null)
                {
                    var vm = RegexCache.Get(r.VersionPattern, Opt).Match(text);
                    if (vm.Success) version = FirstVersion(vm.Groups);
                }

                collector.Emit("cms", r.Name, version, 3, r.Evidence);
            }
        }
    }

    /// <summary>
    /// JS 库：文件名命中 rank 3（进 jsLibs）；纯内容命中 rank 2 仅进 versionHints（OP4，消除源码误报）。
    /// </summary>
    private static void ScanJsLibs(Input input, Collector collector, string text)
    {
        foreach (var r in JsLibRules)
        {
            bool fileHit = false;
            string? fileVersion = null;
            string? matchedFn = null;
            foreach (var fn in input.JsFileNames)
            {
                var m = RegexCache.Get(r.FilePattern, Opt).Match(fn ?? "");
                if (m.Success)
                {
                    fileHit = true;
                    matchedFn = fn;
                    string? candidate = GroupVersion(m, r.VersionGroup);
                    if (candidate != null && (fileVersion == null || candidate.Length > fileVersion.Length))
                    {
                        fileVersion = candidate;
                    }
                }
            }

            if (fileHit)
            {
                string? ver = fileVersion;
                string evidence = fileVersion == null ? "local minified, no version token" : $"文件名: {matchedFn}";
                if (ver == null && r.ContentPattern != null)
                {
                    var cm = RegexCache.Get(r.ContentPattern, Opt).Match(text);
                    if (cm.Success)
                    {
                        string? cv = FirstVersion(cm.Groups);
                        if (cv != null)
                        {
                            ver = cv;
                            evidence = "源码内容匹配(版本回退)";
                        }
                    }
                }

                collector.Emit("jsLibs", r.Name, ver, 3, evidence, null, ver == null ? "low" : "high");
            }
            else if (r.ContentPattern != null)
            {
                var m = RegexCache.Get(r.ContentPattern, Opt).Match(text);
                if (m.Success)
                {
                    string? cv = FirstVersion(m.Groups);
                    collector.Emit("versionHint", r.Name, cv, 2, "源码内容匹配(未加载同名文件)", null, "low");
                }
            }
        }
    }

    /// <summary>WAF（OP5：仅基于响应头 + WAF 专属 cookie，不扫整页正文/JS，避免误报）。</summary>
    private static void ScanWaf(Input input, Collector collector, StringBuilder headerBlob)
    {
        var wafBlob = headerBlob.ToString();
        if (input.CookieNames.Count > 0)
        {
            wafBlob += "\n" + string.Join("\n", input.CookieNames);
        }

        foreach (var r in WafRules)
        {
            if (RegexCache.Get(r.Pattern, Opt).IsMatch(wafBlob))
            {
                collector.Emit("waf", r.Name, null, 3, r.Evidence);
            }
        }
    }

    /// <summary>versionHints：把带版本的栈信号合并为线索（rank 1）。</summary>
    private static void ScanVersionHints(Collector collector)
    {
        foreach (var (e, _) in collector.Snapshot())
        {
            if ((e.Type == "technology" || e.Type == "framework" || e.Type == "server" || e.Type == "component") && !string.IsNullOrEmpty(e.Version))
            {
                string confidence = (e.Evidence != null && e.Evidence.Contains("cookie")) ? "medium" : "high";
                collector.Emit("versionHint", e.Name, e.Version, 1, e.Evidence, confidence: confidence);
            }
        }
    }

    /// <summary>统一发射去重后的结果。</summary>
    private static void EmitAll(Collector collector, Result res)
    {
        foreach (var e in collector.Entries)
        {
            res.Get(e.Type).Add(e);
        }
    }

        public static Result Run(Input input)
        {
            var res = new Result();
            var collector = new Collector();

            var headerBlob = new StringBuilder();
            foreach (var kv in input.ResponseHeaders)
            {
                foreach (var value in kv.Value)
                {
                    headerBlob.Append(kv.Key).Append(": ").Append(value).Append('\n');
                }
            }

            var text = input.SourceText ?? "";

            ScanHeaders(input, collector);
            ScanCookies(input, collector);
            ScanAnalytics(input, collector);
            ScanPageAndCms(input, collector, text);
            ScanJsLibs(input, collector, text);
            ScanWaf(input, collector, headerBlob);
            ScanVersionHints(collector);
            EmitAll(collector, res);

            return res;
        }

    private static List<Entry> Get(this Result r, string type) => type switch
    {
        "server" => r.Server,
        "component" => r.Component,
        "technology" => r.Technology,
        "framework" => r.Framework,
        "security" => r.Security,
        "os" => r.Os,
        "panel" => r.Panel,
        "cdn" => r.Cdn,
        "builder" => r.Builder,
        "analytics" => r.Analytics,
        "cms" => r.Cms,
        "jsLibs" => r.JsLibs,
        "waf" => r.Waf,
        "versionHint" => r.VersionHints,
        _ => r.Technology,
    };
}
