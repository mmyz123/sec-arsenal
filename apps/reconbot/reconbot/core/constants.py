"""
全局常量集中管理模块
所有超时、端口、阈值、WAF规则、工具名等常量统一定义于此
路径类常量通过 core/config.py 解析（支持环境变量覆盖）
"""
import re
from typing import Any

from reconbot.core.config import get_output_dir, get_tool_dir

# ============================================================
# 路径常量（向后兼容别名）
# 注意: OUTPUT_DIR / TOOL_DIR 为「模块导入时快照」，导入后再改 RECONBOT_*
# 环境变量不会反映到这两个常量。需要运行时动态解析请直接调用
# config.get_output_dir() / config.get_tool_dir() / config.resolve_output_dir()。
# ============================================================
OUTPUT_DIR = get_output_dir()
TOOL_DIR = get_tool_dir()

# ============================================================
# 子域名枚举 - 超时与并发
# ============================================================
SUBFINDER_TIMEOUT = 120
ASSETFINDER_TIMEOUT = 60
AMASS_TIMEOUT = 180
KATANA_TIMEOUT = 120
CURL_TIMEOUT = 30
OPENSSL_TIMEOUT = 15
HARVESTER_TIMEOUT = 120
DNSX_TIMEOUT = 60

# ============================================================
# 存活检测 - 超时与并发
# ============================================================
ALIVE_TIMEOUT = 8
ALIVE_POOL_SIZE = 50
ALIVE_RETRY = 1
DNS_CACHE_TTL = 3600

ALIVE_STATUS_CODES = frozenset(
    set(range(200, 400)) | {403, 405, 406, 407, 429, 500, 502, 503, 520, 521, 522, 523, 524, 525, 526}
)

# ============================================================
# WAF 检测 - 阈值与特征
# ============================================================
WAF_DETECTION_TIMEOUT = 10
WAF_CONNECT_TIMEOUT = 3
WAF_MAX_RETRIES = 2
WAF_POOL_CONNECTIONS = 20
WAF_POOL_MAXSIZE = 30
WAF_CONFIDENCE_HIGH = 90
WAF_CONFIDENCE_MEDIUM = 60
WAF_CONFIDENCE_LOW = 30
WAF_CONFIDENCE_INHERITED = 10

WAF_HEADER_KEYWORDS = frozenset([
    "server", "x-powered-by", "x-aspnet-version", "x-generator",
    "via", "x-cache", "x-cdn", "x-waf", "cf-ray", "x-sucuri-id",
    "x-incap-ses", "x-akamai-transformed", "x-firewall",
])

WAF_SIGNATURES = {
    "Cloudflare": [
        {"header": "server", "pattern": "cloudflare"},
        {"header": "cf-ray", "pattern": ""},
        {"header": "cf-cache-status", "pattern": ""},
    ],
    "Akamai": [
        {"header": "server", "pattern": "akamaighost"},
        {"header": "x-akamai-transformed", "pattern": ""},
    ],
    "AWS WAF": [
        {"header": "server", "pattern": "amzn"},
        {"header": "x-amzn-requestid", "pattern": ""},
    ],
    "阿里云盾": [
        {"header": "server", "pattern": "tengine"},
        {"header": "x-alicdn-da-ups-status", "pattern": ""},
        {"header": "set-cookie", "pattern": "aliyungf_tc"},
    ],
    "腾讯云WAF": [
        {"header": "server", "pattern": "tencent"},
        {"header": "set-cookie", "pattern": "waf_corp_session"},
    ],
    "华为云WAF": [
        {"header": "server", "pattern": "huawei"},
        {"header": "x-hw", "pattern": ""},
    ],
    "F5 BIG-IP": [
        {"header": "server", "pattern": "big-ip"},
        {"header": "server", "pattern": "bigip"},
        {"header": "set-cookie", "pattern": "TS"},
    ],
    "Imperva": [
        {"header": "server", "pattern": "imperva"},
        {"header": "x-iinfo", "pattern": ""},
    ],
    "ModSecurity": [
        {"header": "server", "pattern": "mod_security"},
        {"header": "server", "pattern": "modsecurity"},
    ],
    "NAXSI": [
        {"header": "server", "pattern": "naxsi"},
    ],
    "FortiWeb": [
        {"header": "server", "pattern": "fortiweb"},
    ],
    "Barracuda": [
        {"header": "server", "pattern": "barracuda"},
    ],
    "YUNDUN": [
        {"header": "server", "pattern": "yundun"},
    ],
    "加速乐": [
        {"header": "server", "pattern": "jiasule"},
        {"header": "set-cookie", "pattern": "__jsluid"},
    ],
    "安全宝": [
        {"header": "server", "pattern": "anquanbao"},
    ],
    "网宿": [
        {"header": "server", "pattern": "wangsu"},
        {"header": "server", "pattern": "cdn"},
    ],
    "360网站卫士": [
        {"header": "server", "pattern": "360wzb"},
        {"header": "set-cookie", "pattern": "wzws_sessionid"},
    ],
    "百度云加速": [
        {"header": "server", "pattern": "yunjiasu"},
    ],
}

WAF_CHALLENGE_PATTERNS = frozenset([
    "checking your browser", "verify you are human",
    "security check", "access denied", "please wait",
    "just a moment", "attention required", "ray id",
    "captcha", "challenge-platform", "cf-challenge",
    "recaptcha", "hcaptcha", "incapsula", "_Incapsula_Resource",
    "jsl_tracking", "__jsl_clearance",
])

WAF_BLOCK_STATUS_CODES = frozenset([403, 406, 429, 444, 493, 503])

# ============================================================
# 端口扫描
# ============================================================
NAABU_TIMEOUT = 120
NMAP_TIMEOUT = 300
SOCKET_TIMEOUT = 3
SOCKET_CONCURRENCY = 100

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445,
    993, 995, 1433, 1521, 3306, 3389, 5432, 5900, 6379, 7001,
    8000, 8080, 8443, 8888, 9090, 9200, 9300, 27017,
]

NAABU_EXTRA_PORTS = [88, 389, 636, 1883, 5601, 8081, 8082, 9443, 10000, 27018, 27019]

MAX_PORTSCAN_HOSTS = 500

# ============================================================
# 指纹识别
# ============================================================
FINGERPRINT_TIMEOUT = 8
FINGERPRINT_CONCURRENCY = 20
FINGERPRINT_MAX_RESPONSE_SIZE = 51200

FINGERPRINT_KEYWORDS = {
    "nginx": ["nginx"],
    "Apache": ["apache"],
    "IIS": ["microsoft-iis", "iis"],
    "Tomcat": ["tomcat", "coyote"],
    "OpenResty": ["openresty"],
    "Caddy": ["caddy"],
    "LiteSpeed": ["litespeed"],
    "Jetty": ["jetty"],
    "WebLogic": ["weblogic"],
    "JBoss": ["jboss"],
    "Gunicorn": ["gunicorn"],
    "uWSGI": ["uwsgi"],
    "Phusion Passenger": ["passenger"],
    "Varnish": ["varnish"],
    "Squid": ["squid"],
    "HAProxy": ["haproxy"],
    "Envoy": ["envoy"],
}

TECH_BODY_PATTERNS = {
    "WordPress": [r"wp-content", r"wp-includes", r"wordpress"],
    "Drupal": [r"drupal", r"sites/default/files"],
    "Joomla": [r"joomla", r"/media/system/"],
    "React": [r"react", r"__NEXT_DATA__", r"_react"],
    "Vue.js": [r"vue\.js", r"vue\.min\.js", r"__vue__"],
    "Angular": [r"angular", r"ng-version"],
    "jQuery": [r"jquery", r"jQuery"],
    "Bootstrap": [r"bootstrap"],
    "Laravel": [r"laravel", r"csrf-token"],
    "Django": [r"csrfmiddlewaretoken", r"django"],
    "Flask": [r"werkzeug", r"flask"],
    "Spring": [r"spring", r"whitelabel error"],
    "Express": [r"express", r"x-powered-by.*express"],
    "Ruby on Rails": [r"ruby", r"rails", r"csrf-param"],
    "ASP.NET": [r"asp\.net", r"__viewstate", r"__eventvalidation"],
    "PHP": [r"\.php", r"x-powered-by.*php"],
    "Java": [r"\.jsp", r"\.do", r"\.action", r"jsessionid"],
    "Next.js": [r"__next", r"_next/static"],
    "Nuxt.js": [r"__nuxt", r"_nuxt/"],
    "Gatsby": [r"gatsby"],
    "Vite": [r"vite", r"@vite/"],
    "Webpack": [r"webpack"],
    "Docker": [r"docker"],
    "Kubernetes": [r"kubernetes", r"k8s"],
    "Elasticsearch": [r"elasticsearch"],
    "Redis": [r"redis"],
    "MySQL": [r"mysql"],
    "PostgreSQL": [r"postgresql"],
    "MongoDB": [r"mongodb"],
    "Memcached": [r"memcached"],
    "RabbitMQ": [r"rabbitmq"],
    "Kafka": [r"kafka"],
    "Prometheus": [r"prometheus"],
    "Grafana": [r"grafana"],
    "Kibana": [r"kibana"],
    "Consul": [r"consul"],
    "Vault": [r"vault"],
    "Zabbix": [r"zabbix"],
    "Jenkins": [r"jenkins"],
    "GitLab": [r"gitlab"],
    "GitHub Enterprise": [r"github-enterprise"],
    "MinIO": [r"minio"],
    "FastCGI": [r"fastcgi"],
    "OpenSSH": [r"openssh"],
}

# ============================================================
# CIDR 展开
# ============================================================
MAX_CIDR_HOSTS = 65536
CIDR_WARN_THRESHOLD = 10000

# ============================================================
# 内网探测
# ============================================================
INTRANET_CONCURRENCY = 50
INTRANET_TIMEOUT = 3
INTRANET_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 389,
    443, 445, 636, 993, 995, 1433, 1521, 3306, 3389, 5432,
    5900, 6379, 7001, 8000, 8080, 8443, 8888, 9090, 9200,
    9300, 27017,
]

# ============================================================
# 速率控制
# ============================================================
DEFAULT_RATE = 10
MAX_RATE = 50
MIN_RATE = 2
RATE_BACKOFF_FACTOR = 0.5
RATE_RECOVERY_FACTOR = 1.2
WAF_BLOCK_COOLDOWN = 30
WAF_BLOCK_THRESHOLD_COUNT = 5

# ============================================================
# CDN / OSS / 对象存储标签
# ============================================================
CDN_OSS_PREFIXES = frozenset([
    "cdn", "static", "img", "image", "media",
    "assets", "resource", "download", "mirror",
    "edge", "node", "proxy", "oss", "cos", "obs",
    "s3", "qiniu", "upyun",
])

API_GATEWAY_KEYWORDS = frozenset([
    "api", "gateway", "gw", "open", "service",
    "rpc", "grpc", "graphql", "rest",
])

# ============================================================
# 价值评估
# ============================================================
HIGH_VALUE_KEYWORDS = frozenset([
    "admin", "console", "dashboard", "manage", "manage",
    "portal", "auth", "login", "sso", "oauth",
    "api", "gateway", "open", "dev", "test", "staging",
    "vpn", "bastion", "jump", "ops", "deploy", "ci",
    "git", "gitlab", "jenkins", "sonar", "nexus",
    "db", "database", "mysql", "redis", "mongo", "es",
    "kibana", "grafana", "prometheus", "zabbix",
    "oss", "minio", "s3", "backup", "bak",
    "internal", "intra", "oa", "crm", "erp", "hr",
    "mail", "smtp", "pop", "imap",
])

# ============================================================
# 报告
# ============================================================
REPORT_ENCODING = "utf-8"
REPORT_DATE_FORMAT = "%Y-%m-%d"
REPORT_DATETIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# ============================================================
# 通用
# ============================================================
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36 Edg/125.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
]

REQUEST_HEADERS = {
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
    "Accept-Encoding": "gzip, deflate",
    "Connection": "close",
    "Cache-Control": "no-cache",
}

# ============================================================
# 移动端辅助
# ============================================================
MOBILE_ADB_TIMEOUT = 30
MOBILE_FRIDA_TIMEOUT = 60
MOBILE_APK_PARSE_TIMEOUT = 30
# jadx 反编译整个 APK，比单次 aapt 慢一个数量级
MOBILE_JADX_TIMEOUT = 300
# 字符串提取（纯正则兜底）最多读取解压后前 N 字节，防止百 MB 级 .so 拖死进程
MOBILE_STRING_SCAN_BYTES = 8 * 1024 * 1024
MOBILE_MAX_ENDPOINTS = 300
MOBILE_MAX_CVES = 50
# OSV 查询接口（只读、无鉴权）
OSV_API_URL = "https://api.osv.dev/v1/querybatch"
OSV_API_TIMEOUT = 10
OSV_BATCH_SIZE = 200

# ============================================================
# Phase 7 漏洞类覆盖 pass
# ============================================================
VULNPASS_TIMEOUT = 5
VULNPASS_MIN_INTERVAL = 0.3
VULNPASS_FAILURE_THRESHOLD = 5
VULNPASS_BACKOFF_MAX = 3.0
VULNPASS_MAX_BODY = 51200

CORS_EVIL_ORIGIN = "https://evil.example.com"
# 开放重定向用独立测试域：CORS 的 evil.example.com 可能落在授权域内，
# 直接复用会被 in_scope 判定吞掉。这里必须用明确的域外主机。
OPEN_REDIRECT_TEST_URL = "https://evil.example.net"
CORS_EXTRA_PATHS = ["/api", "/user/info", "/account", "/profile"]
REDIRECT_PARAM_NAMES = ["redirect", "returnUrl", "next", "url", "callback", "goto"]
XSS_TEST_PAYLOAD = "<script>alert(1)</script>"

# 敏感文件路径与内容级签名函数（body, content_type, status）-> bool
SENSITIVE_FILE_SIGNATURES = {
    "/.git/HEAD": lambda body, ct, st: "ref: refs/heads/" in body,
    "/.env": lambda body, ct, st: (
        "text/html" not in ct
        and bool(re.search(r"(?:^|\n)(?:APP_|DB_|KEY=|SECRET=|PASSWORD=)\w", body))
    ),
    "/phpinfo.php": lambda body, ct, st: "PHP Version" in body,
}

# 错误栈帧/信息泄露正则（对 lower body 匹配）
LEAK_PATTERNS = [
    r"exception",
    r"stack trace",
    r"traceback",
    r"/var/www/",
    r"/data/www/",
    r"on line \d+",
    r"sqlstate",
    r"warning:",
    r"fatal error",
    r"sql syntax",
]

# Phase 7 输出列（TSV 表头中 vuln_pass 相关）
VULNPASS_POSITIVE_LABELS = [
    "CORS_REFLECT_ACAC",
    "sensitive",
    "open_redirect",
    "xss",
    "leak",
]

# ============================================================
# 逐资产测试覆盖标注
# ============================================================
# not_tested.reason 强制枚举（不得留空，不得留枚举外值）
REASON_ENUM = [
    "redline_readonly",     # 需登录态/写删爆破/状态变更，只读红线外
    "not_automated",        # playbook 存在但 reconbot 未集成
    "no_tooling",           # 本机无自动化底座
    "platform_mismatch",    # 资产类型与该类不匹配
    "skipped_unreachable",  # 主机不可达/WAF拦截，未做额外探测
    "out_of_scope",         # 不在本次授权范围
]

# 已探测类全集（Phase 8 实际覆盖的 5 类）
# field: vuln_pass 记录中对应的结果字段名
WEB_TESTED_CLASSES = [
    {"class": "CORS", "playbook": "cors-cross-origin-misconfiguration", "field": "cors"},
    {"class": "open-redirect", "playbook": "open-redirect", "field": "open_redirect"},
    {"class": "reflected-xss", "playbook": "xss-cross-site-scripting", "field": "xss"},
    {"class": "sensitive-file", "playbook": "insecure-source-code-management", "field": "sensitive"},
    {"class": "stack-trace", "playbook": "CWE-209", "field": "leak"},
]

# 未测类全集（reconbot 未覆盖的 playbook 类，按原因分类）
WEB_NOT_TESTED_CLASSES = [
    {"class": "SQLi", "playbook": "sqli-sql-injection", "reason": "redline_readonly",
     "detail": "需登录态/带参POST，当前未认证+只读GET/OPTIONS红线外"},
    {"class": "SSRF", "playbook": "ssrf-server-side-request-forgery", "reason": "redline_readonly",
     "detail": "需服务端发起请求，只读GET/OPTIONS红线外"},
    {"class": "IDOR", "playbook": "idor-insecure-direct-object-reference", "reason": "redline_readonly",
     "detail": "需认证态访问对象标识"},
    {"class": "command-injection", "playbook": "command-injection", "reason": "redline_readonly",
     "detail": "需带参POST/写入，只读红线外"},
    {"class": "path-traversal", "playbook": "path-traversal", "reason": "redline_readonly",
     "detail": "需深度路径变体探测，超出浅字典只读范围"},
    {"class": "xxe", "playbook": "xxe-xml-external-entity", "reason": "redline_readonly",
     "detail": "需发送XML实体，写行为红线外"},
    {"class": "auth-bypass", "playbook": "authentication-bypass", "reason": "redline_readonly",
     "detail": "需认证态与会话操纵"},
    {"class": "business-logic", "playbook": "business-logic-vulnerabilities", "reason": "redline_readonly",
     "detail": "需登录态+业务流程"},
    {"class": "race-condition", "playbook": "race-condition", "reason": "redline_readonly",
     "detail": "需并发写请求"},
    {"class": "weak-credentials", "playbook": "brute-force", "reason": "redline_readonly",
     "detail": "爆破被明令禁止"},
    {"class": "security-headers", "playbook": "security-headers", "reason": "not_automated",
     "detail": "playbook存在但reconbot未集成该pass，建议后续纳入Phase 8"},
    {"class": "cookie-attributes", "playbook": "cookie-attributes", "reason": "not_automated",
     "detail": "需读Set-Cookie分析属性，未集成"},
    {"class": "tls", "playbook": "tls-configuration", "reason": "not_automated",
     "detail": "需openssl握手分析，未集成"},
    {"class": "deserialization", "playbook": "deserialization", "reason": "no_tooling",
     "detail": "需探测后端反序列化端点，本机无底座"},
    {"class": "android-*", "playbook": "mobile-android", "reason": "platform_mismatch",
     "detail": "web资产不测安卓类"},
]

# ============================================================
# 自动下载工具
# ============================================================
TOOLS_PATHS = [str(TOOL_DIR)]

TOOL_DOWNLOAD_CONFIGS: dict[str, dict[str, Any]] = {
    "subfinder": {
        "github": "projectdiscovery/subfinder",
        "binary_name": "subfinder",
        "asset_pattern": "subfinder_*_windows_amd64.zip",
        "extract_name": "subfinder.exe",
    },
    "naabu": {
        "github": "projectdiscovery/naabu",
        "binary_name": "naabu",
        "asset_pattern": "naabu_*_windows_amd64.zip",
        "extract_name": "naabu.exe",
    },
    "httpx": {
        "github": "projectdiscovery/httpx",
        "binary_name": "httpx",
        "asset_pattern": "httpx_*_windows_amd64.zip",
        "extract_name": "httpx.exe",
    },
    "nuclei": {
        "github": "projectdiscovery/nuclei",
        "binary_name": "nuclei",
        "asset_pattern": "nuclei_*_windows_amd64.zip",
        "extract_name": "nuclei.exe",
    },
    "katana": {
        "github": "projectdiscovery/katana",
        "binary_name": "katana",
        "asset_pattern": "katana_*_windows_amd64.zip",
        "extract_name": "katana.exe",
    },
    "dnsx": {
        "github": "projectdiscovery/dnsx",
        "binary_name": "dnsx",
        "asset_pattern": "dnsx_*_windows_amd64.zip",
        "extract_name": "dnsx.exe",
    },
    "mapcidr": {
        "github": "projectdiscovery/mapcidr",
        "binary_name": "mapcidr",
        "asset_pattern": "mapcidr_*_windows_amd64.zip",
        "extract_name": "mapcidr.exe",
    },
    "amass": {
        "github": "owasp-amass/amass",
        "binary_name": "amass",
        "asset_pattern": "amass_windows_amd64.tar.gz",
        "extract_name": "amass.exe",
        "format": "tar.gz",
    },
    "theHarvester": {
        "github": "laramies/theHarvester",
        "binary_name": "theHarvester",
        "pip": "theHarvester",
        "asset_pattern": None,
        "extract_name": None,
    },
}
