"""
生成验收用的真实 APK（tests/fixtures/vulnlab.apk）

用途：让 `python -m reconbot --apk` 的验收能走真实工具链，而不是只依赖 mock。

产物（两种模式）:
- `--plain`（默认，零外部依赖）: 明文 AndroidManifest.xml + Java 源码字符串 + 伪
  classes.dex。用于在未装 Android SDK 的 CI 上做结构验收。
- `--binary`: 真实二进制 AXML（aapt2 编译）+ 真实 dex（javac + d8）+ 真实
  resources.arsc。用于在本机走完整 aapt/jadx 降级链。

两种模式共用同一份 MANIFEST/SOURCES 描述，保证攻击面内容一致：
7 个组件（4 个导出无权限高价值 + 1 个受 permission 保护 + 1 个受读写权限保护的
Provider + 1 个未导出 Service）、1 条 https deeplink、3 类 WebView 危险配置、
3 个可指纹库、若干端点。
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.reconbot.vulnlab"
    android:versionCode="7"
    android:versionName="1.0.7">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="33"/>
    <application android:label="VulnLab">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
            </intent-filter>
        </activity>
        <activity android:name=".AdminActivity" android:exported="true"
                  android:permission="com.reconbot.vulnlab.ADMIN"/>
        <activity android:name=".ShareActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.VIEW"/>
                <category android:name="android.intent.category.DEFAULT"/>
                <category android:name="android.intent.category.BROWSABLE"/>
                <data android:scheme="https" android:host="app.vulnlab.example"
                      android:pathPrefix="/share"/>
            </intent-filter>
        </activity>
        <service android:name=".SyncService" android:exported="false"/>
        <receiver android:name=".BootReceiver" android:exported="true"/>
        <provider android:name=".UserProvider" android:exported="true"
                  android:authorities="com.reconbot.vulnlab.users"
                  android:grantUriPermissions="true"/>
        <provider android:name=".ConfigProvider" android:exported="false"
                  android:authorities="com.reconbot.vulnlab.config"
                  android:readPermission="com.reconbot.vulnlab.READ"/>
    </application>
</manifest>
"""

SOURCES = {
    "com/reconbot/vulnlab/MainActivity.java": """
package com.reconbot.vulnlab;

import android.webkit.WebSettings;
import android.webkit.WebView;

public class MainActivity extends android.app.Activity {
    private static final String API_BASE = "https://api.vulnlab.example/v1/";
    private static final String CDN = "https://cdn.vulnlab.example/static/app.js";

    void bind(WebView webView) {
        WebSettings settings = webView.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(true);
        webView.addJavascriptInterface(new Bridge(), "vulnlab");
        okhttp3.OkHttpClient client = new okhttp3.OkHttpClient();
        retrofit2.Retrofit retrofit = new retrofit2.Retrofit.Builder().build();
        com.google.gson.Gson gson = new com.google.gson.Gson();
    }
}
""",
    "com/reconbot/vulnlab/Bridge.java": """
package com.reconbot.vulnlab;

public class Bridge {
    @android.webkit.JavascriptInterface
    public String token() { return "redacted"; }
}
""",
    "com/reconbot/vulnlab/SyncService.java": """
package com.reconbot.vulnlab;

import android.app.Service;

public class SyncService extends Service {
    private static final String UPLOAD = "https://track.vulnlab.example/collect";
    private static final String CONFIG = "https://api.vulnlab.example/v1/config";
}
""",
    "com/reconbot/vulnlab/UserProvider.java": """
package com.reconbot.vulnlab;

import android.content.ContentProvider;

public class UserProvider extends ContentProvider {
    private static final String TABLE = "https://api.vulnlab.example/v1/users";
}
""",
}

# 供 d8 编译的最小 stub：真实 APK 里的这些类是 android.jar 提供的，
# 这里只给签名，避免引入 Android SDK 依赖；d8 只按引用生成 dex 结构。
STUBS = {
    "android/webkit/JavascriptInterface.java": """
package android.webkit;
public @interface JavascriptInterface {}
""",
    "android/webkit/WebView.java": """
package android.webkit;
public class WebView {
    public WebSettings getSettings() { return new WebSettings(); }
    public void addJavascriptInterface(Object o, String name) {}
    public void loadUrl(String url) {}
}
""",
    "android/webkit/WebSettings.java": """
package android.webkit;
public class WebSettings {
    public void setJavaScriptEnabled(boolean flag) {}
    public void setAllowFileAccess(boolean flag) {}
    public void setAllowUniversalAccessFromFileURLs(boolean flag) {}
}
""",
    "android/app/Activity.java": """
package android.app;
public class Activity {}
""",
    "android/app/Service.java": """
package android.app;
public class Service {}
""",
    "android/content/ContentProvider.java": """
package android.content;
public class ContentProvider {}
""",
    "okhttp3/OkHttpClient.java": """
package okhttp3;
public class OkHttpClient {}
""",
    "retrofit2/Retrofit.java": """
package retrofit2;
public class Retrofit {
    public static class Builder {
        public Retrofit build() { return new Retrofit(); }
        public Builder baseUrl(String url) { return this; }
    }
}
""",
    "com/google/gson/Gson.java": """
package com.google.gson;
public class Gson {}
""",
}


def _sdk_tool(name: str, *subdirs: str) -> str:
    """在 Android SDK（含 build-tools/<ver>）里定位工具，返回完整路径"""
    import os

    roots = [os.environ.get("ANDROID_HOME", ""), os.environ.get("ANDROID_SDK_ROOT", "")]
    for root in filter(None, roots):
        base = Path(root)
        for sub in subdirs:
            for pattern_dir in (base / sub, base / "build-tools" / sub, base):
                candidate_dir = Path(pattern_dir)
                if not candidate_dir.is_dir():
                    continue
                direct = candidate_dir / name
                if direct.is_file():
                    return str(direct)
                for nested in sorted(candidate_dir.glob("*/"), reverse=True):
                    hit = nested / name
                    if hit.is_file():
                        return str(hit)
    return shutil.which(name) or ""


def _build_plain(dest: Path) -> Path:
    with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", MANIFEST)
        for name, body in SOURCES.items():
            zf.writestr(f"sources/{name}", body)
        # 不含真实 dex：字符串池里放端点/库名线索，供字符串提取级使用
        zf.writestr(
            "classes.dex",
            "dex\n035\x00" + "\x00".join([
                "Lcom/reconbot/vulnlab/MainActivity;",
                "addJavascriptInterface",
                "https://track.vulnlab.example/collect",
                "okhttp3.OkHttpClient",
            ]),
        )
    return dest


def _build_binary(dest: Path) -> Path:
    """aapt2 编译真实二进制 AXML + javac/d8 生成真实 dex"""
    aapt2 = _sdk_tool("aapt2.exe", "build-tools")
    d8 = _sdk_tool("d8.bat", "build-tools")
    javac = shutil.which("javac") or ""
    if not (aapt2 and d8 and javac):
        missing = [
            n for n, v in (("aapt2", aapt2), ("d8", d8), ("javac", javac)) if not v
        ]
        raise RuntimeError(f"缺少构建工具: {', '.join(missing)}")

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        src = work / "src"
        src.mkdir()
        # 1) 源码 + android stub
        for name, body in {**SOURCES, **STUBS}.items():
            target = src / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8")
        (work / "AndroidManifest.xml").write_text(MANIFEST, encoding="utf-8")
        # aapt2 需要 res 目录与最小资源表
        (work / "res").mkdir()
        (work / "res" / "values").mkdir()
        (work / "res" / "values" / "strings.xml").write_text(
            '<?xml version="1.0" encoding="utf-8"?>'
            '<resources><string name="app_name">VulnLab</string></resources>',
            encoding="utf-8",
        )

        # 2) javac → class
        classes = work / "classes"
        classes.mkdir()
        javac_cmd = [
            javac, "-nowarn", "-encoding", "UTF-8",
            "-d", str(classes),
            *[str(p) for p in src.rglob("*.java")],
        ]
        subprocess.run(javac_cmd, check=True, capture_output=True)

        # 3) d8 → classes.dex（android.jar 不在 classpath 时按引用生成）
        dex = work / "classes.dex"
        subprocess.run(
            [d8, "--release", "--min-api", "21", "--output", str(work),
             *[str(p) for p in classes.rglob("*.class")]],
            check=True, capture_output=True,
        )
        if not dex.is_file():
            raise RuntimeError("d8 未产出 classes.dex")

        # 4) aapt2 编译资源 → 二进制 AXML + resources.arsc
        compiled = work / "compiled"
        compiled.mkdir()
        subprocess.run(
            [aapt2, "compile", "--dir", str(work / "res"), "-o", str(compiled / "res.zip")],
            check=True, capture_output=True,
        )
        res_flat = compiled / "res"
        res_flat.mkdir()
        with zipfile.ZipFile(compiled / "res.zip") as zf:
            zf.extractall(res_flat)

        gen = work / "gen"
        gen.mkdir()
        subprocess.run(
            [aapt2, "link", "-o", str(gen / "base.apk"),
             "--manifest", str(work / "AndroidManifest.xml"),
             "-I", _sdk_tool("android.jar", "platforms") or "",
             *[str(p) for p in sorted(res_flat.glob("**/*.flat"))]],
            check=True, capture_output=True,
        )
        with zipfile.ZipFile(gen / "base.apk") as zf:
            members = {n: zf.read(n) for n in zf.namelist()}

        # 5) 组装最终 APK（二进制 manifest + arsc + 真实 dex）
        with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for name, blob in members.items():
                zf.writestr(name, blob)
            zf.writestr("classes.dex", dex.read_bytes())
    return dest


def build(dest: Path, binary: bool = False) -> Path:
    dest.parent.mkdir(parents=True, exist_ok=True)
    if binary:
        return _build_binary(dest)
    return _build_plain(dest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dest", nargs="?", default="tests/fixtures/vulnlab.apk")
    parser.add_argument("--binary", action="store_true",
                        help="用 aapt2/d8 生成真实二进制 AXML + 真 dex（需 Android SDK）")
    args = parser.parse_args()
    print(build(Path(args.dest), args.binary))
