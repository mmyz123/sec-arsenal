---
name: frida-android-ui-driver
description: Drive an Android app's UI programmatically with frida to trigger actions (login, button taps, form fill) for dynamic security testing / traffic capture — especially for apps with custom widgets and on frida builds where Java.array / auto type-coercion is broken. Use when you need a deterministic, scriptable way to set text fields, check boxes, and click buttons inside a real app (e.g., to capture an authenticated API request via mitmproxy) without relying on flaky `input tap`.
---
**执行契约（照 sec-workflow 执行）**：本 skill 在 `sec-workflow` 统一编排下加载（路由索引见其 §3.2 / `references/skill-registry.md`）。本 skill 不重复路由/合规/防幻觉规则——相关纪律以 `sec-workflow`「安全测试准则」与「§4 防幻觉」为准。**其中的命令/载荷/工具调用块均须原样使用，禁止擅自改动 flag/参数/工具**（确需调整须先对照 sec-workflow §3.3）。涉及落库 finding 时须对照对应专项 playbook 的 checklist / CWE·OWASP 口径，输出对齐 `sec-report` schema。


# frida-android-ui-driver

Programmatically drive an Android app's UI from frida: locate controls by resource id, set
text / check a box / click a button, all on the UI thread. This is the reliable backbone for
*deterministic* dynamic testing (reproducible login → capture the API request in mitmproxy)
when `input tap` is flaky or you need to fill fields that contain special chars (`@`, etc.)
that `adb shell input text` mishandles.

## When to use
- You must trigger an in-app action (login, submit, navigate) repeatedly / headlessly.
- The target is a custom/obfuscated app (e.g., legu-packed) whose login button is a **custom
  View subclass**, not `android.widget.Button`.
- You are on a frida build where `Java.array(...)` throws `TypeError: not a function`.

## Prerequisites
- frida-server running on device, frida client matches version, app attached (`-U -p <pid>`).
- For traffic capture: mitmproxy listening on host, device proxy set to `10.0.2.2:8080`
  (emulator loopback), plus TLS/pinning bypass (see `ssl_pinning_bypass.js`).
- Identify the live Activity (`dumpsys window | grep mCurrentFocus`) and the control resource
  ids (via `uiautomator dump` / layout inspection).

## The working recipe (v9 — proven on frida 17.17.0, Android 15)

```javascript
var USER = '13800138000';
var PWD  = 'Test@123456';

// (1) Build a Java String WITHOUT Java.array — Java.array('char'|'java.lang.Class'|...)
//     is BROKEN ("not a function") on some frida builds. $new(JS_string) works.
function jstr(s) { return Java.use('java.lang.String').$new(s); }

Java.perform(function () {
  Java.choose('android.app.Activity', {
    onMatch: function (activity) {
      try {
        if (activity.isFinishing()) return;
        var cls = activity.getClass().getName();
        if (cls.indexOf('LoginActivity') < 0) return;        // target only the login screen
        var pkg = activity.getPackageName();
        var decor = activity.getWindow().getDecorView();      // (2) use DecorView, NOT activity.findViewById
        function vid(name) {
          var id = activity.getResources().getIdentifier(name, 'id', pkg);
          if (!id) return null;
          var v = decor.findViewById(id);
          return (v === null || v === undefined) ? null : v;
        }
        var btn = vid('btn_login');  if (!btn) return;
        var etUser = vid('et_login_username');
        var etPwd  = vid('et_login_pwd');
        var cb     = vid('cb_register_agreement');

        // (3) ALL UI ops on the MAIN thread; otherwise CalledFromWrongThreadException
        Java.scheduleOnMainThread(function () {
          try {
            if (etUser) Java.cast(etUser, Java.use('android.widget.TextView')).setText(jstr(USER));
            if (etPwd)  Java.cast(etPwd,  Java.use('android.widget.TextView')).setText(jstr(PWD));
            if (cb) {
              var cbc = Java.cast(cb, Java.use('android.widget.CheckBox'));
              if (!cbc.isChecked()) cbc.setChecked(true);
            }
            // (4) Custom login buttons (e.g. com.lc.lib.ui.widget.GDButton) must be cast to
            //     android.view.View before performClick(); returns true and fires the click.
            var ok = Java.cast(btn, Java.use('android.view.View')).performClick();
            console.log('[driver] performClick -> ' + ok);
          } catch (e) { console.log('[driver] ui err: ' + e); }
        });
      } catch (e) { console.log('[driver] outer err: ' + e); }
    },
    onComplete: function () { console.log('[driver] choose complete'); }
  });
});
```

## frida-binding pitfalls (this build) — what fails and the fix
| Symptom | Root cause | Fix |
|---|---|---|
| `Java.array(...)` → `TypeError: not a function` | broken on this frida build | use `Java.use('java.lang.String').$new(jsStr)` |
| `activity.findViewById(id)` → `not a function` | Activity wrapper from `Java.choose` lacks the method binding | use `activity.getWindow().getDecorView().findViewById(id)` |
| `Handler.post(fn)` / `setText(str)` → `argument types do not match` / `not a function` | auto JS→Java coercion (function→Runnable, string→String) fails | `Java.cast` to concrete class + pass `$new` String + use `Java.scheduleOnMainThread` |
| `btn.performClick()` → `not a function` | custom button class (e.g. `GDButton`) not exposing `View.performClick` on its wrapper | `Java.cast(btn, Java.use('android.view.View')).performClick()` |
| `CalledFromWrongThreadException` | UI op off the main thread | wrap in `Java.scheduleOnMainThread` |

## Launch
```
frida -U -p <PID> -l ssl_pinning_bypass.js -l okhttp_proxy_bypass.js -l trigger_login.js
```
Keep the session alive a few seconds (`sleep 60 | frida ...`) so `Java.choose` fires.

## Notes
- Resource ids resolve via `getIdentifier(name,'id',pkg)`; legu-packed apps keep their `R.id`
  names, so known ids (e.g. `btn_login`) usually work.
- Placeholder creds return e.g. `{"code":10002,"desc":"用户名或密码错误"}` — that still proves the
  request was sent and MITM'd. Real authenticated flows need real accounts.
- Diagnostic pattern: add per-step `try/catch` + `console.log` to pinpoint which binding fails
  (the outer catch hides the real line otherwise).

## One-command runner: `login_mitm_runner.py` (generic, app-agnostic)

This skill ships with a full orchestrator that turns the above recipe + proxy setup into a single
command (no manual step sequencing). It lives at the **`SecDroid/` project root** (not inside
`golden_env/`), while all assets (frida scripts, capture output) stay under `golden_env/`.
It is **generic** — no target app is hardcoded; the package is passed via `--pkg`.

**What it does (5 steps, one command):**
1. `ensure_frida()` — auto-relaunch frida-server on device via `nohup setsid` (survives reboot,
   no init hook). Probes liveness with `adb shell pidof frida-server` (NOT `frida-ps -U`, which
   returns 0 / false-positive when no server is running).
2. Set device global proxy → `10.0.2.2:8080` (emulator loopback to host mitmproxy).
3. `ensure_proxy()` — start `mitmdump` on host `:8080` if not already listening.
4. `ensure_app(pkg)` — auto-launch the target app via `monkey` launcher intent if not running.
5. Inject `ssl_pinning_bypass.js` + `okhttp_proxy_bypass.js` (and optionally a custom `--trigger`
   script) and hold the frida session (open stdin pipe, default 42s) so bypass scripts stay
   resident and traffic is captured.

**Usage:**
```bat
cd <USERPROFILE>/Desktop/SecDroid

:: generic MITM capture — only the two bypass scripts, no app-specific logic
python login_mitm_runner.py --pkg com.example.app

:: also inject a custom UI-driver / trigger script (e.g. an app-specific login driver)
python login_mitm_runner.py --pkg com.example.app --trigger frida/my_trigger.js

:: extend the resident capture window
python login_mitm_runner.py --pkg com.example.app --hold 60
```

**Success check:** the runner confirms the bypass scripts were injected and resident for N seconds,
then points you at the mitm capture (`golden_env/mitm_auto_<timestamp>.flows` / `.log`, or the
already-running `mitm_*.flows` if mitmproxy was up before the run). Operate the app to generate
business traffic. If you supplied a `--trigger` that logs a result (e.g. `performClick -> true`),
watch frida stdout for that line.

**Restart recovery (one command):** after rebooting MuMu, just run the script with `--pkg` — it
auto-detects the missing frida-server process, relaunches it, (re)starts mitmproxy, launches the
app, and holds the capture window. Verified by killing the frida process then running only this
script: auto-relaunch + frida-server survived after the script exited.

**Caveats:** requires MuMu running with adb endpoint `127.0.0.1:16384`
(`C:/Program Files/Netease/MuMu/nx_main/adb.exe`). App-specific UI driving (login, taps) is **not**
built in — pass your own `--trigger` frida script for that (see the recipe above for the pattern).
