# -*- coding: utf-8 -*-
"""千问办公（QwenWork CN）手机号 + 短信验证码直登。

链路（2026-12-01 真机侦察，全部字段实测）：
  ① 本地 PKCE：verifier = base64url(48B 随机) → challenge = S256(verifier)
  ② 授权 URL：
       https://qwenwork.cn/oauth2/auth?client_id=qwenwork-desktop-app&response_type=code
         &redirect_uri=http://127.0.0.1:<随机端口>/oauth/callback
         &scope=openid offline_access qwen_work
         &code_challenge=<S256>&code_challenge_method=S256&state=<随机>
     302 → https://qwenwork.cn/signin?login_challenge=…（客户端「native-oauth-iam-business」同款）
  ③ 登录页实测 DOM（Playwright 取值）：
       #login-phone  (input[type=tel], placeholder「请输入手机号码」)
       #login-code   (input[type=text], placeholder「请输入验证码」)
       input[type=checkbox] ×2 —— ①共享账号信息给阿里云 ②已阅读服务协议
       「获取验证码」（右侧文字按钮，手机号合法后才可点）、「登录」（灰→绿）
     手机号直登不经过阿里云 SSO 跳转，但「获取验证码」偶发触发阿里云滑块 → 拉窗口人工完成
  ④ 登录成功 → 302 回本地回调端口，带 ?code=…&state=…
  ⑤ POST https://qwenwork.cn/auth/oauth/token
       grant_type=authorization_code&code&client_id&redirect_uri&code_verifier
     **无 client_secret**（public client；实测无效 code 返回 400 invalid_grant，
     说明 client_id/参数形状被接受，而非 unauthorized_client）
     → access_token（HS256 JWT，iss=qwenwork.cn，sub=user_id，username=昵称）
       + refresh_token + expires_in

⚠ 三条不可混淆的事实（同族平台踩过的坑）：
  · 设备码 grant 被关：POST /oauth2/device/auth → 400「does not have the
    'urn:ietf:params:oauth:grant-type:device_code' grant」→ 必须走 authorization_code。
  · 老 Qoder 设备流路径在千问办公不存在：/device/selectAccounts 与 /users/sign-in
    实测 404（网站已迁到 /signin），故不复用 oauth_qoder。
  · refresh_token 轮换式一次性：换新必须落盘；且 web 颁发的 RT 走 /auth/oauth/token，
    客户端导入的 RT 走 /api/v1/deviceToken/refresh —— 两条链由凭据里的 refresh_kind 区分。
"""
import base64
import hashlib
import http.server
import json
import secrets
import threading
import time
import urllib.parse

try:
    import requests
except ImportError:
    requests = None

from oauth_common import (
    _JOBS, _OFFSCREEN_ARGS, _click_text, _job_lock, _new_job,
    _pull_window_front, _view,
)
from oauth_shared import _qoder_has_captcha

AUTH_ORIGIN = "https://qwenwork.cn"
AUTHORIZE_PATH = "/oauth2/auth"
TOKEN_PATH = "/auth/oauth/token"
USERINFO_PATH = "/user/info"
CLIENT_ID = "qwenwork-desktop-app"
SCOPE = "openid offline_access qwen_work"
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) QwenWorkCN/2.1.0 Chrome/120.0.0.0 Safari/537.36")
JOB_TTL = 620          # 与 trae 一致：10 分钟够收码 + 拖滑块

_SEND_TEXTS = ["获取验证码", "重新获取", "发送验证码"]
_LOGIN_TEXTS = ["登录", "登 录"]
_CONTINUE_TEXTS = ["继续", "授权", "同意授权", "确认授权", "允许", "同意", "确认"]


# ───────────────────────── 纯函数（便于单测）─────────────────────────
def pkce_pair():
    """返回 (verifier, challenge)：base64url 无填充，对齐 RFC 7636 + 客户端实现。"""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(48)).rstrip(b"=").decode("ascii")
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


def build_authorize_url(port, challenge, state):
    q = {
        "client_id": CLIENT_ID,
        "response_type": "code",
        "redirect_uri": "http://127.0.0.1:%d/oauth/callback" % int(port),
        "scope": SCOPE,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "state": state,
    }
    return AUTH_ORIGIN + AUTHORIZE_PATH + "?" + urllib.parse.urlencode(q)


def jwt_claims(token):
    """解 JWT payload（不验签，仅取身份）。非 JWT 返回 {}。"""
    parts = str(token or "").split(".")
    if len(parts) != 3:
        return {}
    body = parts[1] + "=" * (-len(parts[1]) % 4)
    try:
        j = json.loads(base64.urlsafe_b64decode(body.encode("ascii")))
        return j if isinstance(j, dict) else {}
    except Exception:
        return {}


def _pick(j, keys):
    """顶层优先，其次 data 包裹层（该网关多数接口是 {"code":"ok","data":{...}}）。"""
    if not isinstance(j, dict):
        return ""
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    for src in (j, d):
        for k in keys:
            v = src.get(k)
            if v not in (None, ""):
                return v
    return ""


def normalize_token(j):
    """把 token 端点响应归一成 grant。缺 access_token 视为失败。"""
    if not isinstance(j, dict):
        return None
    tok = str(_pick(j, ("access_token", "token", "device_token")) or "").strip()
    if not tok:
        return None
    cl = jwt_claims(tok)
    try:
        ttl = int(float(_pick(j, ("expires_in", "expiresAt", "expires_at")) or 0))
    except (TypeError, ValueError):
        ttl = 0
    exp = str(cl.get("exp") or "")
    expires_at = ""
    if exp.isdigit():
        expires_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(exp)))
    elif ttl > 0:
        expires_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + ttl))
    return {
        "access_token": tok,
        "refresh_token": str(_pick(j, ("refresh_token", "refreshToken")) or "").strip(),
        "expires_in": ttl or None,
        "expires_at": expires_at,
        "token_type": str(_pick(j, ("token_type",)) or "Bearer"),
        "user_id": str(cl.get("user_id") or cl.get("sub") or ""),
        "name": str(cl.get("username") or cl.get("name") or ""),
        "email": str(cl.get("email") or ""),
        "refresh_kind": "oauth",
    }


def exchange_code(code, verifier, redirect_uri, timeout=25):
    """用授权码换令牌。返回 (ok, grant_or_error_msg)。"""
    if requests is None:
        return False, "缺少依赖 requests，请先 pip install requests"
    data = {
        "grant_type": "authorization_code",
        "code": str(code or "").strip(),
        "client_id": CLIENT_ID,
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
        "scope": SCOPE,
    }
    try:
        r = requests.post(AUTH_ORIGIN + TOKEN_PATH, data=data, timeout=timeout,
                          headers={"User-Agent": UA, "Accept": "application/json",
                                   "Content-Type": "application/x-www-form-urlencoded"})
    except Exception as e:
        return False, "兑换令牌时网络异常：%s" % str(e)[:140]
    try:
        j = r.json()
    except Exception:
        return False, "令牌端点返回非 JSON（HTTP %s）：%s" % (r.status_code, r.text[:160])
    grant = normalize_token(j)
    if r.status_code == 200 and grant:
        return True, grant
    err = (j or {}).get("error_description") or (j or {}).get("error") or str(j)[:160]
    return False, "兑换令牌失败（HTTP %s）：%s" % (r.status_code, err)


def fetch_identity(token, timeout=15):
    """GET /user/info 取昵称与绑定手机（脱敏），失败返回 {}。"""
    if requests is None or not token:
        return {}
    try:
        r = requests.get(AUTH_ORIGIN + USERINFO_PATH, timeout=timeout,
                         headers={"Authorization": "Bearer " + token,
                                  "User-Agent": UA, "Accept": "application/json"})
        j = r.json()
        d = (j or {}).get("data") or {}
        ph = d.get("phone") if isinstance(d.get("phone"), dict) else {}
        return {"name": str(d.get("nickname") or ""),
                "email": str(d.get("email") or ""),
                "phone": str(ph.get("number") or "")}
    except Exception:
        return {}


# ───────────────────────── 页面操作 ─────────────────────────
def _tick_agreements(page):
    """勾上两个必勾项（①共享账号信息给阿里云 ②服务协议）。

    实测 DOM（2026-12-01）：Radix 风格 —— <label for=_r_N_><button role="checkbox"
    aria-checked="false" data-state="unchecked">，真正的勾选态在 **button** 上，
    内层隐藏 input 只是表单占位：
      · 直接 input.check() / JS click() 都无效（React 不受控）
      · 点 button[role=checkbox] 或 label 才能翻转（实测 → inputs 变 checked、按钮解锁）
    """
    changed = False
    try:
        btns = page.locator("button[role=checkbox]")
        n = min(btns.count(), 4)
        for i in range(n):
            try:
                bt = btns.nth(i)
                if not bt.is_visible(timeout=400):
                    continue
                if (bt.get_attribute("aria-checked") or "").lower() == "true" \
                        or (bt.get_attribute("data-state") or "") == "checked":
                    continue
                bt.click(timeout=1500)
                changed = True
            except Exception:
                continue
    except Exception:
        pass
    if changed:
        return True
    # 兜底：老式原生 checkbox（页面若改回普通 input）
    try:
        boxes = page.locator("input[type=checkbox]")
        for i in range(min(boxes.count(), 4)):
            try:
                b = boxes.nth(i)
                if b.is_visible(timeout=300) and not b.is_checked():
                    b.check(timeout=1200, force=True)
                    changed = True
            except Exception:
                continue
    except Exception:
        pass
    return changed


def _agreed(page):
    """两个勾选框是否都已勾上（判据取 button 的 aria-checked）。"""
    try:
        btns = page.locator("button[role=checkbox]")
        st = [(btns.nth(i).get_attribute("aria-checked") or "") for i in range(btns.count())]
        return bool(st) and all(s.lower() == "true" for s in st)
    except Exception:
        return False


def _fill_phone(page, phone):
    for sel in ("#login-phone", "input[type=tel]", "input[placeholder*='手机']"):
        try:
            loc = page.locator(sel).first
            if loc.count() and loc.is_visible(timeout=800):
                loc.fill(phone, timeout=4000)
                return True
        except Exception:
            continue
    return False


def _fill_code(page, code):
    for sel in ("#login-code", "input[placeholder*='验证码']", "input[name*='code']"):
        try:
            loc = page.locator(sel).first
            if loc.count() and loc.is_visible(timeout=800):
                loc.fill(str(code), timeout=3000)
                return True
        except Exception:
            continue
    return False


def _click_send(page):
    return _click_text(page, _SEND_TEXTS, timeout=2500)


def _click_login(page):
    """点「登录」。文案可能是「登录」或带空格的「登 录」。"""
    for t in _LOGIN_TEXTS:
        try:
            page.get_by_role("button", name=t, exact=True).first.click(timeout=2000)
            return True
        except Exception:
            pass
    try:
        page.locator("button:has-text('登录')").first.click(timeout=2000)
        return True
    except Exception:
        return _click_text(page, _LOGIN_TEXTS, timeout=2000)


def _login_form_present(page):
    try:
        return page.locator("#login-code, input[placeholder*='验证码']").first.is_visible(timeout=600)
    except Exception:
        return False


class _CB(http.server.BaseHTTPRequestHandler):
    """本地回调：只接 /oauth/callback，把查询参数塞进 self.server.result。"""
    def do_GET(self):
        try:
            q = dict(urllib.parse.parse_qsl(
                urllib.parse.urlparse(self.path).query, keep_blank_values=True))
            self.server.result.update(q)
            self.server.result["_path"] = self.path.split("?")[0]
        except Exception:
            pass
        body = ("<html><body style=\"font-family:system-ui;padding:40px\">"
                "<h3>千问办公登录已完成</h3><p>可以关闭此窗口，回到看板。</p></body></html>")
        buf = body.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(buf)))
        self.end_headers()
        self.wfile.write(buf)

    def log_message(self, *a):
        pass


def _start_cb_server():
    """随机端口回调服务（对齐客户端 listen(0)），返回 (srv, port) 或 (None, 0)。"""
    for _ in range(12):
        try:
            srv = http.server.HTTPServer(("127.0.0.1", 0), _CB)
            return srv, srv.server_address[1]
        except OSError:
            continue
    return None, 0


# ───────────────────────── 入口 ─────────────────────────
def start_qwenwork_sms_job(phone, name, on_success):
    """看板输入手机号 →（窗口代填 + 代发码）→ 回填验证码 → 自动换令牌落盘。"""
    raw = str(phone or "")
    if "*" in raw:
        return False, ("该账号记录的是脱敏手机号（%s），完整号码未保存过——"
                       "请手动输入 11 位手机号后重新登录" % raw), None
    ph = "".join(ch for ch in raw if ch.isdigit())
    if len(ph) != 11:
        return False, "请填写 11 位手机号（当前：%s）" % (ph or "空"), None

    flow = {"user_code": "", "verify_url": "", "expires_in": JOB_TTL,
            "interval": 2, "platform": "qwenwork", "sub": None}
    job = _new_job("qwenwork", flow)
    job.update(mode="sms", phone=ph, name=name or "",
               hint="窗口会自动填手机号并发码；你只需在看板填短信验证码")
    with _job_lock:
        _JOBS[job["job"]] = job
    threading.Thread(target=_run_qwenwork_sms_job,
                     args=(job, ph, name, on_success), daemon=True).start()
    return True, "已发起千问办公短信登录", _view(job)


def _run_qwenwork_sms_job(job, phone, name, on_success):
    result = {}
    srv, port = _start_cb_server()
    if srv is None:
        job.update(status="done", finished=True, ok=False,
                   result="无法在本机开启回调监听端口，请稍后重试。")
        return
    srv.result = result
    job["callback_port"] = port
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    verifier, challenge = pkce_pair()
    state = secrets.token_urlsafe(16)
    redirect_uri = "http://127.0.0.1:%d/oauth/callback" % port
    auth_url = build_authorize_url(port, challenge, state)
    job["callback_url"] = redirect_uri
    browser = None
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=False, args=_OFFSCREEN_ARGS)
            ctx = browser.new_context(locale="zh-CN",
                                      viewport={"width": 560, "height": 840})
            page = ctx.new_page()
            job["status"] = "opening"
            job["result"] = "已打开千问办公登录窗口，正在加载…"
            page.goto(auth_url, wait_until="domcontentloaded", timeout=60000)

            form_ok = False
            for _ in range(25):
                if _login_form_present(page):
                    form_ok = True
                    break
                page.wait_for_timeout(600)

            if not form_ok:
                _pull_window_front(ctx)
                job.update(sms_sent=False, need_code=False,
                           result="登录页没渲染出表单（可能改版），已把窗口拉回屏幕，"
                                  "请在窗口里手动完成登录，看板会自动接住回调。")
            else:
                page.wait_for_timeout(500)
                _tick_agreements(page)
                if not _agreed(page):
                    # 勾选框点不动（改版/被遮挡）→ 拉窗口让人工勾，别卡在这一步
                    _pull_window_front(ctx)
                    job["result"] = "请先在窗口里勾选这两个同意项（窗口已拉回屏幕）。"
                filled = _fill_phone(page, phone)
                if not filled:
                    _pull_window_front(ctx)
                    job["result"] = "没找到手机号输入框，已把窗口拉回屏幕，请手动填写。"
                else:
                    page.wait_for_timeout(300)
                    if not _agreed(page):
                        _tick_agreements(page)
                    sent = _click_send(page)
                    if not sent:
                        _pull_window_front(ctx)
                        job.update(result="手机号已填入，但没点到「获取验证码」——"
                                          "请在窗口里手动点一下（窗口已拉回屏幕）。")
                    cap = False
                    for _ in range(10):
                        page.wait_for_timeout(500)
                        if _qoder_has_captcha(ctx):
                            cap = True
                            _pull_window_front(ctx)
                            break
                    job.update(status="waiting_code", sms_sent=bool(sent),
                               need_code=True, captcha=cap,
                               result=("窗口弹出了滑块/图片验证码，请先拖动完成（窗口已拉到屏幕中央）。"
                                       if cap else
                                       "验证码已发送 📩 请在下方填入短信验证码"
                                       if sent else
                                       "请先在窗口里点「获取验证码」，再回来填短信验证码"))

            deadline = time.time() + JOB_TTL
            submitted_at = 0.0
            while time.time() < deadline:
                # ① 提交（或重试）验证码
                code = job.get("code")
                if form_ok and code and str(code) != str(job.get("_code_filled")):
                    if not _agreed(page):
                        _tick_agreements(page)
                    if _fill_code(page, code):
                        job["_code_filled"] = str(code)
                        if _click_login(page):
                            job.update(code_submitted=True, need_code=False,
                                       status="submitting", result="已提交验证码，正在登录…")
                            submitted_at = time.time()
                        else:
                            _pull_window_front(ctx)
                            job["result"] = "验证码已填入，但没点到「登录」，请手动点一下。"
                    else:
                        _pull_window_front(ctx)
                        job["result"] = "没找到验证码输入框，请在窗口里手动输入。"
                # ② 提交后 8 秒表单还在 → 多半是协议没勾（按钮灰着）→ 补勾重试一次
                if (submitted_at and not job.get("_agree_retried")
                        and time.time() - submitted_at > 8 and _login_form_present(page)):
                    job["_agree_retried"] = True
                    _tick_agreements(page)
                    if _click_login(page):
                        job["result"] = "登录没动静，已补勾协议并重试…"
                # ③ 已过登录阶段：若出现授权确认页，代点
                if not _login_form_present(page):
                    if _click_text(page, _CONTINUE_TEXTS, timeout=900):
                        job["result"] = "已代点授权确认，正在接住回调…"
                # ④ 回调是否已到
                if result.get("code") or result.get("error"):
                    break
                if page.url.startswith("http://127.0.0.1:%d" % port):
                    q = dict(urllib.parse.parse_qsl(
                        urllib.parse.urlparse(page.url).query, keep_blank_values=True))
                    result.update(q)
                    break
                page.wait_for_timeout(800)

            # 兜底：窗口可能已被用户关掉，再读一次回调
            if not result.get("code") and page.url.startswith("http://127.0.0.1:%d" % port):
                result.update(dict(urllib.parse.parse_qsl(
                    urllib.parse.urlparse(page.url).query, keep_blank_values=True)))

            if not result.get("code"):
                job["callback_keys"] = sorted(k for k in result if not k.startswith("_"))
                if result.get("error"):
                    job.update(status="done", finished=True, ok=False,
                               result="授权被拒绝或不匹配：%s" % str(result.get("error"))[:120])
                else:
                    job.update(status="done", finished=True, ok=False,
                               result="等待登录超时，没拿到授权码。请重新发起。")
                return
            if result.get("state") and result.get("state") != state:
                job.update(status="done", finished=True, ok=False,
                           result="回调 state 不匹配（可能被其它登录窗口串了号），请重新发起。")
                return

            job.update(status="exchanging", result="已拿到授权码，正在兑换令牌…")
            ok, grant = exchange_code(result["code"], verifier, redirect_uri)
            if not ok:
                job.update(status="done", finished=True, ok=False, result=grant)
                return
            # 令牌里通常已带昵称/邮箱；补一次 /user/info 拿脱敏手机号（失败不影响登录）
            info = fetch_identity(grant["access_token"])
            if info.get("name") and not grant.get("name"):
                grant["name"] = info["name"]
            if info.get("phone"):
                grant["phone"] = info["phone"]
            try:
                saved_ok, use, msg = on_success(grant)
            except Exception as e:
                job.update(status="done", finished=True, ok=False,
                           result="保存凭据失败：%s" % str(e)[:140])
                return
            if not saved_ok:
                job.update(status="done", finished=True, ok=False, result=msg)
                return
            job.update(status="done", finished=True, ok=True,
                       result=msg or ("登录成功，已保存账号「%s」" % use))
    except Exception as e:
        job.update(status="done", finished=True, ok=False,
                   result="登录流程异常：%s" % str(e)[:160])
    finally:
        try:
            if browser is not None:
                browser.close()
        except Exception:
            pass
        try:
            srv.shutdown()
        except Exception:
            pass
