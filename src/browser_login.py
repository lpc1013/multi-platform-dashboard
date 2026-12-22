# -*- coding: utf-8 -*-
"""
受控浏览器辅助登录（可选依赖：playwright）
═════════════════════════════════════════════════════════════════════════
为什么需要它：
  部分平台没有对本地脚本开放的「短信验证码」登录接口，它们的登录态本质是
  「网页端登录后的 cookie」。这里改用「受控浏览器」方案：后端拉起一个可见的
  Chromium，用户在真实登录页用手机验证码完成登录，我们自动抓取登录后的凭据并落盘。

  · lingxi：打开 account.wps.cn → WPS（手机号+短信验证码）登录 → 抓 wps_sid

  为什么【没有】DuMate 的浏览器登录入口（用户反馈后已删除）：
  百度搭子 DuMate **没有网页版**，只有桌面客户端；登录时走的是「客户端内嵌的
  百度 passport 网页视图」，登录态落在 dumate 域会话里。独立浏览器打开 dumate.cn
  只能看到「下载客户端」页，拿不到 dumate 域会话——早期版本那个入口是死链。
  所以 DuMate 的可靠路径是「从本地客户端导入」（解密桌面端 Cookie，含 BDUSS），
  而不是浏览器登录。

playwright 仅在调用本模块时才 import，未安装不影响看板其余功能；
普通「粘贴 token/cookie」/「从本地客户端导入」添加方式也不依赖它。

注：MiniMax / ZCode / Qoder 走各自的 OAuth 设备码（看板内「一键登录」），
不在这里——它们的登录页是各平台真实授权页（account.minimax.cn /
zcode.z.ai / qoder.cn），与桌面端同源，比受控浏览器抓 cookie 更稳。
"""
import json
import math
import os
import random
import re
import time

# ── WorkBuddy AI（国际版）：网页 OAuth 登录 ────────────────────────────────
# 流程（2026-10-19 实测打通）：
#   /login/?platform=website&state=2&product=workbuddy
#     → Keycloak SSO（Google / GitHub / X）→ /login/select
#     → SPA 调 GET /console/login/enterprise?state=2
#     → 响应体 {"data":{"accessToken":..,"refreshToken":..,"expiresIn":..}}
# 注意：/v3/config 是公开接口，拿它验证会假阳性；必须用鉴权接口
#      POST /v2/billing/meter/get-user-resource（code=0 才算真可用）。
WBAI_LOGIN_URL = "https://www.workbuddy.ai/login/?platform=website&state=2&product=workbuddy"
WBAI_RES_URL = "https://www.workbuddy.ai/v2/billing/meter/get-user-resource"
WBAI_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}")
WBAI_HEAD = {"Content-Type": "application/json",
             "Accept": "application/json, text/plain, */*",
             "X-Domain": "https://www.workbuddy.ai", "X-Product": "SaaS",
             "X-Env-ID": "production",
             "User-Agent": "VSCode/1.119.0 WorkBuddy/4.9.29177644"}


def _install_hint():
    return ("缺少 playwright，无法使用浏览器登录。请先安装：\n"
            "  pip install playwright\n"
            "  playwright install chromium\n"
            "（仅浏览器登录功能需要；也可直接「粘贴 token/cookie」或「从本地客户端导入」添加）")


def _cookie_named(context, name):
    """跨域抓取某个名字的 cookie 值（WPS 的 wps_sid 可能在 .wps.cn / account.wps.cn 等域）。"""
    try:
        for c in context.cookies():
            if c.get("name") == name and c.get("value"):
                return c["value"]
    except Exception:
        pass
    return None


def _build_cookie_string(cookies, domains):
    """从 cookie 列表里挑出属于指定域的，拼成 'a=b; c=d' 串（去重保序）。

    纯函数（不依赖 playwright），便于单测。domains 按 endswith 匹配，
    故 ".doubao.com" 能同时命中 ".doubao.com" 与 "www.doubao.com"。
    """
    out = []
    seen = set()
    for c in cookies:
        dom = (c.get("domain") or "").lower()
        if not any(dom == d or dom.endswith(d) for d in domains):
            continue
        if not c.get("value"):
            continue
        kv = "%s=%s" % (c["name"], c["value"])
        if kv not in seen:
            seen.add(kv)
            out.append(kv)
    return "; ".join(out)


def _cookie_string_for_domains(context, domains):
    """包一层 context.cookies() 的安全调用（供浏览器登录主循环使用）。"""
    try:
        return _build_cookie_string(context.cookies(), domains)
    except Exception:
        return ""


# 各平台浏览器登录配置：新增平台只需加一项，不必再写一份几乎相同的函数
#   capture:
#     "single" —— 抓单个命名 cookie（如 wps_sid），记为该字段值
#     "full"   —— 抓整条 Cookie 串（如豆包 sessionid 体系），登录标志 cookie
#                 落地后才算数，取指定域下全部 cookie 拼成 'a=b; c=d'
#   login_cookie: 登录成功的标志 cookie 名（"full" 模式用；兼容其 _ss 变体）
#   domains: "full" 模式取哪些域的 cookie（按 endswith 匹配）
_BROWSER_LOGIN_CFG = {
    "lingxi": {
        "url": "https://account.wps.cn/",
        "tip": "WPS（手机号 + 短信验证码）",
        "capture": "single",         # 抓单个命名 cookie（wps_sid）
        "locale": "zh-CN",
        "cookie_name": "wps_sid",
        "ok_msg": "已抓取并保存 WPS 灵犀登录态（wps_sid）",
    },
    # 豆包：弹可见浏览器 → 用户在真实登录页手动登录（看板**不代点**任何按钮）
    #   → 检测 sessionid / sessionid_ss 落地 → 抓整条 Cookie 串落盘。
    #   与普通「粘贴 Cookie」等价，但省去用户 F12 复制；全程手动，规避滑块风控。
    "doubao": {
        "url": "https://www.doubao.com/chat/",
        "tip": "豆包（手机号 + 验证码 / 扫码，全程你手动操作）",
        "capture": "full",           # 抓整条 Cookie 串
        "locale": "zh-CN",
        "login_cookie": "sessionid", # 落地即视为已登录（兼容 sessionid_ss）
        "domains": [".doubao.com", "doubao.com", "www.doubao.com"],
        "deadline": 360,             # 手动登录给足时间
        "ok_msg": "已抓取并保存豆包登录态（Cookie）",
    },
}


# ── 浏览器签到兜底（2026-10-22 增补）──────────────────────────────────────
# 背景：豆包 REST API 在 shark_admin 反爬下对自动化请求返回 710022002 / 滑块
# 验证码（DoubaoCLI、doubao2api 均有记载），纯 HTTP 签到不稳。但「在已登录的
# 浏览器会话里访问签到页」却能稳定领奖（doubao-manager 的 checkinType:'visit'
# 即「访问即得」）。故签到采用「API 主 + 浏览器兜底」：平台适配器先试 HTTP
# API，失败再降级到这里——注入已保存的登录 Cookie 打开签到页，检测到成功文案
# 即算领到（必要时按用户授权自动点「签到」按钮）。
_BROWSER_CHECKIN_CFG = {
    "doubao": {
        "url": "https://www.doubao.com/pc/agent-explore",
        "domains": [".doubao.com", "doubao.com", "www.doubao.com"],
        "locale": "zh-CN",
        # 成功判定：页面 DOM 出现以下任一文案（截图已确认「签到成功，获得 200 额度」）
        "success_texts": ["签到成功", "已签到", "领取成功", "200 额度", "今日已签"],
        # 若页面有「签到」按钮且尚未自动发奖，则自动点（用户已授权自动点）
        "click_texts": ["签到", "立即签到", "去签到", "马上签到", "点击签到"],
        "deadline": 120,
        "ok_msg": "浏览器访问豆包 agent-explore 已完成签到（200 额度）",
    },
}


_MANUAL_CLAIM_CFG = {
    "raccoon": {
        "label": "商汤小浣熊",
        "url": "https://xiaohuanxiong.com/work/home?lang=zh",
        "domains": [".xiaohuanxiong.com", "xiaohuanxiong.com"],
        "locale": "zh-CN",
        "deadline": 600,
        "ok_msg": "已打开商汤小浣熊领取页（浏览器窗口保持打开；首页顶部点「领取积分」拖滑块完成即可）",
    },
}


def _parse_cookie_pairs(cookie_str):
    """'a=b; c=d' → [('a','b'),('c','d')]。纯函数，便于单测。"""
    out = []
    for part in (cookie_str or "").split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        out.append((k.strip(), v.strip()))
    return out


def _build_checkin_cookies(pairs, domains):
    """把 cookie 键值对展开成 playwright add_cookies 所需的 dict 列表
    （每个域一份）。纯函数。"""
    cookies = []
    for k, v in pairs:
        if not k:
            continue
        for d in (domains or []):
            cookies.append({"name": k, "value": v, "domain": d, "path": "/"})
    return cookies


def _contains_any(text, subs):
    """纯函数：text 是否包含 subs 中任一子串。"""
    t = text or ""
    return any(s and s in t for s in subs)


def browser_checkin(platform, cookie, progress=None):
    """注入已保存的登录 Cookie 打开签到页，检测成功文案（必要时自动点「签到」）。

    progress(status, text)：可选进度回传，status ∈ {opening,clicking,capturing,error}
    返回 (ok:bool, msg:str, cred:str|None)
    """
    cfg = _BROWSER_CHECKIN_CFG.get(platform)
    if not cfg:
        return False, "该平台暂不支持浏览器签到（仅 %s）" % "、".join(_BROWSER_CHECKIN_CFG), None
    pairs = _parse_cookie_pairs(cookie)
    if not pairs:
        return False, "未配置 Cookie，无法注入登录态", None
    ck = _build_checkin_cookies(pairs, cfg.get("domains"))
    if not ck:
        return False, "Cookie 解析为空，无法注入登录态", None

    try:
        from playwright.sync_api import sync_playwright  # noqa
    except Exception:
        return False, _install_hint(), None

    if progress:
        progress("opening", "已打开浏览器，正在注入登录态并访问签到页…")
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=False,
                args=["--disable-blink-features=AutomationControlled"])
            ctx = browser.new_context(**({"locale": cfg["locale"]} if cfg.get("locale") else {}))
            try:
                ctx.add_cookies(ck)
            except Exception as e:
                try:
                    browser.close()
                except Exception:
                    pass
                return False, "注入 Cookie 失败：" + str(e)[:120], None
            page = ctx.new_page()
            try:
                page.goto(cfg["url"], wait_until="domcontentloaded", timeout=30000)
            except Exception:
                pass  # 页面可能重定向/有壳，继续轮询

            deadline = time.time() + (cfg.get("deadline") or 120)
            clicked = False
            ok = False
            while time.time() < deadline:
                html = _safe_html(page)
                if _contains_any(html, cfg["success_texts"]):
                    ok = True
                    break
                if not clicked and not _contains_any(html, ["签到成功", "已签到"]):
                    if _click_signin_btn(page, cfg["click_texts"]):
                        clicked = True
                        if progress:
                            progress("clicking", "已点击签到按钮，等待领取…")
                time.sleep(2)

            try:
                browser.close()
            except Exception:
                pass
            if ok:
                if progress:
                    progress("capturing", "检测到签到成功")
                return True, cfg["ok_msg"], None
            return False, "浏览器访问签到页超时，未检测到签到成功文案（请手动确认）", None
    except Exception as e:
        return False, "浏览器签到异常：" + str(e)[:160], None


def manual_browser_claim(platform, tokens, progress=None, auto_slider=False):
    """用已保存的登录态（cookie 名→值）打开平台的「手动领取」页面，交给用户自己操作。

    与 browser_checkin（自动点按钮并判定成功）不同：这里**只注入登录态并打开页面**，
    不代点任何按钮。浏览器窗口保持打开，用户签完关闭即可——由服务端线程持有，
    不阻塞请求线程。

    auto_slider=True 时为**多等一会儿**：探测到阿里云滑块（#nc_1_n1z / 阿里 2.0
    把手）自动按拟人轨迹拖到底（见 auto_drag_slider 注释：纯 CDP 鼠标事件，
    不改风控参数），失败/超时则安静退回手动，不影响用户自己拖。

    tokens: {"xhx_token": "..."} 之类的单 cookie 名→值；或 --同名-- 整串亦可
    返回 (ok, msg, url_or_None)
    """
    cfg = _MANUAL_CLAIM_CFG.get(platform)
    if not cfg:
        return False, "该平台暂不支持手动领取页（仅 %s）" % "、".join(_MANUAL_CLAIM_CFG), None
    url = cfg["url"]
    tokens = {k: v for k, v in (tokens or {}).items() if k and v}
    if not tokens:
        return False, "未配置 %s 登录态，无法打开领取页" % cfg.get("label", platform), None
    try:
        from playwright.sync_api import sync_playwright  # noqa
    except Exception:
        return False, _install_hint(), None

    cookies = []
    for k, v in tokens.items():
        for d in cfg["domains"]:
            cookies.append({"name": k, "value": str(v), "domain": d, "path": "/"})

    if progress:
        progress("opening", "已打开浏览器并注入登录态，正在打开领取页…")
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=False,
                args=["--disable-blink-features=AutomationControlled"])
            ctx = browser.new_context(locale=cfg.get("locale", "zh-CN"))
            try:
                ctx.add_cookies(cookies)
            except Exception as e:
                try:
                    browser.close()
                except Exception:
                    pass
                return False, "注入 Cookie 失败：" + str(e)[:120], None
            page = ctx.new_page()
            try:
                page.goto(url, wait_until="domcontentloaded", timeout=40000)
            except Exception:
                pass
            if progress:
                progress("ready", "领取页已打开，正在等待「领取积分」入口/滑块…")
            # auto_slider：等页面加载 →（必要时）点「领取积分」→ 等滑块 → 拟人拖过
            # 成功即关掉独占浏览器（2026-12-22 用户要求：签完就关，别留着窗口）；
            # 失败/超时才把窗口留给用户手动补操作（最长到 deadline）。
            _auto_ok = False
            if auto_slider:
                try:
                    time.sleep(3.0)          # 等首页 JS 渲染完（顶部「领取积分」入口）
                    _ok, _stage = auto_claim_slider(page, progress=progress)
                    _auto_ok = bool(_ok)
                    if progress:
                        progress("slider_done", "自动拖滑块结束（%s）%s"
                                 % ("成功" if _ok else "未成功",
                                    "，已自动关闭浏览器窗口" if _ok else "，窗口保持打开可手动补操作或关闭"))
                except Exception as e:
                    if progress:
                        progress("slider_err", "自动拖滑块异常（可手动拖）：%s" % str(e)[:100])
            if _auto_ok:
                # 成功：留 1.5s 让页面把"已领取"状态刷出来（也避免立刻关窗触发上游取消），再关
                try:
                    time.sleep(1.5)
                except Exception:
                    pass
                try:
                    browser.close()
                except Exception:
                    pass
                return True, "小浣熊每日积分已领取（自动拖滑块成功，浏览器已关闭）", url
            # 未成功：让浏览器窗口保持到用户关闭（最长 10 分钟）；
            # 用户关掉窗口后循环自然结束。不阻塞 HTTP 请求线程（调用方在后台线程跑）。
            deadline = time.time() + (cfg.get("deadline") or 600)
            while time.time() < deadline:
                alive = True
                try:
                    alive = len(browser.contexts) > 0
                except Exception:
                    alive = False
                if not alive:
                    break
                time.sleep(2)
            try:
                browser.close()
            except Exception:
                pass
        return True, cfg.get("ok_msg", "已打开手动领取页"), url
    except Exception as e:
        return False, "打开手动领取页异常：" + str(e)[:160], None


def claim_via_browser(platform, tokens, progress=None):
    """「一键签到」统一入口（2026-12-22 用户定案：小浣熊一键签到只有一个签到接口）。

    = 用已存登录态拉起浏览器 → 自动点领取入口 → 拟人拖滑块 → 成功即关窗；
    失败/超时把窗口留给用户手动拖（deadline 内）。所有平台的一键签到都走这里，
    不再各写各的（原 manual_browser_claim 保留为同一实现的手动变体）。
    返回 (ok, msg, url)。
    """
    return manual_browser_claim(platform, tokens, progress=progress, auto_slider=True)


# ───────────────────────── 滑块自动拖动（auto_slider）─────────────────────────
# 根据 GitHub 社区实测（zujuan 阿里云滑块方案、slider-captcha-lab、aliyun-captcha-auto-slide）：
#   1) 阿里云「请按住滑块，拖动到最右边」**无缺口**，答案就是拖到轨道最右：distance =
#      track.width - handle.width（标准 300-42=258px，不可写死 300）。
#   2) 事件必须可信：JS 合成的 MouseEvent isTrusted=false 会被判死，必须走内核
#      输入管线（Playwright page.mouse.* 底层就是 CDP Input.dispatchMouseEvent）。
#   3) 页面必须有焦点：给页面 Emulation.setFocusEmulationEnabled(true) 并先空白处
#      点一下，再在把手附近做 hover 小位移；拖之前"试推 8px"看填充条/把手是否动，
#      不动就松手重按（最多 3 次）。
#   4) 轨迹：拟人化——先急后缓再收尾、y 轴小幅抖动、偶发微停顿、末段顶右墙 2~5px
#      再回正，顺手点一下（防滑）；拖后 0.4~0.8s 再松手。**不等每帧 CDP 回执**
#      （page.mouse.move 内部已做异步，但同步 API 的 wait 可省则省）。
#   5) 失败处理：页面回到正常态（滑块消失/出现"验证通过"）即判成功；若滑块还在，
#      等它复位（~0.8s）后用新轨迹重试，最多 3 次；仍不行则放弃，安静留给用户手动。
# 已知坑：页面被切走、被遮挡、浏览器窗口最小化 → 内核会静默丢 mousePressed；
# 本机 WeChat/其它窗口在前台时，窗口强制拉前 + 焦点仿真可缓解，但不能保证 100%。
def human_track(distance, rng=None):
    """生成拟人拖动轨迹：[(dx, dy), ...] 增量列表；dx 之和 == distance（浮点）。

    纯函数（rng 可注入便于单测）。形状：
      - 0~12% 慢起步（约 6 帧）
      - 12%~55% 加速（峰值速度约在 40% 进度）
      - 55%~85% 减速
      - 85%~100% 微调逼近（步长很小），末端有 1~2 帧 ~0.4px 抖动
      - y 轴：随机小漂移 ±2px + 轻微趋势
      - 末尾可能有一次很小回拉（2~4px 效果，由调用方在松手前做）
    """
    r = rng or random
    if distance <= 0:
        return []
    frames = []
    n = int(r.uniform(58, 92))                 # 总帧数：60fps 下约 1.0~1.6s
    # 进度曲线：先慢-加速-减速-微调（分段三次贝塞尔近似）
    curve = []
    for i in range(n + 1):
        t = i / n
        if t < 0.12:
            p = (t / 0.12) * 0.08                      # 慢起步
        elif t < 0.55:
            u = (t - 0.12) / 0.43
            p = 0.08 + 0.47 * (u * u * (3 - 2 * u))    # 加速段
        elif t < 0.85:
            u = (t - 0.55) / 0.30
            p = 0.55 + 0.40 * (1 - (1 - u) ** 2)       # 减速段
        else:
            u = (t - 0.85) / 0.15
            p = 0.95 + 0.05 * u                         # 微调逼近
        curve.append(p)
    y_off = r.uniform(-1.6, 1.6)
    y_trend = r.uniform(-1.2, 1.2)
    prev_x = 0.0
    for i in range(1, n + 1):
        target = curve[i] * distance
        # 单帧位移上限（防一帧跳太远被风控怀疑）；最后微调段允许 0.4px 级
        dx = target - prev_x
        if i < n - 4:
            dx = min(dx, 14.0)
        dx = max(dx, 0.35) if i <= n - 3 else dx
        prev_x += dx
        # y：随机游走（偶尔停顿抖动）
        y_off += r.uniform(-0.9, 0.9) + y_trend * 0.04
        y_off = max(-2.6, min(2.6, y_off))
        frames.append((dx, y_off))
    # 加 6~12 帧的收尾微调（dx≈0.15~0.4，y 抖 ±0.5）模拟"松手前手指停一拍"
    for _ in range(r.randint(6, 12)):
        frames.append((r.uniform(-0.05, 0.35), r.uniform(-0.5, 0.5)))
    # 误差平摊：保证总位移精确等于 distance
    s = sum(f[0] for f in frames)
    if s > 0:
        k = distance / s
        frames = [(dx * k, dy) for dx, dy in frames]
    return frames


def _slider_dom_info(frame):
    """在当前 frame 里找阿里滑块元素并返回几何信息（浏览器内 eval）。找不到返回 None。

    选择器三级兜底（小浣熊未公开 DOM，不能只靠一套选择器）：
      1) 阿里云 nc 老版： #nc_1_n1z / #nc_1_n1t
      2) 阿里云 2.0 sliding： #aliyunCaptcha-sliding-slider / -body / -left
      3) 启发式： class/id 含 slid 且尺寸像把手(24~80px) 的元素；轨道取把手 parentElement
    """
    js = """() => {
      const vis = (e) => { if (!e) return null; const r = e.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) return null;
        const cs = getComputedStyle(e);
        if (cs.visibility === 'hidden' || cs.display === 'none') return null;
        return {x:r.x, y:r.y, w:r.width, h:r.height}; };
      const pick = (sels) => { for (const s of sels) { try { const e = document.querySelector(s); const g = vis(e); if (g) return Object.assign(g, {sel:s}); } catch(_){} } return null; };
      let handle = pick(['#nc_1_n1z', '#aliyunCaptcha-sliding-slider', '.nc_iconfont.btn_slide',
                         '[class*="slide-btn"]', '[aria-label*="滑块"]', '[class*="slider-handle"]']);
      if (!handle) {
        // 启发式：class/id 含 slid 且宽高都在 24~80px（把手特征，区别于整条轨道）
        const cands = Array.from(document.querySelectorAll('*')).filter(e => {
          const k = ((e.className && e.className.baseVal !== undefined) ? e.className.baseVal : (e.className||'')) + ' ' + (e.id||'');
          if (!/slid/i.test(k)) return false;
          const g = vis(e); return g && g.w >= 24 && g.w <= 80 && g.h >= 24 && g.h <= 80;
        });
        if (cands.length) {
          const g = vis(cands[cands.length - 1]);   // 深层的通常是把手，外层是轨道
          if (g) handle = Object.assign(g, {sel:'heuristic'});
        }
      }
      if (!handle) return null;
      let track = pick(['#nc_1_n1t', '#aliyunCaptcha-sliding-body', '.nc_scale']);
      if (!track) {
        // 兜底：用 handle 的父元素当轨道（父元素明显更宽才是轨道）——启发式/未知结构都走这里
        let hel = null;
        if (handle && handle.sel === 'heuristic') {
          const cs = Array.from(document.querySelectorAll('*')).filter(e => {
            const k = ((e.className && e.className.baseVal !== undefined) ? e.className.baseVal : (e.className||'')) + ' ' + (e.id||'');
            if (!/slid/i.test(k)) return false;
            const g = vis(e); return g && g.w >= 24 && g.w <= 80 && g.h >= 24 && g.h <= 80;
          });
          if (cs.length) hel = cs[cs.length - 1];
        }
        if (!hel) {
          for (const s of ['#nc_1_n1z', '#aliyunCaptcha-sliding-slider', '.nc_iconfont.btn_slide', '[class*="slide-btn"]', '[aria-label*="滑块"]', '[class*="slider-handle"]']) {
            try { const e = document.querySelector(s); if (e) { hel = e; break; } } catch(_){}
          }
        }
        if (hel && hel.parentElement) {
          const g = vis(hel.parentElement);
          if (g && g.w > handle.w * 1.5) track = Object.assign(g, {sel: 'parent'});
        }
      }
      const fill = pick(['#aliyunCaptcha-sliding-left', '.nc_bg', '[class*="sliding-left"]']);
      return {handle, track, fill,
              docW: (document.documentElement || {}).clientWidth || window.innerWidth,
              docH: (document.documentElement || {}).clientHeight || window.innerHeight,
              focused: (document.hasFocus ? document.hasFocus() : true)};
    }"""
    try:
        return frame.evaluate(js)
    except Exception:
        return None


def _find_slider(page):
    """跨所有 frame 找滑块；返回 (frame, info) 或 (None, None)。"""
    for fr in page.frames:
        info = _slider_dom_info(fr)
        if info:
            return fr, info
    return None, None


def slider_drag_distance(handle, track):
    """可拖动距离（纯函数）：轨道右内壁 - 把手宽度 - 把手左边界。

    标准阿里云 nc：轨道 300、把手 42 且左对齐 → 300-42-0 = 258px
    （GitHub 社区实测：不可把 300 当拖动距离，258 才是可用轨道）。
    """
    right = float(track["x"]) + float(track["w"])
    target_left = right - float(handle["w"])
    d = target_left - float(handle["x"])
    return max(0.0, d)


def _drag_one(page, frame, info, progress):
    """在给定 frame 里把滑块从 left 拖到 right（轨道可容纳距离）。返回是否"看起来成功"。"""
    h = info["handle"]
    t = info.get("track") or h
    dist = slider_drag_distance(h, t)
    if dist <= 4:
        return False
    # 记下拖前把手中心（视口坐标）
    cx = h["x"] + h["w"] / 2.0
    cy = h["y"] + h["h"] / 2.0
    if progress:
        progress("slider", "检测到滑块（轨道 %.0f×%.0f，把手 %.0f，可拖 %.0fpx），开始拟人拖动…"
                 % (t["w"], t["h"], h["w"], dist))
    # ① 先做 hover 小位移（真实用户不会瞬间点击，总会先接近）
    try:
        page.mouse.move(max(2.0, cx - 40), cy + random.uniform(-8, 8), steps=1)
        time.sleep(random.uniform(0.05, 0.12))
        page.mouse.move(cx + random.uniform(-6, 6), cy + random.uniform(-3, 3), steps=random.randint(3, 6))
        time.sleep(random.uniform(0.08, 0.18))
    except Exception:
        pass
    # ② 按下 + 试推 8px：看把手/填充条有没有动（防焦点丢失或内核丢 mousePressed）
    page.mouse.move(cx, cy)
    page.mouse.down()
    time.sleep(random.uniform(0.05, 0.12))
    try:
        page.mouse.move(cx + 8, cy + random.uniform(-1.2, 1.2), steps=random.randint(3, 6))
        time.sleep(random.uniform(0.04, 0.09))
    except Exception:
        pass
    moved = True
    try:
        info2 = _slider_dom_info(frame)
        if info2:
            moved = (info2["handle"]["x"] - h["x"]) > 2.0
    except Exception:
        moved = True
    if not moved:
        # 把手没动 → 松手重按（最多 3 次），先点一下页面空白抢焦点
        page.mouse.up()
        time.sleep(random.uniform(0.2, 0.45))
        try:
            page.mouse.click(max(10, cx - 120), max(10, cy - 160))
        except Exception:
            pass
        for _try in range(2):
            page.mouse.move(cx, cy)
            page.mouse.down()
            time.sleep(random.uniform(0.06, 0.15))
            page.mouse.move(cx + 8, cy, steps=4)
            time.sleep(random.uniform(0.05, 0.1))
            info2 = _slider_dom_info(frame)
            if info2 and (info2["handle"]["x"] - h["x"]) > 2.0:
                moved = True
                break
            page.mouse.up()
            time.sleep(random.uniform(0.25, 0.5))
        if not moved:
            if progress:
                progress("slider_err", "滑块按下后没动（窗口可能被遮挡/失焦），改手动拖")
            return False
    # ③ 剩余距离用拟人轨迹（从当前把手位移 8px 之后开始，总位移按 dist-8 算）
    frames = human_track(max(1.0, dist - 8.0))
    x_now = cx + 8
    y_now = cy
    for dx, dy in frames:
        x_now += dx
        y_now = cy + dy
        try:
            page.mouse.move(x_now, y_now)
        except Exception:
            pass
        # 每帧 6~16ms（CDP 低频+高频混合）；偶发 30~90ms 停顿模拟犹豫
        if random.random() < 0.06:
            time.sleep(random.uniform(0.03, 0.09))
        else:
            time.sleep(random.uniform(0.006, 0.016))
    # ④ 顶右墙 2~5px 再回正（天然在人手"拖过头"范围内），松手前停一拍
    try:
        over = random.uniform(2.0, 5.0)
        page.mouse.move(x_now + over, cy + random.uniform(-1, 1), steps=3)
        time.sleep(random.uniform(0.05, 0.12))
        page.mouse.move(x_now, cy + random.uniform(-0.8, 0.8), steps=4)
        time.sleep(random.uniform(0.25, 0.5))     # 停一拍再松手
    except Exception:
        pass
    page.mouse.up()
    # ⑤ 等 0.8s 看滑块是否消失（通过）或报错卡片出现（如"验证失败"）
    time.sleep(0.8)
    fr2, info2 = _find_slider(page)
    return info2 is None


def _slider_once(page, progress=None, max_try=3):
    """在页面上探测一次滑块并尝试自动拖过（小浣熊首页点「领取积分」后弹出的阿里滑块）。

    返回 True/False（是否"看起来通过"）。不抛异常；失败时安静返回。
    """
    # 给页面焦点仿真（CDP）：避免窗口被其它程序压住时 mousePressed 被内核丢弃
    try:
        cdp = page.context.new_cdp_session(page)
        cdp.send("Emulation.setFocusEmulationEnabled", {"enabled": True})
        try:
            cdp.send("Page.bringToFront")
        except Exception:
            pass
    except Exception:
        cdp = None
    for attempt in range(1, max_try + 1):
        fr, info = _find_slider(page)
        if not info:
            # 还没有滑块：可能页面没弹/已经签过/在别处——直接返回 False，不硬等
            if attempt == 1 and progress:
                progress("slider_skip", "未检测到滑块（可能已签过或入口未弹出）")
            return False
        ok = _drag_one(page, fr, info, progress)
        if ok:
            if progress:
                progress("slider_ok", "滑块已拖过（第 %d 次尝试）" % attempt)
            return True
        if progress:
            progress("slider_retry", "第 %d 次拖滑块未通过，等复位后重试…" % attempt)
        time.sleep(random.uniform(0.9, 1.5))
    return False


def auto_drag_slider(page, timeout=35.0, poll=0.6, progress=None):
    """轮询等待滑块出现（最多 timeout 秒），出现即自动拖动；用于「点击领取/签到后」阶段。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        fr, info = _find_slider(page)
        if info:
            return _slider_once(page, progress=progress)
        time.sleep(poll)
    return False


# 领取入口文案（只匹配「短文本的可点击元素」，避免点到长段正文）
_CLAIM_CLICK_TEXTS = ["领取积分", "今日积分待领取", "立即领取", "去领取", "签到领积分",
                      "签到", "领取"]
# 已领取 / 成功文案（首页顶「今日积分已领取」「明天再来」「已签到」等）
_CLAIMED_TEXTS = ["已领取", "今日已领取", "已签到", "明天再来", "领取成功", "今日已签"]
# 明确失败文案（滑块失败常见「验证失败，请重试」「网络繁忙」）
_SLIDER_FAIL_TEXTS = ["验证失败", "请重试", "网络繁忙", "验证码错误", "操作太频繁"]


def _page_text(page):
    """尽量取当前页可见文本（主 frame 优先，失败静默返回空）。"""
    try:
        t = page.inner_text("body", timeout=1500)
        return t or ""
    except Exception:
        return ""


def _page_has_any(page, subs):
    t = _page_text(page)
    return any(s and s in t for s in subs)


def _click_claim_entry(page, texts, progress=None):
    """在当前页（含 iframe）按文案找「领取入口」并点击。只用短文本元素，防误点。返回是否点到。"""
    for t in (texts or []):
        for fr in page.frames:
            try:
                loc = fr.get_by_text(t, exact=False)
                n = loc.count()
            except Exception:
                continue
            for i in range(min(n, 6)):
                el = loc.nth(i)
                try:
                    if not el.is_visible():
                        continue
                    txt = (el.inner_text(timeout=600) or "").strip()
                    if len(txt) > 24:
                        continue            # 长段落不是按钮
                    el.click(timeout=3500)
                    if progress:
                        progress("claim_click", "已点击「%s」入口，等待滑块弹出…" % t)
                    return True
                except Exception:
                    continue
    return False


def auto_claim_slider(page, progress=None, click_texts=None, wait_slider=12.0, max_clicks=3):
    """小浣熊「一键签到」完整链路：探测滑块 → 没有就点「领取积分」→ 等滑块 → 拟人拖过。

    返回 (ok:bool, stage:str)：
      stage ∈ {slider, already, no_slider, slider_fail}
    """
    click_texts = click_texts if click_texts is not None else _CLAIM_CLICK_TEXTS
    # 0) 可能已经弹着滑块（用户之前点了）
    fr, info = _find_slider(page)
    if info:
        ok = _slider_once(page, progress=progress)
        return ok, ("slider" if ok else "slider_fail")
    # 0b) 页面已经是「已领取/已签到」→ 不折腾
    if _page_has_any(page, _CLAIMED_TEXTS):
        if progress:
            progress("already", "页面显示今日已领取，无需再拖滑块")
        return True, "already"
    # 0c) 先探一次：如果点入口后等不到滑块（如今日已签、入口不弹窗），最多再点一轮
    # 就不再重复点，避免在已签过的页面上白点 3 轮入口（日志里会连出 claim_click_miss）。
    for attempt in range(1, max_clicks + 1):
        # 若滑块其实已经弹着（上一轮点完才出现），直接拖，不再重复点入口
        fr, info = _find_slider(page)
        if info:
            ok = _slider_once(page, progress=progress)
            return ok, ("slider" if ok else "slider_fail")
        clicked = _click_claim_entry(page, click_texts, progress)
        if not clicked and progress:
            progress("claim_click_miss", "未找到可点击的领取入口（第 %d 次）" % attempt)
        # 等滑块出现
        deadline = time.time() + wait_slider
        while time.time() < deadline:
            fr, info = _find_slider(page)
            if info:
                ok = _slider_once(page, progress=progress)
                return ok, ("slider" if ok else "slider_fail")
            if _page_has_any(page, _CLAIMED_TEXTS):
                if progress:
                    progress("already", "点击后页面显示已领取（无需拖滑块）")
                return True, "already"
            time.sleep(0.5)
    if progress:
        progress("no_slider", "未检测到滑块，可能已签过或入口未弹出（窗口留给手动操作）")
    return False, "no_slider"


def _safe_html(page):
    try:
        return page.content() or ""
    except Exception:
        return ""


def _click_signin_btn(page, texts):
    """在页面里找一个含签到文案的可点击元素并点。返回是否点到。"""
    for t in (texts or []):
        try:
            loc = page.locator(
                "button, [role='button'], a, .sign-btn, .checkin-btn").filter(has_text=t)
            if loc.count() > 0:
                loc.first.click(timeout=4000, force=False)
                return True
        except Exception:
            continue
    return False


def _wbai_profile_dir():
    """浏览器登录专用持久 profile 目录（由调用方每次新建临时 profile 使用）。"""
    try:
        import data_dir
        return data_dir.path("wbai_browser_profile")
    except Exception:
        return os.path.join(os.path.expanduser("~"), ".wbai_browser_profile")


def _wbai_wipe_login_cookies(ctx):
    """清掉持久 profile 里残留的登录态 cookie（GitHub / workbuddy.ai 域）。

    2026-12-22 事故：profile 里留着上次 GitHub 登录的 user_session 等 cookie，
    每次点「网页登录」都被静默 SSO 自动登回同一个账号（lql），用户在登录页
    根本来不及选别的账号就被抓走。登录入口必须从干净会话开始。

    注意：Playwright 的 clear_cookies() 不接受 cookies= 参数（旧版本），
    支持 domain= 参数 → 按域清；两种写法都失败则逐域兜底。
    """
    doms = set()
    try:
        for c in list(ctx.cookies()):
            dom = (c.get("domain") or "").lower()
            if dom.endswith("github.com") or dom.endswith("workbuddy.ai"):
                doms.add(c.get("domain") or "")
    except Exception:
        return 0
    n = 0
    for d in doms:
        try:
            ctx.clear_cookies(domain=d)
            n += 1
        except Exception:
            try:
                ctx.clear_cookies(d)
                n += 1
            except Exception:
                pass
    return n


def _wbai_wipe_profile_storage(profile_dir):
    """删掉持久 profile 的登录相关存储（Storage 状态 / Local Storage / 缓存），
    保留浏览器基础文件，确保下一次登录页是全新会话。返回删掉的文件数。"""
    import shutil
    targets = [
        os.path.join(profile_dir, "Default", "Local Storage"),
        os.path.join(profile_dir, "Default", "Session Storage"),
        os.path.join(profile_dir, "Default", "IndexedDB"),
    ]
    n = 0
    for p in targets:
        if os.path.isdir(p):
            try:
                shutil.rmtree(p, ignore_errors=True)
                n += 1
            except Exception:
                pass
    return n


def _wbai_validate(tok):
    """鉴权接口验证（/v3/config 是公开接口，不能用它验）。"""
    try:
        import requests
        r = requests.post(WBAI_RES_URL, headers=dict(WBAI_HEAD, Authorization="Bearer " + tok),
                          json={}, timeout=25, verify=False,
                          proxies={"http": None, "https": None})
        if r.status_code == 200:
            return r.json().get("code") == 0
        return False
    except Exception:
        return False


def _wbai_claims(tok):
    import base64
    try:
        seg = tok.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except Exception:
        return {}


def _wbai_login(progress):
    """WorkBuddy AI 网页登录：弹可见 Chromium → 用户点 GitHub 授权 →
    拦截 /console/login/enterprise 的 accessToken/refreshToken 响应。
    返回 (ok, msg, json 字符串凭据)。

    2026-12-22 修复「每次添加都直接带出 lql」：登录用「每次新建的临时 profile」，
    不沿用上次的登录态——否则 GitHub/Keycloak 残留 cookie 会静默 SSO 自动登回
    上一次的账号，用户来不及选择。登录窗口关掉即销毁，不留任何会话。
    """
    import shutil
    import tempfile
    profile_dir = tempfile.mkdtemp(prefix="wbai_login_")

    try:
        from playwright.sync_api import sync_playwright  # noqa
    except Exception:
        shutil.rmtree(profile_dir, ignore_errors=True)
        return False, _install_hint(), None

    progress("opening", "已打开浏览器，请点「GitHub」完成授权（窗口里操作，最多等 5 分钟）…")
    hit = None
    seen = set()
    last_url = [""]

    def log_url(u):
        if u != last_url[0]:
            last_url[0] = u
            progress("opening", "登录中…（%s）" % (u.split("?")[0][:60]))

    try:
        with sync_playwright() as p:
            ctx = p.chromium.launch_persistent_context(
                profile_dir, headless=False,
                viewport={"width": 1180, "height": 860},
                args=["--disable-blink-features=AutomationControlled"])
            page = ctx.pages[0] if ctx.pages else ctx.new_page()

            def on_resp(resp):
                nonlocal hit
                if hit:
                    return
                u = resp.url
                try:
                    ct = (resp.headers or {}).get("content-type", "")
                except Exception:
                    ct = ""
                if "json" not in ct:
                    return
                if not any(k in u for k in ("login", "auth", "token", "oauth")):
                    return
                try:
                    body = resp.text()
                except Exception:
                    return
                if "ccessToken" not in body and "refreshToken" not in body:
                    return
                try:
                    j = json.loads(body)
                except Exception:
                    return
                d = (j.get("data") or {}) if isinstance(j, dict) else {}
                at = d.get("accessToken") or d.get("access_token") or ""
                if not at or at in seen:
                    return
                seen.add(at)
                if _wbai_validate(at):
                    hit = {"token": at,
                           "refresh_token": d.get("refreshToken") or d.get("refresh_token") or "",
                           "src": u[:90]}
                    progress("capturing", "检测到登录成功，正在保存…")

            page.on("response", on_resp)
            page.on("framenavigated",
                    lambda f: log_url(f.url) if f == page.main_frame else None)

            page.goto(WBAI_LOGIN_URL, wait_until="domcontentloaded", timeout=45000)
            deadline = time.time() + 300
            while time.time() < deadline and not hit:
                page.wait_for_timeout(1500)

            try:
                ctx.close()
            except Exception:
                pass
    except Exception as e:
        shutil.rmtree(profile_dir, ignore_errors=True)
        return False, "浏览器登录异常：" + str(e)[:160], None

    # 登录窗口关闭即销毁临时 profile，不留任何会话残留
    shutil.rmtree(profile_dir, ignore_errors=True)

    if not hit:
        return False, "等待登录超时（5 分钟）。请在弹出的浏览器里点 GitHub 完成授权后重试。", None

    cl = _wbai_claims(hit["token"])
    cred = {"token": hit["token"], "refresh_token": hit["refresh_token"],
            "user_id": str(cl.get("sub") or ""), "domain": "www.workbuddy.ai",
            "via_browser": True,
            "expires_at": time.strftime("%Y-%m-%d %H:%M",
                                        time.localtime(cl.get("exp") or time.time() + 30 * 86400))}
    return True, "已抓取 WorkBuddy AI 登录态（%s）" % (cl.get("preferred_username") or "已登录"), \
        json.dumps(cred, ensure_ascii=False)


def browser_login(platform, progress):
    """启动受控 Chromium 打开对应登录页，等用户登录后抓凭据。

    progress(status, text)：回传进度，status ∈ {opening,capturing,error}
    返回 (ok:bool, msg:str, cred:str|None)
    """
    if platform == "workbuddy_ai":
        return _wbai_login(progress)

    cfg = _BROWSER_LOGIN_CFG.get(platform)
    if not cfg:
        return False, "不支持的平台（浏览器登录仅支持 %s）" % \
            "、".join(list(_BROWSER_LOGIN_CFG) + ["workbuddy_ai"]), None

    progress("opening", "已打开浏览器，请在弹出的登录页用「%s」登录"
                        "（若弹出滑块验证，手动过一下）…" % cfg["tip"])
    try:
        from playwright.sync_api import sync_playwright  # noqa
    except Exception:
        progress("error", "未安装 playwright")
        return False, _install_hint(), None

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=False)
            ctx = browser.new_context(**({"locale": cfg["locale"]} if cfg.get("locale") else {}))
            page = ctx.new_page()
            page.goto(cfg["url"], wait_until="domcontentloaded", timeout=30000)

            deadline = time.time() + (cfg.get("deadline") or 180)
            login_name = cfg.get("login_cookie", "")
            cred = None
            while time.time() < deadline:
                if cfg.get("capture") == "full":
                    # 抓整条 Cookie：登录标志 cookie（及其 _ss 变体）落地后才算捕获成功
                    ok_login = (_cookie_named(ctx, login_name) or
                                _cookie_named(ctx, login_name + "_ss")) if login_name else True
                    cred = _cookie_string_for_domains(ctx, cfg.get("domains") or []) if ok_login else None
                else:
                    cred = _cookie_named(ctx, cfg.get("cookie_name", ""))
                if cred:
                    break
                time.sleep(2)

            try:
                browser.close()
            except Exception:
                pass

            if not cred:
                return False, "等待登录超时（%d 秒）。请在弹出的浏览器完成登录后重试。" \
                              % (cfg.get("deadline") or 180), None
            progress("capturing", "检测到登录成功，正在保存…")
            return True, cfg["ok_msg"], cred
    except Exception as e:
        return False, "浏览器登录异常：" + str(e)[:160], None
