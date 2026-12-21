# -*- coding: utf-8 -*-
"""
豆包「专用 Profile + CDP 真实点击」签到（2026-11-25）
════════════════════════════════════════════════════════════════════════
为什么不是裸 HTTP：社区实锤（hiclaw168-163/auto-signin-kit NOTE-04、
llm011/buddy-proxy 排查记录）——豆包 11-07 起签到写请求需官方页面 JS
现场生成的 a_bogus/msToken/web_id 签名与设备指纹，裸 HTTP 只带 Cookie
会把整个 session 打成受限（710010702），之后连官方页面手工点都失败，
唯一恢复 = 重装客户端换新 session。

本模块思路（与手工点击完全同构）：
  1. 每个账号一个独立持久化 Profile（%LOCALAPPDATA%/dashboard_analysis/
     doubao_profile/<账号>），指纹跨天稳定；
  2. 用**真 Chrome/Edge** 以普通方式启动（--remote-debugging-port +
     --user-data-dir，无任何自动化 flag，navigator.webdriver=false），
     首次自动用已存 Cookie 播种登录态（也可手动在该窗口登录）；
  3. 只通过 CDP **附加**（playwright connect_over_cdp，不注入请求、
     不改参数），派发真实鼠标点击（isTrusted=true），签到请求由页面
     自己的 JS 带全套签名发出；
  4. 成功判定以页面文案为准；**失败绝不重试**（重试=高频写请求，
     正是社区实锤的污染路径），由上层转手工指引。

安全边界：
  - 只点击页面按钮，不直接构造任何 HTTP 写请求；
  - Cookie 只写入我们自己的专用 Profile 目录，不碰客户端原始文件；
  - 读接口（状态查询）仍在 doubao.py 内完成，与本项目解耦。
"""
import json
import os
import re
import socket
import subprocess
import time
import hashlib
import urllib.request

try:
    from . import data_dir
except ImportError:
    import data_dir

CHECKIN_URL = "https://www.doubao.com/pc/agent-explore"
PROFILE_ROOT = os.path.join(data_dir.DATA_DIR, "doubao_profile")
PORTS_FILE = os.path.join(data_dir.DATA_DIR, "doubao_trusted_ports.json")

SEED_DOMAIN = ".doubao.com"
# 2026-12-01：活动页按 navigator.userAgent 是否含 SamanthaDoubao 判定「电脑版」，
# 不带则整页只剩「该活动仅支持在豆包电脑版参与」+ 下载引导（社区 tututashu /
# SigninHub 同口径）。CDP 覆盖 UA，请求与页面 JS 都按客户端身份走。
CLIENT_UA = os.environ.get("DOUBAO_CLIENT_UA") or (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36 SamanthaDoubao/2.33.5")
# 成功/点击/未登录/页面不可用文案
SUCCESS_TEXTS = ("签到成功", "已签到", "领取成功", "今日已签", "200 额度")
CLICK_TEXTS = ("立即签到", "去签到", "马上签到", "点击签到", "签到")
NEED_LOGIN_TEXTS = ("扫码登录", "手机号登录", "验证码登录", "登录后即可")
CLIENT_ONLY_TEXTS = ("仅支持在豆包电脑版参与", "去下载")
UNAVAILABLE_TEXTS = ("该页面暂时不可用", "页面暂时不可用", "请尝试刷新此页面")
DEADLINE = 120          # 单次签到动作最长等待（秒）
CLICK_COOLDOWN_TEXTS = ("签到成功", "已签到")   # 出现即不再点

# ────────────────────────── 浏览器发现 ──────────────────────────
_CHROME_CANDIDATES = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    os.path.join(os.environ.get("LOCALAPPDATA", ""),
                 r"Google\Chrome\Application\chrome.exe"),
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
)


def find_browser():
    """返回本机真 Chrome/Edge 路径；找不到返回 None。"""
    for p in _CHROME_CANDIDATES:
        if p and os.path.isfile(p):
            return p
    return None


# ────────────────────────── 纯函数 ──────────────────────────
def _parse_pairs(cookie_str):
    """'a=b; c=d' → [('a','b')]。过滤无 '=' 段与空键。"""
    out = []
    for part in (cookie_str or "").split(";"):
        part = part.strip()
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip():
            out.append((k.strip(), v.strip()))
    return out


def _profile_dir_for(name):
    """账号名 → 专用 Profile 目录（消毒 + 短哈希防撞）。纯函数。"""
    safe = re.sub(r'[\\/:*?"<>|\s]+', "_", str(name or "default")).strip("_") or "default"
    h = hashlib.md5(str(name or "").encode("utf-8")).hexdigest()[:8]
    return os.path.join(PROFILE_ROOT, "%s-%s" % (safe[:40], h))


def _plan_seed(existing_names, pairs):
    """决定要播种的 Cookie 列表。已有 sessionid 则不重复播种（返回 []）。
    纯函数：existing_names=Profile 现有 cookie 名集合。"""
    if "sessionid" in (existing_names or set()):
        return []
    return [{"name": k, "value": v, "domain": SEED_DOMAIN, "path": "/"}
            for k, v in (pairs or []) if k]


def _contains_any(text, subs):
    t = text or ""
    return any(s and s in t for s in (subs or ()))


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _cdp_ok(port, timeout=1.5):
    """CDP 端口是否就绪。注意：显式空 ProxyHandler，防止环境代理劫持回环。"""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open("http://127.0.0.1:%d/json/version" % port, timeout=timeout) as r:
            return b"Browser" in r.read()
    except Exception:
        return False


def _ports_load():
    try:
        with open(PORTS_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def _ports_save(mapping):
    tmp = PORTS_FILE + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(mapping, f)
        os.replace(tmp, PORTS_FILE)
    except Exception:
        pass


# ────────────────────────── 浏览器生命周期 ──────────────────────────
def _launch_browser(profile_dir):
    """以普通方式启动真浏览器（无自动化 flag）。返回 (port, err)。"""
    exe = find_browser()
    if not exe:
        return None, "本机未找到 Chrome/Edge，无法启动豆包签到浏览器"
    port = _free_port()
    args = [exe,
            "--remote-debugging-port=%d" % port,
            "--user-data-dir=" + profile_dir,
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-session-crashed-bubble",
            "about:blank"]
    try:
        subprocess.Popen(args, close_fds=True)
    except Exception as e:
        return None, "启动签到浏览器失败：" + str(e)[:120]
    deadline = time.time() + 20
    while time.time() < deadline:
        if _cdp_ok(port):
            return port, None
        time.sleep(0.5)
    return None, "签到浏览器启动超时（CDP 端口未就绪）"


def _ensure_browser(profile_dir):
    """该 Profile 的浏览器已跑则复用其端口；否则拉起新实例并记录端口。"""
    mapping = _ports_load()
    key = profile_dir.lower()
    port = mapping.get(key)
    if port and _cdp_ok(int(port)):
        return int(port), None
    port, err = _launch_browser(profile_dir)
    if err:
        return None, err
    mapping[key] = port
    _ports_save(mapping)
    return port, None


# ────────────────────────── 主入口 ──────────────────────────
def trusted_checkin(name, cookie_str, progress=None):
    """专用 Profile 真实点击签到。返回 (ok, msg)。

    - cookie_str：该账号的豆包 Cookie（用于首次播种 Profile 登录态）
    - 失败绝不重试；弹出窗口会留在桌面供用户查看/手工接管。
    """
    pairs = _parse_pairs(cookie_str)
    if not any(k == "sessionid" for k, _ in pairs):
        return False, "该账号 Cookie 无 sessionid 登录态，无法播种专用浏览器"

    profile_dir = _profile_dir_for(name)
    os.makedirs(profile_dir, exist_ok=True)
    port, err = _ensure_browser(profile_dir)
    if err:
        return False, err

    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return False, "playwright 未安装，无法附加签到浏览器"
    try:
        from browser_login import _safe_html, _click_signin_btn
    except Exception:
        _safe_html, _click_signin_btn = None, None

    if progress:
        progress("opening", "已附加专用签到浏览器，正在打开签到页…")
    try:
        with sync_playwright() as p:
            browser = p.chromium.connect_over_cdp("http://127.0.0.1:%d" % port)
            ctx = browser.contexts[0] if browser.contexts else browser.new_context()

            # 播种登录态（仅首次；已有 sessionid 不动）
            try:
                existing = {c.get("name") for c in ctx.cookies("https://www.doubao.com")}
                to_add = _plan_seed(existing, pairs)
                if to_add:
                    ctx.add_cookies(to_add)
            except Exception:
                pass  # 播种失败不阻断：Profile 可能本来就已登录

            # 复用已有豆包页或新开一页
            page = None
            for pg in ctx.pages:
                if "doubao.com" in (pg.url or ""):
                    page = pg
                    break
            if page is None:
                page = ctx.new_page()
            # 客户端 UA 覆盖：活动页按 /SamanthaDoubao/ 校验「是否电脑版」，
            # 不覆盖则整页只剩下载引导（无签到按钮）
            try:
                ses = ctx.new_cdp_session(page)
                ses.send("Network.setUserAgentOverride",
                         {"userAgent": CLIENT_UA, "acceptLanguage": "zh-CN",
                          "platform": "Win32"})
            except Exception:
                pass  # 覆盖失败按原 UA 继续，由页面文案判定走向
            try:
                page.goto(CHECKIN_URL, wait_until="domcontentloaded", timeout=30000)
            except Exception:
                pass  # 壳页/重定向容错，进入轮询

            clicked = False
            ok = False
            need_login = False
            client_only = False
            unavailable = False
            deadline = time.time() + DEADLINE
            while time.time() < deadline:
                html = _safe_html(page) if _safe_html else _page_html(page)
                if _contains_any(html, UNAVAILABLE_TEXTS):
                    unavailable = True
                    break
                if _contains_any(html, CLIENT_ONLY_TEXTS):
                    client_only = True
                    break
                if _contains_any(html, NEED_LOGIN_TEXTS):
                    need_login = True
                    break
                if _contains_any(html, SUCCESS_TEXTS):
                    ok = True
                    break
                if (not clicked
                        and not _contains_any(html, CLICK_COOLDOWN_TEXTS)):
                    hit = (_click_signin_btn(page, CLICK_TEXTS) if _click_signin_btn
                           else _find_and_click(page))
                    if hit:
                        clicked = True
                        if progress:
                            progress("clicking", "已点击签到按钮，等待领取…")
                time.sleep(2)

            if ok:
                if progress:
                    progress("capturing", "页面显示签到成功")
                return True, "页面显示签到成功"
            if unavailable:
                return False, ("活动页当前不可用（上游切换/维护中，接口同样返回 "
                               "campaign not found）——非本机问题，稍后自动恢复")
            if client_only:
                return False, ("活动页仍判定为非电脑版（UA 覆盖未生效或被上游改判），"
                               "请在豆包客户端手工签到")
            if need_login:
                return False, ("专用签到浏览器未登录豆包：请在弹出的窗口里手动登录"
                               "（登录态会保留在该账号的专用 Profile 中，下次免登）")
            return False, ("点击签到后未见成功提示（可能被上游风控拦截或页面改版），"
                           "请打开豆包客户端手工确认；看板不会自动重试")
    except Exception as e:
        return False, "专用浏览器签到异常：" + str(e)[:160]


def _page_html(page):
    """_safe_html 不可用时的本地兜底。"""
    try:
        return page.content() or ""
    except Exception:
        return ""


def _find_and_click(page, texts=CLICK_TEXTS):
    """browser_login._click_signin_btn 不可用时的本地兜底：按文案找可见元素并点。"""
    try:
        for t in (texts or ()):
            loc = page.get_by_text(t, exact=False)
            n = loc.count()
            for i in range(n):
                el = loc.nth(i)
                try:
                    if el.is_visible():
                        el.click(timeout=3000)
                        return True
                except Exception:
                    continue
    except Exception:
        pass
    return False
