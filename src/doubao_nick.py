# -*- coding: utf-8 -*-
"""doubao_nick.py —— 豆包账号昵称抓取（2026-12-01）

为什么不能纯 HTTP：`POST /alice/profile/self` 的 query 必须带 `a_bogus`
（抖音风控签名，由页面里的 SDK 现场生成）。缺签名时上游返回
`{"code":710010202,"msg":"系统错误"}`，与参数无关——本机 4 个号全部复现。
零成本替代（把 device_id 补成 19 位、换 web/PC 形态 query）同样无效。

所以这里用无头 Chromium 打开 `https://www.doubao.com/chat/`，拦它自己发出的
那条 `/alice/profile/self` 响应取 `data.profile_brief.nickname`；万一没截到，
再用 `performance.getEntriesByType('resource')` 里那条带签名的 URL 回放一次。
命中率实测 4/4。

调用时机：只在「从本地客户端导入」这种低频动作里跑（多号并发加载，约 10–20s）；
日常 read_account 零请求、零浏览器。任何失败都返回已拿到的部分，调用方回退
Profile 名 / uid 尾号，绝不让昵称拖垮导入。
"""
import asyncio
import json
import os
import re
import threading

BASE = "https://www.doubao.com"
CHAT_URL = BASE + "/chat/"
CLIENT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36 SamanthaDoubao/2.33.5")

_NICK_MAX = 20
# 昵称里可能带换行/控制符（用户自己填的），落库前统一压成单行
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def clean_nick(s):
    """昵称清洗：单行、去首尾空白、长度上限 20（超长截断，前端还要再省略）。"""
    s = _CTRL_RE.sub(" ", str(s or "")).strip()
    s = re.sub(r"\s{2,}", " ", s)
    return s[:_NICK_MAX]


def _cookies(cookie_str):
    out = []
    for part in str(cookie_str or "").split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k, v = k.strip(), v.strip()
        if k:
            out.append({"name": k, "value": v, "domain": ".doubao.com", "path": "/"})
    return out


def _grab(nickname):
    s = clean_nick(nickname)
    return s or ""


def _run(items, budget=18.0):
    """sync playwright：所有账号先 commit（快），再在统一等待窗口里并发推进。"""
    from playwright.sync_api import sync_playwright

    out = {}
    with sync_playwright() as pw:
        b = pw.chromium.launch(
            headless=True, args=["--disable-blink-features=AutomationControlled"])
        ctxs = []
        pages = []
        try:
            for key, ck in items:
                ctx = b.new_context(user_agent=CLIENT_UA,
                                    viewport={"width": 1280, "height": 900})
                ctx.add_cookies(_cookies(ck))
                pg = ctx.new_page()
                state = {"nick": ""}

                def _on_resp(resp, state=state):
                    if state["nick"] or "/alice/profile/self" not in resp.url:
                        return
                    try:
                        j = resp.json()
                    except Exception:
                        return
                    pb = ((j.get("data") or {}) if isinstance(j, dict) else {}).get("profile_brief") or {}
                    n = _grab(pb.get("nickname"))
                    if n:
                        state["nick"] = n

                pg.on("response", _on_resp)
                ctxs.append(ctx)
                pages.append((key, pg, state))
            # 1) 只等 commit：把 5 个页面的网络请求同时发出去，串行 goto 也不会排队
            for key, pg, st in pages:
                try:
                    pg.goto(CHAT_URL, wait_until="commit", timeout=20000)
                except Exception:
                    pass
            # 2) 统一推进事件循环，让响应回调有时间落地
            waited = 0.0
            while waited < budget and any(not st["nick"] for _, _, st in pages):
                pg = pages[0][1]
                pg.wait_for_timeout(500)      # 事件在此期间派发给所有 page
                waited += 0.5
            # 3) 兜底：用页面自己发过的那条带 a_bogus 的 URL 回放一次
            for key, pg, st in pages:
                if st["nick"]:
                    out[key] = st["nick"]
                    continue
                try:
                    url = pg.evaluate(
                        "() => (performance.getEntriesByType('resource')"
                        ".map(e=>e.name).find(u=>u.includes('/alice/profile/self'))||'')")
                    if url:
                        j = pg.evaluate(
                            """async (u) => {
                                const r = await fetch(u, {method:'POST', credentials:'include',
                                  headers:{'content-type':'application/json','agw-js-conv':'str'},
                                  body: JSON.stringify({avatar_format:'png'})});
                                return await r.json();
                            }""", url)
                        pb = ((j.get("data") or {}) if isinstance(j, dict) else {}).get("profile_brief") or {}
                        st["nick"] = _grab(pb.get("nickname"))
                except Exception:
                    pass
                if st["nick"]:
                    out[key] = st["nick"]
        finally:
            for ctx in ctxs:
                try:
                    ctx.close()
                except Exception:
                    pass
            try:
                b.close()
            except Exception:
                pass
    return out


def fetch_nicknames(items):
    """items = [(key, cookie_str)] → {key: nickname}。绝不抛异常（失败即空 dict）。"""
    if os.environ.get("DOUBAO_SKIP_NICK") == "1":
        return {}
    items = [(k, c) for k, c in (items or []) if c]
    if not items:
        return {}
    try:
        budget = float(os.environ.get("DOUBAO_NICK_BUDGET", "18"))
    except Exception:
        budget = 18.0
    box = {}

    def _work():
        try:
            box.update(_run(items, budget))
        except Exception as e:      # playwright 未装 / 浏览器缺失 / 被风控 → 静默降级
            print("[doubao_nick] 昵称抓取跳过：%s" % str(e)[:120])

    # sync playwright 不能跑在已有事件循环的线程里；导入走独立线程，安全
    t = threading.Thread(target=_work, name="doubao-nick", daemon=True)
    t.start()
    t.join(budget + 25)
    return box


if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import platforms.doubao as db
    accs = db.load_accounts()
    res = fetch_nicknames([(n, db.cookie_of(e)) for n, e in accs.items()])
    print(json.dumps(res, ensure_ascii=False, indent=1))
