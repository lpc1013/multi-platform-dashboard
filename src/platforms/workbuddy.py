# -*- coding: utf-8 -*-
"""
WorkBuddy · 看板平台适配器
═════════════════════════════════════════════════════════════════════════
复用现有 fetch_state.py 的凭据加载 / token 刷新 / session 构造 / 积分包解析，
把原 server.py 里的 WorkBuddy 专属逻辑（签到 / 派小猫 / 打招呼 / 读状态）
封装成本看板统一的 load_accounts / read_account / run_task 接口。

凭据：WORKBUDDY_REFRESH_TOKEN 环境变量，或 ../WorkBuddy-Daily/wb_refresh_tokens.json、
      wb_login_result.json（fetch_state.load_accounts 已兼容 dict/list 两种格式）。
"""
import hashlib
import json, os, sys, time, uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)

try:
    import requests
except ImportError:
    sys.exit("缺少依赖 requests，请先：pip install requests")

import fetch_state as fs

PLATFORM = "workbuddy"
LABEL = "WorkBuddy"
TASKS = [
    {"key": "checkin", "label": "每日签到", "daily": True},
    {"key": "travel", "label": "派小猫出行", "daily": True},
    {"key": "chat", "label": "给 AI 打招呼", "daily": True},
    # 2026-12-01：连签+ 大模块（抽奖 / 补签 / 领取连登奖励），放在任务条「每日抽奖」之后
    {"key": "streakplus", "label": "连签+", "daily": True},
]


# ───────────────────────── 官方接口操作 ─────────────────────────
def api_json(s, method, path, body=None, retries=2, timeout=20):
    url = fs.BASE + path
    for i in range(1, retries + 1):
        try:
            r = s.post(url, json=body or {}, timeout=timeout, verify=False) \
                if method == "POST" else s.get(url, timeout=timeout, verify=False)
            if 500 <= r.status_code < 600 and i < retries:
                time.sleep(1.5 * i)
                continue
            return r.json() if r.status_code == 200 else {}
        except Exception:
            if i < retries:
                time.sleep(1.5 * i)
    return {}


def do_sign(s):
    d = api_json(s, "POST", "/v2/billing/meter/daily-checkin", {}, retries=3)
    if d.get("code") in (0, 200):
        credit = (d.get("data") or {}).get("credit")
        return True, ("签到成功 +%s 积分" % credit if credit else "签到成功"), credit
    msg = (d.get("msg") or "").strip()
    if not d:
        return False, "签到失败（网络异常）", None
    low = msg.lower()
    if "已签到" in msg or "already" in low or "重复" in msg:
        return True, "今天已签到（无需重复）", None
    return False, (msg[:60] or "签到被拒绝"), None


def do_travel(s):
    vis = api_json(s, "GET", "/v2/activity/growth/buddy/visible")
    if vis and vis.get("code") == 0:
        vd = vis.get("data") or {}
        if not vd.get("buddy_visible", True) or not vd.get("has_buddy", True):
            return {"ok": False, "state": "no_buddy", "msg": "该账号尚未领养 Buddy，跳过"}

    st = api_json(s, "GET", "/v2/activity/growth/buddy/travel/status")
    if not st or st.get("code") != 0:
        return {"ok": False, "state": "unknown", "msg": "旅行状态获取失败"}
    sd = st.get("data") or {}
    state = sd.get("state", "idle")
    parts = []

    if state == "arrived":
        rr = api_json(s, "POST", "/v2/activity/growth/buddy/travel/claim", {})
        if rr.get("code") == 0:
            rw = (rr.get("data") or {}).get("reward_credit", 0)
            parts.append("领取旅行礼物 +%s 积分" % rw)
        else:
            parts.append("礼物领取失败：%s" % str(rr.get("msg", ""))[:40])
        st = api_json(s, "GET", "/v2/activity/growth/buddy/travel/status")
        sd = (st or {}).get("data") or {}
        state = sd.get("state", "idle")

    if state == "traveling":
        mins = max(0, (int(sd.get("arrive_at", 0)) - int(sd.get("server_now", 0))) // 60)
        if parts:
            parts.append("仍在旅行中，约 %s 分钟后到达" % mins)
            return {"ok": True, "state": "traveling", "msg": "；".join(parts), "arrive_in_min": mins}
        return {"ok": True, "state": "traveling", "msg": "旅行中，约 %s 分钟后到达" % mins, "arrive_in_min": mins}

    if sd.get("daily_limit_reached"):
        parts.append("今日已完成（每日仅一次出行，礼物已领取）")
        return {"ok": True, "state": "done", "msg": "；".join(parts)}

    cfg = api_json(s, "GET", "/v2/activity/growth/buddy/travel/config")
    locs = ((cfg.get("data") or {}).get("locations") or [])
    if not locs:
        parts.append("未取到旅行目的地")
        return {"ok": not any("失败" in p for p in parts), "state": "idle", "msg": "；".join(parts)}

    rr = api_json(s, "POST", "/v2/activity/growth/buddy/travel/depart", {"location_id": locs[0].get("id")})
    if rr.get("code") == 0:
        rd = rr.get("data") or {}
        secs = int(rd.get("arrive_at", 0)) - int(rd.get("server_now", 0))
        hrs = max(0, secs // 3600)
        parts.append("已派出小猫，约 %s 小时后到达" % hrs)
        return {"ok": True, "state": "departed", "msg": "；".join(parts), "arrive_in_min": max(0, secs // 60)}
    parts.append("出发失败：%s" % str(rr.get("msg", ""))[:40])
    return {"ok": False, "state": "idle", "msg": "；".join(parts)}


def do_chat(s, text=None, model="glm-5.2"):
    text = text or os.environ.get("WORKBUDDY_CHAT_TEXT", "你好")
    conv = api_json(s, "POST", "/console/webchat/conversations", {"name": "看板打卡-%s" % uuid.uuid4().hex[:8]})
    conv_id = (conv.get("data") or {}).get("conversationId", "")
    if not conv_id:
        return {"ok": False, "msg": "会话创建失败：%s" % str(conv.get("msg", ""))[:40]}

    payload = {"messages": [{"role": "user", "content": text}],
               "model": model, "stream": True, "conversationId": conv_id}
    headers = dict(s.headers)
    headers["Accept"] = "text/event-stream"
    try:
        r = s.post(fs.BASE + "/console/chat/completions", json=payload, headers=headers,
                   timeout=60, verify=False, stream=True)
        if r.status_code >= 400:
            r.close()
            return {"ok": False, "msg": "消息发送失败（HTTP %s）" % r.status_code}
        # text/event-stream 无 charset，requests 默认按 ISO-8859-1 解码 → UTF-8 中文全乱码，强制改 UTF-8
        r.encoding = "utf-8"
        srv_mid, txt, n, pending = "", "", 0, ""
        for line in r.iter_lines(decode_unicode=True):
            if not line or not line.startswith("data: "):
                continue
            d = pending + line[6:] if pending else line[6:]
            if d.strip() in ("[DONE]", "[完成]", "[✅完成]"):
                break
            try:
                jj = json.loads(d)
            except Exception:
                # 分块边界可能把一条 data 行截断，留到下一行拼起来再解一次
                pending = d if len(d) < 65536 else ""
                continue
            pending = ""
            if not srv_mid and jj.get("id"):
                srv_mid = str(jj["id"])
            for c in jj.get("choices", []):
                txt += (c.get("delta") or {}).get("content", "") or ""
            n += 1
            if srv_mid and n >= 6:
                break
        r.close()
        if srv_mid:
            desk_ok, desk_msg = report_desktop_chat(s, conv_id, srv_mid)
            return {"ok": True,
                    "msg": "已发送「%s」，AI 已回复（%s…）；%s" % (text, txt.strip()[:24], desk_msg),
                    "message_id": srv_mid, "desktop_reported": desk_ok}
        return {"ok": bool(txt), "msg": ("已发送消息「%s」（未取到服务端 id）" % text) if txt else "消息已发送但无响应内容"}
    except Exception as e:
        return {"ok": False, "msg": "对话异常：%s" % str(e)[:50]}


# ─────────────── 桌面域遥测（点亮活跃地图「桌面端对话」记分）───────────────
# 逆向自 L0NE-6/WorkBuddy-Daily（workbuddy_daily.py，2026-10-10）。
# 原理：服务端活跃地图只认「桌面端成功对话」，判定依据是桌面域遥测里的
# 6 连事件链（agent_task_created → chat_message_send → chat_request_send →
# chat_message_response → chat_message_status → chat_request_response），
# 且必须挂在【真实对话】的 conversationId / 服务端消息 id（cmb- 形态）上——
# 自造 uuid 不计数。上报端点与 web 域不同：copilot.tencent.com/v2/report，
# body 为裸数组、桌面 UA + X-Domain/X-Product 头。
_WB_DESKTOP_BASE = "https://copilot.tencent.com"
_WB_DESKTOP_UA = "WorkBuddy/5.5.6 WorkBuddy/5.5.6 CLI/2.137.1"


def _jwt_claim(tok, key, default=""):
    try:
        seg = (tok or "").split(".")
        pad = "=" * (4 - len(seg[1]) % 4)
        return json.loads(__import__("base64").urlsafe_b64decode(seg[1] + pad)).get(key, default) or default
    except Exception:
        return default


def _derive_id(uid, salt):
    """由 uid 稳定派生设备标识（sha256[:36]，幂等，对齐上游 deriveID）。"""
    return hashlib.sha256(("%s:%s" % (salt, uid)).encode()).hexdigest()[:36]


def _desktop_fingerprint(uid, nick):
    now = int(time.time() * 1000)
    return {
        "timezone": "Asia/Shanghai", "reportDelay": 2000,
        "userId": uid, "username": nick, "userNickname": nick,
        "product": "SaaS", "releaseDate": 1789036585355,
        "commit": "5f9692923c93033111c51ad7b003eb80204a9b75",
        "ideName": "WorkBuddy", "ideType": "WorkBuddy", "ideVersion": "5.5.6",
        "machineId": _derive_id(uid, "machine"), "sessionId": _derive_id(uid, "session"),
        "extName": "workbuddy-desktop", "extVersion": "5.5.6",
        "os": "win32", "arch": "x64", "osVersion": "10.0.26220",
        "cpuCores": 20, "memorySize": 24,
        "timestamp": now, "presentAt": now,
    }


def report_desktop_chat(s, conv_id, srv_mid):
    """对话成功后上报 6 连「桌面端成功对话」事件链。返回 (ok, msg)。"""
    tok = (s.headers.get("Authorization") or "").replace("Bearer ", "").strip()
    uid = _jwt_claim(tok, "sub")
    if not (uid and conv_id and srv_mid):
        return False, "缺少 uid/conversationId/messageId，跳过桌面链"
    nick = _jwt_claim(tok, "nickname", "用户")
    now = int(time.time() * 1000)
    rid, mid = srv_mid, srv_mid
    events = [
        {"eventCode": "agent_task_created", "source": "LOCAL", "name": "working",
         "task_target": "local", "mode": "craft", "requestModelId": "fast-model",
         "requestModelName": "fast-model", "has_repo": False, "repo_type": "none",
         "workspace_type": "empty", "has_connector": False, "connector_types": [],
         "has_mention": False, "mention_types": [], "has_template": False,
         "action": "", "template_name": "", "has_expert": False, "expert_id": "",
         "expert_name": "", "expert_industry_id": "", "has_skill": False,
         "skill_names": [], "conversationId": conv_id, "messageId": mid,
         "buddyId": "", "buddyName": ""},
        {"eventCode": "chat_message_send", "messageId": mid + "-assistant",
         "historyCount": 0, "isContextTruncated": False, "currentStepCount": 1,
         "traceId": rid, "rootRequestId": rid, "parentConversationId": conv_id,
         "agentName": "cli", "agentType": "main"},
        {"eventCode": "chat_request_send", "inputLength": 24, "isPlan": False,
         "isAutoExecuteTerminal": False, "isAutoModify": False, "codebaseEnable": False,
         "maxToken": 0, "maxSteps": 500, "temperature": 0, "maxRetries": 0,
         "mentionContexts": [], "knowledgeId": [], "knowledgeName": [],
         "codebaseId": "", "mentionContextCount": 0, "command": "",
         "recommendId": "", "skillId": "", "skillCount": 0, "totalCount": 0,
         "traceId": rid, "rootRequestId": rid, "parentConversationId": conv_id,
         "agentName": "cli", "agentType": "main"},
        {"eventCode": "chat_message_response", "messageId": mid + "-assistant",
         "responseModelId": "fast-model", "inputToken": 120, "outputToken": 80,
         "totalToken": 200, "cachedTokens": 0, "cachedWriteTokens": 0,
         "cachedMissTokens": 0, "isSuccessful": True, "messageErrorCode": "",
         "finishReason": "stop", "firstTokenAt": now, "traceId": rid,
         "conversationId": conv_id, "rootRequestId": rid,
         "parentConversationId": conv_id, "agentName": "cli", "agentType": "main"},
        {"eventCode": "chat_message_status", "messageId": mid + "-assistant",
         "messageErrorCode": "0", "traceId": rid, "rootRequestId": rid,
         "parentConversationId": conv_id, "agentName": "cli", "agentType": "main"},
        {"eventCode": "chat_request_response", "mode": "craft", "toolCallCount": 0,
         "inputToken": 120, "outputToken": 80, "totalToken": 200, "cachedTokens": 0,
         "cachedWriteTokens": 0, "cachedMissTokens": 0, "isSuccessful": True,
         "messageErrorCode": "", "finishReason": "stop", "rootRequestId": rid,
         "parentConversationId": conv_id, "agentName": "cli", "agentType": "main"},
    ]
    fp = _desktop_fingerprint(uid, nick)
    arr = []
    for e in events:
        m = dict(fp)
        m.update(e)
        arr.append(m)
    hdr = {"Authorization": s.headers.get("Authorization", ""),
           "Accept": "application/json, text/plain, */*",
           "Content-Type": "application/json;charset=UTF-8",
           "User-Agent": _WB_DESKTOP_UA,
           "X-Domain": _WB_DESKTOP_BASE, "X-Product": "SaaS",
           "X-Request-ID": _derive_id(uid, "req") + str(now % 1000000),
           "X-User-Id": uid}
    try:
        s2 = requests.Session()
        s2.trust_env = False  # 绕系统代理
        try:
            r = s2.post(_WB_DESKTOP_BASE + "/v2/report", json=arr, headers=hdr,
                        timeout=20, verify=False)
            if r.status_code == 200:
                return True, "桌面链已上报"
            return False, "上报 HTTP %s" % r.status_code
        finally:
            try:
                s2.close()
            except Exception:
                pass
    except Exception as e:
        return False, "上报异常：%s" % str(e)[:60]


# ═════════════════ 连签+（抽奖 / 补签 / 领取连登奖励）═════════════════
# 逆向来源：88lin/workbuddy-auto-signin（signin.py::run_growth，MIT 协议）。
# 2026-12-01 用 5 个真实账号逐个 GET 实测，端点与响应结构均有效：
#   GET  /v2/activity/growth/streak            连登状态：streak.days(本月连登)/makeup_cards/redemption_status
#   GET  /v2/activity/growth/heatmap           活跃日历：cells[].score、today.date（服务端日期）
#   GET  /v2/activity/growth/lottery/chances   抽奖机会余额 balance
#   POST /v2/activity/growth/lottery/draw      抽奖（必须带 client_token，缺了直接 400）
#   POST /v2/activity/growth/makeup-cards/use  补签（body: target_date）
#   GET  /v2/activity/growth/redeem/summary    连登三档兑换状态（starter/advanced/legendary_status）
#   POST /v2/activity/growth/redeem            兑换（tier 必须是档位标识 7d/14d/28d）
GROWTH = "/v2/activity/growth"
DRAW_MAX = 5            # 单轮最多抽几次：写操作不可逆，限量防误触
MAKEUP_MAX = 4          # 官方补签卡上限即 4 张，且只救当月
_HIST_FILE = "streakplus_history.json"
# 连登三档：(档位标识, /redeem/summary 状态字段前缀, 展示名, 天数)
_REDEEM_TIERS = (("7d", "starter", "入门", 7),
                 ("14d", "advanced", "进阶", 14),
                 ("28d", "legendary", "巅峰", 28))


def api_raw(s, method, path, body=None, timeout=25):
    """返回 (http_status, json)。写操作一律不重试：服务端已处理但响应超时，
    重试会造成二次抽奖/二次兑换（上游 signin.py 同样只对 GET 重试）。"""
    url = fs.BASE + path
    try:
        r = (s.post(url, json=body or {}, timeout=timeout, verify=False)
             if method == "POST" else s.get(url, timeout=timeout, verify=False))
        try:
            j = r.json()
        except Exception:
            j = {"_raw": (r.text or "")[:200]}
        return r.status_code, j
    except Exception as e:
        return -1, {"_err": str(e)[:120]}


def _d(obj, key):
    """在 data/result/resp 信封里取字段（上游几种包裹都出现过，逐层找）。"""
    if isinstance(obj, dict):
        if obj.get(key) is not None:
            return obj[key]
        for k in ("data", "result", "resp", "response"):
            if isinstance(obj.get(k), dict):
                v = _d(obj[k], key)
                if v is not None:
                    return v
    return None


def _client_token():
    """活动接口防重放 token：官方前端用 crypto.randomUUID() 拼 "u-<uuid>"，
    服务端只做幂等去重、不校验格式——但缺了 /lottery/draw 直接 400（实测）。"""
    return "u-%s" % uuid.uuid4()


def _api_ok(code, body):
    """2xx 且业务码为 0/200 视为成功（部分端点不回 code）。"""
    if not (200 <= code < 300):
        return False
    c = (body or {}).get("code")
    return c is None or c in (0, 200)


def _pdate(v):
    """严格解析 YYYY-MM-DD；格式不符直接抛错，绝不按今天/月初兜底猜。"""
    if not (isinstance(v, str) and len(v) == 10 and v[4] == "-" and v[7] == "-"):
        raise ValueError("日期格式无效：%r" % (v,))
    import datetime as _dt
    return _dt.date(int(v[:4]), int(v[5:7]), int(v[8:10]))


def _makeup_candidates(streak_json, heatmap_json):
    """从活跃日历挑可补签日期：当月、今天之前、活动上线后、score==0、且未补过。

    移植自 signin.py::_makeup_candidates，口径与官方成长中心一致：
    只救当月断登；makeup_dates 是「已补登历史」，不能当成待办清单。
    结构异常一律返回 []（宁可少补，也不能靠猜测消耗补签卡）。
    """
    import datetime as _dt
    try:
        st = _d(streak_json, "streak")
        if not isinstance(st, dict):
            return []
        today = _pdate((_d(heatmap_json, "today") or {}).get("date"))
        launch = _pdate(_d(streak_json, "launch_date"))
        start = max(today.replace(day=1), launch, _dt.date(2026, 6, 17))
        done = {_pdate(x) for x in (st.get("makeup_dates") or [])}
        out = []
        for c in (_d(heatmap_json, "cells") or []):
            if not isinstance(c, dict):
                continue
            day = _pdate(c.get("date"))
            score = c.get("score")
            if not isinstance(score, (int, float)) or score < 0:
                return []                       # 分数无效 → 整段放弃，不做局部推测
            if start <= day < today and score == 0 and day not in done:
                out.append(day.isoformat())
        return sorted(out, reverse=True)        # 最近断点优先：早日恢复当前连登
    except Exception:
        return []


def _cards_of(streak_json):
    """补签卡余额：兼容 {"makeup_cards":{"balance":2}} 与 {"makeup_cards":2} 两种形状。"""
    obj = _d(streak_json, "makeup_cards")
    if isinstance(obj, dict):
        try:
            return int(obj.get("balance") or 0), int(obj.get("max") or 0)
        except (TypeError, ValueError):
            return 0, 0
    try:
        return int(obj or 0), 0
    except (TypeError, ValueError):
        return 0, 0


def read_streak_state(s, name="", with_heatmap=True):
    """连签+ 只读快照（供卡片展示）。任何异常都返回 None，绝不影响主状态读取。"""
    try:
        code, st = api_raw(s, "GET", GROWTH + "/streak")
        if code != 200 or not isinstance(st, dict) or st.get("code") != 0:
            return None
        inner = _d(st, "streak") or {}
        cards, cards_max = _cards_of(st)
        sp = {
            "days": inner.get("days"),                       # 本月连登天数（月初清零，≠ 签到活动连签）
            "month_total_days": inner.get("month_total_days"),
            "next_tier": inner.get("next_tier"),
            "next_tier_remaining": inner.get("next_tier_remaining"),
            "cards": cards, "cards_max": cards_max,
            "chances": None, "claimable": [], "tiers": [],
            "makeup_candidates": [], "history": [],
        }
        # 三档兑换状态：/streak 的 tiers 是权威档位标识，/redeem/summary 给状态
        rs = _d(st, "redemption_status") or {}
        for t in (rs.get("tiers") or []):
            if not isinstance(t, dict):
                continue
            meta = next((x for x in _REDEEM_TIERS if x[0] == t.get("tier")), None)
            if not meta:
                continue
            status = rs.get("tier_%s_status" % t.get("tier")) or ""
            sp["tiers"].append({"tier": meta[0], "label": meta[2], "days": meta[3],
                                "status": status,
                                "credit": t.get("credit") or 0, "energy": t.get("energy") or 0,
                                "cards": t.get("cards") or 0, "chances": t.get("chances") or 0})
            if status not in ("", "claimed", "locked"):
                sp["claimable"].append(meta[0])
        code2, ch = api_raw(s, "GET", GROWTH + "/lottery/chances")
        if code2 == 200 and isinstance(ch, dict) and ch.get("code") == 0:
            try:
                sp["chances"] = int(_d(ch, "balance") or 0)
            except (TypeError, ValueError):
                sp["chances"] = None
        if with_heatmap and cards > 0:
            hc, hm = api_raw(s, "GET", GROWTH + "/heatmap", timeout=30)
            if hc == 200:
                sp["makeup_candidates"] = _makeup_candidates(st, hm)
        hist = _hist_read().get(name) if name else None
        sp["history"] = hist[:5] if isinstance(hist, list) else []
        return sp
    except Exception:
        return None


def _hist_path():
    try:
        from .. import data_dir as _dd
    except ImportError:
        try:
            import data_dir as _dd
        except ImportError:
            return None
    return _dd.path(_HIST_FILE)


def _hist_read():
    p = _hist_path()
    if not p or not os.path.isfile(p):
        return {}
    try:
        with open(p, encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _hist_add(name, kind, text):
    """连签+ 操作留痕（本地 JSON，最多每号 20 条）。失败静默：留痕不该影响任务结果。"""
    p = _hist_path()
    if not p or not text:
        return
    try:
        d = _hist_read()
        lst = d.get(name) if isinstance(d.get(name), list) else []
        lst.insert(0, {"at": time.strftime("%Y-%m-%d %H:%M:%S"), "kind": kind, "text": text[:160]})
        d[name] = lst[:20]
        tmp = p + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1)
        os.replace(tmp, p)
    except Exception:
        pass


def _op_makeup(s):
    """补签：按补签卡余额与当月断点逐日补，最近断点优先。返回 (ok, 文案)。"""
    code, st = api_raw(s, "GET", GROWTH + "/streak")
    if code == 401:
        return False, "登录态失效（401），补签中止"
    if code != 200 or not isinstance(st, dict) or st.get("code") != 0:
        return False, "连登状态查询失败（HTTP %s）" % code
    cards, _mx = _cards_of(st)
    if cards <= 0:
        return True, "没有补签卡，跳过"
    hc, hm = api_raw(s, "GET", GROWTH + "/heatmap", timeout=30)
    if hc != 200:
        return False, "活跃日历查询失败（HTTP %s）" % hc
    dates = _makeup_candidates(st, hm)
    if not dates:
        return True, "本月无断登，无需补签"
    done, notes = 0, []
    for d in dates[:min(cards, MAKEUP_MAX)]:
        uc, ub = api_raw(s, "POST", GROWTH + "/makeup-cards/use", {"target_date": d})
        if uc == 401:
            return (done > 0), ("补签 %s 天后登录态失效" % done if done else "登录态失效（401），补签中止")
        if _api_ok(uc, ub):
            done += 1
            cards -= 1
            notes.append(d)
            continue
        msg = str(_d(ub, "msg") or "")
        if "not broken" in msg.lower():
            # 查询后被客户端或另一轮补上：正常竞争，不算失败
            break
        return (done > 0), "补签 %s 失败：%s" % (d, msg[:40] or "HTTP %s" % uc)
    if not done:
        return True, "断登日期均已被补，无需再补"
    tail = "（剩 %s 张卡）" % cards if cards >= 0 else ""
    more = "，另有 %s 天待补" % (len(dates) - done) if len(dates) > done else ""
    return True, "补签 %s%s%s" % ("、".join(notes), tail, more)


def _op_redeem(s):
    """领取连登奖励：7/14/28 天三档，未解锁(403)按常态跳过，不刷失败。"""
    code, st = api_raw(s, "GET", GROWTH + "/streak")
    if code == 401:
        return False, "登录态失效（401），连登奖励中止"
    # 档位标识以 /streak 的 tiers 为准（传天数或档位名会被判 unknown tier）
    tier_ids = {t[0]: t[0] for t in _REDEEM_TIERS}
    rs = _d(st, "redemption_status") if isinstance(st, dict) else None
    if isinstance(rs, dict):
        for t in (rs.get("tiers") or []):
            if isinstance(t, dict) and t.get("tier") and t.get("tier") in tier_ids:
                tier_ids[t["tier"]] = t["tier"]
    cc, rb = api_raw(s, "GET", GROWTH + "/redeem/summary")
    if cc == 401:
        return False, "登录态失效（401），连登奖励中止"
    if cc != 200 or not isinstance(rb, dict) or rb.get("code") != 0:
        return False, "连登兑换状态查询失败（HTTP %s）" % cc
    got, skipped, tried = [], [], 0
    for tier, key, label, days in _REDEEM_TIERS:
        status = _d(rb, "%s_status" % key)
        if not status or status in ("claimed", "locked"):
            if status == "claimed":
                skipped.append("%s已兑" % label)
            continue
        tried += 1
        pc, pb = api_raw(s, "POST", GROWTH + "/redeem",
                         {"tier": tier_ids.get(tier, tier), "client_token": _client_token()})
        if pc == 403:
            skipped.append("%s未解锁" % label)      # 连登天数不足：业务常态
            continue
        if pc == 401:
            return (len(got) > 0), "登录态失效（401），已领 %s 档" % len(got)
        if _api_ok(pc, pb):
            bits = []
            for f, unit in (("credit_granted", "积分"), ("energy_granted", "能量"),
                            ("cards_granted", "补签卡"), ("chances_granted", "抽奖")):
                v = _d(pb, f)
                if v:
                    bits.append("+%s %s" % (v, unit))
            got.append("%s档%s" % (label, ("（%s）" % " ".join(bits)) if bits else ""))
        else:
            msg = str(_d(pb, "msg") or "")
            skipped.append("%s失败：%s" % (label, msg[:30] or "HTTP %s" % pc))
    if got:
        return True, "领取连登奖励：%s%s" % ("、".join(got),
                                          ("（%s）" % "、".join(skipped) if skipped else ""))
    if tried == 0:
        return True, "连登奖励暂无可领档位（%s）" % ("、".join(skipped) or "未满 7 天")
    return True, "连登奖励未解锁：%s" % "、".join(skipped)


def _op_draw(s):
    """抽奖（开盲盒）：机会来自连登兑换，有几次抽几次（上限 DRAW_MAX）。"""
    code, ch = api_raw(s, "GET", GROWTH + "/lottery/chances")
    if code == 401:
        return False, "登录态失效（401），抽奖中止"
    if code != 200 or not isinstance(ch, dict) or ch.get("code") != 0:
        return False, "抽奖次数查询失败（HTTP %s）" % code
    try:
        chances = int(_d(ch, "balance") or 0)
    except (TypeError, ValueError):
        return False, "抽奖次数返回格式异常"
    if chances <= 0:
        return True, "无抽奖机会（次数来自连登兑换）"
    won, left = [], chances
    for _i in range(min(chances, DRAW_MAX)):
        dc, db = api_raw(s, "POST", GROWTH + "/lottery/draw", {"client_token": _client_token()})
        if dc == 401:
            break
        if _api_ok(dc, db):
            prize = _d(db, "prize_name") or _d(db, "prize") or "未知奖品"
            if not isinstance(prize, str):
                prize = str(prize)          # prize 可能是对象/数字，直接拼接会抛 TypeError
            if _d(db, "need_address") or _d(db, "require_address"):
                prize += "（实物奖，需到成长中心填收件信息）"
            won.append(prize)
            left -= 1
            continue
        msg = str(_d(db, "msg") or "")
        if "chance" in msg.lower() or "次数" in msg:
            left = 0                        # 次数已用尽：常态，不算失败
        break
    if won:
        tail = "，还剩 %s 次" % left if left > 0 else ""
        return True, "抽中：%s%s" % ("、".join(won), tail)
    return True, "未抽到：%s" % ("次数已用尽" if left == 0 else "上游未返回奖品")


def do_streakplus(s, mode="all"):
    """连签+ 主流程：补签 → 领取连登奖励 → 抽奖。

    顺序按上游经验固定：补签会改变连登天数，先补再兑才能拿到最新解锁档位；
    抽奖放最后，其奖品名单独汇报，前面任一段失败都不影响它执行。
    """
    steps = []
    if mode in ("all", "makeup"):
        steps.append(("补签", _op_makeup))
    if mode in ("all", "redeem"):
        steps.append(("连登奖励", _op_redeem))
    if mode in ("all", "draw"):
        steps.append(("抽奖", _op_draw))
    parts, ok_all = [], True
    for label, fn in steps:
        try:
            ok, text = fn(s)
        except Exception as e:
            ok, text = False, "%s异常（%s）" % (label, str(e)[:60])
        ok_all = ok_all and ok
        if text:
            parts.append(text)
    return {"ok": ok_all, "msg": "；".join(parts) or "连签+：无可执行项"}


# ───────────────────────── 统一接口 ─────────────────────────
def load_accounts():
    accs = fs.load_accounts()
    # 昵称预热（只加在内存 dict，不落盘）：Keycloak JWT 的 nickname 声明。
    # 放在这里而不是只放 read_account，是因为单账号软超时会复用上轮快照，
    # 快照里没有 nickname —— 有 ent 兜底才能保证第一行一直是真名。
    for _nm, _ent in (accs or {}).items():
        if isinstance(_ent, dict) and not _ent.get("nickname"):
            _n = str(_jwt_claim(_ent.get("access_token") or _ent.get("refresh_token") or "",
                                "nickname") or "").strip()
            if _n:
                _ent["nickname"] = _n
    return accs


def _ensure_token(ent):
    at, rt = ent.get("access_token", ""), ent.get("refresh_token", "")
    if not at and rt:
        at, _ = fs.refresh(rt)
    return at


def _persist_token(name, ent, at, rt):
    """续期结果写回凭据文件（保持 DPAPI 字段加密与身份键名）。

    2026-11-04：WorkBuddy 的 access_token 是 opaque token（JWT 里没有 exp），
    本地无法按过期时间预判，只能靠上游 401 触发续期；因此拿不到新 token 的
    写回就等于每轮刷新都白续一次。返回实际写回的路径，未命中返回 ""。
    """
    import secret_box
    phone = str((ent or {}).get("phone") or "").strip()
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    for path in fs._store_candidates():
        if not path or not os.path.exists(path):
            continue
        try:
            raw = json.load(open(path, encoding="utf-8"))
        except Exception:
            continue
        plain = secret_box.decrypt_obj(raw)
        hit = False
        if isinstance(plain, list):
            for it in plain:
                if not isinstance(it, dict):
                    continue
                key = str(it.get("alias") or it.get("phone") or it.get("name") or "")
                if key and (key == name or (phone and str(it.get("phone") or "") == phone)):
                    it["access_token"] = at
                    it["refresh_token"] = rt
                    it["renewed_at"] = stamp
                    hit = True
                    break
        elif isinstance(plain, dict):
            v = plain.get(name)
            if isinstance(v, dict):
                v["access_token"] = at
                v["refresh_token"] = rt
                v["renewed_at"] = stamp
                hit = True
        if not hit:
            continue
        tmp = path + ".renew.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(secret_box.encrypt_obj(plain), f, ensure_ascii=False, indent=2)
            os.replace(tmp, path)          # 原子替换：半截文件会让整个平台的号一起消失
            return path
        except Exception:
            try:
                os.remove(tmp)
            except OSError:
                pass
            return ""
    return ""


def _renew(name, ent):
    """用 refresh_token 换新 access_token 并落盘；失败返回 None。"""
    rt = str((ent or {}).get("refresh_token") or "").strip()
    if not rt:
        return None
    at, new_rt = fs.refresh(rt)
    if not at:
        return None
    _persist_token(name, ent, at, new_rt or rt)
    return at


def _read_all(s):
    """六个端点并行拉取，返回 {key: (http_status, json)}。"""
    import concurrent.futures as _cf
    jobs = {
        "resource": ("/v2/billing/meter/get-user-resource", "POST"),
        "summary": ("/billing/meter/get-user-resource-summary", "POST"),
        "status": ("/v2/billing/meter/checkin-activity-status", "POST"),
        "prof": ("/v2/activity/growth/profile", "GET"),
        "energy": ("/v2/activity/growth/energy", "GET"),
        "travel": ("/v2/activity/growth/buddy/travel/status", "GET"),
    }
    with _cf.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {k: ex.submit(fs.getj_ex, s, p, m) for k, (p, m) in jobs.items()}
        return {k: f.result() for k, f in futs.items()}


def _ensure_alive(name, ent, s):
    """任务前置探活：access_token 401 就续期并重建会话，返回（可能换过的）session。

    签到/派猫走的是同一把 token，不探活会直接拿到「签到失败（网络异常）」这种
    与真实原因无关的文案（2026-11-04 三个号全部 401 时即如此）。
    """
    code, _j = fs.getj_ex(s, "/v2/activity/growth/profile", "GET")
    if code != 401:
        return s
    new_at = _renew(name, ent)
    if not new_at:
        return s
    ent["access_token"] = new_at
    return fs.sess(new_at)



def _loc_name(loc):
    """旅行目的地：接口给的是对象 {id,code,name,...}，前端只显示名字。"""
    if isinstance(loc, dict):
        return loc.get("name") or loc.get("code") or ""
    return str(loc or "")


def _phone_of(ent, at=""):
    """账号手机号：优先凭据文件里的 phone，兑底 JWT preferred_username（续期预填用）。"""
    p = str((ent or {}).get("phone") or "").strip()
    if p:
        return p
    return str(_jwt_claim(at, "preferred_username") or "").strip()


def _fail(name, phone, msg, nick=""):
    """读取失败的占位账号：必须带 ok=False + 具体原因，前端才会显示「凭据异常」。

    2026-11-04 之前 401 被 getj 压成 {}，卡片仍是 ok=True、积分 0、Buddy「状态未知」，
    看起来像「功能没做」，实际是登录态过期——这是本次三个号「状态未知」的直接成因。
    """
    return {"name": name, "ok": False, "error": msg,
            "level": "?", "energy": None, "streak_days": None,
            "signed_today": False, "credits": {"remain": 0, "total": 0, "used": 0},
            "packages": [], "buddy": {"state": "unknown"},
            "extra": {"phone": phone, "nickname": nick}}


def read_account(name, ent):
    at = _ensure_token(ent)
    phone = _phone_of(ent, at)
    # 昵称：access_token 是 Keycloak JWT，payload 里直接有 nickname（实测「一只总柴」）
    nick = str(_jwt_claim(at, "nickname") or "").strip()
    if not at:
        return _fail(name, phone, "凭据缺失或已失效，请重新运行 workbuddy_login.py 登录", nick)

    s = fs.sess(at)
    # 六个端点相互独立，并行拉取（串行 6×RTT 曾致单号 6s+，拖慢整体同步）
    res = _read_all(s)
    codes = [c for (c, _j) in res.values()]

    # 整号 401 = access_token 失效。WorkBuddy 的 access_token 是 opaque token，
    # 本地无法按 exp 预判，只能靠 401 触发：先用 refresh_token 续期再重试一次，
    # 续期成功即落盘（否则下一轮刷新又要重来一遍）。
    if codes and all(c == 401 for c in codes):
        new_at = _renew(name, ent)
        if new_at:
            s = fs.sess(new_at)
            res = _read_all(s)
            codes = [c for (c, _j) in res.values()]
        if not new_at or (codes and all(c == 401 for c in codes)):
            return _fail(name, phone, "登录态已失效（HTTP 401），refresh_token 无法续期，请重新登录", nick)

    resource, summary = res["resource"][1], res["summary"][1]
    status, prof = res["status"][1], res["prof"][1]
    energy = res["energy"][1]
    tcode, travel = res["travel"]

    sd = (status or {}).get("data") or {}
    td = (travel or {}).get("data") or {}
    pd = (prof or {}).get("data") or {}

    # travel 非 200 时不能把「取不到」当成业务状态 unknown，否则前端只能显示
    # 「状态未知」，与「确实没有数据」无法区分（2026-11-04）。
    state = td.get("state") or ("read_error" if tcode != 200 else "unknown")
    limit_reached = bool(td.get("daily_limit_reached"))
    arrive_in = 0
    if state == "traveling":
        arrive_in = max(0, (int(td.get("arrive_at", 0)) - int(td.get("server_now", 0))) // 60)
    # 关键修正：出行+领礼物都做完后，接口把 state 退回 "idle"（location=null, buddy_id=0），
    # 但 daily_limit_reached 仍为 true。此时不能显示成「在家待命」（那意味着还能再派一次），
    # 应显示「今日已完成」。
    if state == "idle" and limit_reached:
        state = "done"

    pkgs = fs.build_packages(resource)
    if not pkgs:
        pkgs = fs.build_packages_legacy(summary)
    remain = sum(p["remain"] for p in pkgs) if pkgs else int(sd.get("total_credits") or 0)
    total = sum(p["amount"] for p in pkgs) if pkgs else remain

    # 连签+（抽奖/补签/连登奖励）快照：独立于主读取，失败只让该模块显示「读取失败」，
    # 不能把整张卡拖成 ok=False（两者是可分离的状态来源）。
    try:
        sp = read_streak_state(s, name)
    except Exception:
        sp = None

    return {
        "name": name, "ok": True,
        "level": ("Lv.%s" % pd["level"]) if pd.get("level") is not None else "?",
        "energy": ((energy or {}).get("data") or {}).get("balance"),
        "streak_days": sd.get("streak_days"),
        "signed_today": bool(sd.get("today_checked_in")),
        "credits": {"remain": remain, "total": total, "used": max(0, total - remain)},
        "credits_ok": res["resource"][0] == 200,
        "packages": pkgs,
        "extra": {"phone": phone, "nickname": nick,
                  "streakplus": sp if sp else {"read_error": True}},
        "buddy": {"state": state, "arrive_in_min": arrive_in,
                  "travel_http": tcode,
                  "location": _loc_name(td.get("location")),
                  "daily_limit_reached": limit_reached,
                  "can_travel": (state == "idle"),
                  "letter": ((td.get("letter") or {}) or {}).get("guide_text") if state == "arrived" else None},
    }


def run_task(name, ent, task_key):
    at = _ensure_token(ent)
    if not at:
        return {"ok": False, "msg": "凭据失效，请重新登录"}
    s = _ensure_alive(name, ent, fs.sess(at))
    if task_key == "checkin":
        ok, msg, _c = do_sign(s)
        return {"ok": ok, "msg": msg}
    if task_key == "travel":
        tr = do_travel(s)
        return {"ok": tr.get("ok"), "msg": tr.get("msg"), "state": tr.get("state")}
    if task_key == "chat":
        ch = do_chat(s)
        return {"ok": ch.get("ok"), "msg": ch.get("msg")}
    # 连签+：一条主任务（一键执行走这里）+ 三个子动作（卡片按钮单独触发）
    if task_key in ("streakplus", "streak_makeup", "streak_redeem", "streak_draw"):
        mode = {"streakplus": "all", "streak_makeup": "makeup",
                "streak_redeem": "redeem", "streak_draw": "draw"}[task_key]
        try:
            r = do_streakplus(s, mode)
        except Exception as e:
            r = {"ok": False, "msg": "连签+执行异常：%s" % str(e)[:60]}
        _hist_add(name, mode, r.get("msg") or "")
        return r
    return {"ok": False, "msg": "未知任务"}
