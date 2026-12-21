# -*- coding: utf-8 -*-
"""
ZCode（z.ai 官方客户端）· 看板平台适配器
════════════════════════════════════════════════════════════════════════
接口口径（2026-11-14 依 GitHub 社区实测 + 官方客户端源码 + 本机实测修订）：

  登录态    ~/.zcode/v2/credentials.json → 键 `zcodejwttoken`
            （enc:v1:<iv>.<tag>.<ct>，AES-256-GCM，key = sha256(回退串)，见 local_import.read_zcode）
  额度      GET  /api/v1/zcode-plan/billing/balance?app_version=<版本>  （2026-11 新口径）
            → data.{server_time, plans[], balances[]}
              balances[]: total_units / used_units / remaining_units /
                          capabilities:["model:glm-5.3-flash"] / expires_at
              plans[]:    plan_id / name / status / starts_at / ends_at / entitlements[]
  发现      GET  /api/v1/marketing/touch?seq=N
            → data.{server_time, language, deliveries[]}
              deliveries[] 按 resource_position = "banner" | "popup" 区分；
              plan_id 在 banner.buttons[].action.type="claim_zcode_plan" 的 args；
              套餐详情在 banner.background.args.zcode_plan
              （name / starts_at / ends_at / entitlements[].grant_units / priority）
  领取      POST /api/v1/zcode-plan/billing/claim   body {"plan_id":"..."}
            外部请求恒 3007 captcha verify failed；重复领 1003 target already exists；
            领完 deliveries 消失；App 补 POST /marketing/touch/action {"action_type":"confirm"}

2026-11-03 起上游变更（勿回退）：
  * `billing/current` / `billing/preview` 恒回 `code:0` 且**无 data 键**，客户端 3.17 起
    已不再轮询 preview；套餐改由 marketing/touch 的 banner 下发（旧 `card` 改名 `banner`）。
  * 上游按 `X-ZCode-App-Version` 灰度投放：3.16.3 → deliveries 全空；3.17.1/3.17.2/3.18.x → 有。
    2026-12-21：客户端已到 4.2.1（12-15 发布），3.17.2 版本头已过旧；默认版本头/UA 同步 4.2.1。
  * `seq` 是**进程内自增的日志定位序号，不是分页**，不改变投放判断（官方 marketingTouchService.ts）。
  * 窗口按上游 `starts_at` / `ends_at`（北京时间 CST）判断，不用本机时钟。
  * 领取需阿里云滑块 + App 内点击；看板只监测/提示，**不伪造 claim 或 confirm 上报**
    （社区有 3012「异常活动」风控案例）。

社区证据：magpie-community/plugins#676 + PR#678（0.1.45/0.1.46）、
ProvidersPlugin/Agent2Providers#32、longphamdev/Zcode2Api#25（2026-11-13）、
官方 zai-org/ZCode@a9fe401（docs/marketing-touch-client.md、
packages/services/src/model-provider/zaiStartPlanBilling.ts）。
"""
import os
import sys
import json
import time
import uuid
import datetime

try:
    from ._util import dec_cred, enc_cred
except ImportError:  # 被独立脚本直接加载时的兜底
    dec_cred = enc_cred = (lambda o: o)


try:
    import requests
except ImportError:
    sys.exit("缺少依赖 requests，请先：pip install requests")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

try:                       # 凭据数据目录（2026-10-12 外移到 %LOCALAPPDATA%）
    from .. import data_dir as _dd
except ImportError:        # platforms 被当顶层包导入（server.py 方式）→ 平铺导入
    try:
        import data_dir as _dd
    except ImportError:
        _dd = None


def _acc_paths(name):
    """凭据文件读点候选：DATA_DIR → ROOT → HERE。"""
    if _dd is not None:
        return _dd.candidates(name)
    return [os.path.join(ROOT, name), os.path.join(HERE, name)]

PLATFORM = "zcode"
LABEL = "ZCode（z.ai）"
TASKS = [{"key": "checkin", "label": "领取赠送额度", "daily": True}]

BASE = (os.environ.get("ZCODE_HOST") or "https://zcode.z.ai").rstrip("/")
# 2026-11-14：`current` / `preview` 已废弃（恒回 code:0 无 data），保留常量仅供排障参考。
CURRENT_PATH = "/api/v1/zcode-plan/billing/current"
PREVIEW_PATH = "/api/v1/zcode-plan/billing/preview"
BALANCE_PATH = "/api/v1/zcode-plan/billing/balance"
CLAIM_PATH = "/api/v1/zcode-plan/billing/claim"
TOUCH_PATH = "/api/v1/marketing/touch"
TOUCH_ACTION_PATH = "/api/v1/marketing/touch/action"

# 2026-12-21：上游按 X-ZCode-App-Version 灰度投放（3.17.x 已过旧，社区反馈 4.1.2
# 原生客户端仍走同一组 billing/balance + marketing/touch 接口）。对齐最新正式版 4.2.1
# （2026-12-15 发布），可用 ZCODE_APP_VERSION 覆盖。
APP_VERSION = os.environ.get("ZCODE_APP_VERSION") or "4.2.1"
PLATFORM_KEY = "win32-x64" if os.name == "nt" else "darwin-arm64"
CLIENT_LANG = os.environ.get("ZCODE_CLIENT_LANG") or "zh-CN"
CST_OFFSET = 8 * 3600


def _device_mid(secret):
    """客户端会带一个稳定的 X-Device-Mid（uuid）。这里由凭据派生，保证跨次运行一致。"""
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "zcode-device-%s" % (secret or "anon")))


def _hdr(token, secret=""):
    return {
        "Authorization": "Bearer " + token,
        "Accept": "application/json, text/plain, */*",
        "Content-Type": "application/json",
        "User-Agent": "ZCode/%s" % APP_VERSION,
        "X-ZCode-App-Version": APP_VERSION,
        "X-Platform": PLATFORM_KEY,
        "X-Client-Language": CLIENT_LANG,
        "X-Device-Mid": _device_mid(secret),
        "Origin": BASE,
        "Referer": BASE + "/",
    }


# 官方语义：每进程一个自增序号，仅供服务端日志定位；失败也消耗，不是分页参数。
_seq = [0]


def _next_seq():
    _seq[0] += 1
    return _seq[0] - 1


def _req(token, path, method="GET", body=None, secret="", timeout=25):
    """返回 (status_code, parsed_json_or_text)"""
    hdr = _hdr(token, secret)
    data = json.dumps(body) if body is not None else None
    try:
        r = requests.request(method.upper(), BASE + path, headers=hdr, data=data,
                             timeout=timeout, verify=False)
    except Exception as e:
        return 0, {"error": str(e)[:160]}
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {"raw": r.text[:300]}


def _ok(j):
    return isinstance(j, dict) and j.get("code") == 0


def _data(j):
    return (j or {}).get("data") or {}


def _num(v):
    """安全转 float（可能是 str / None / int）。"""
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _epoch(v):
    """上游时间戳 → epoch 秒；兼容秒 / 毫秒 / 数字字符串。"""
    n = _num(v)
    if n <= 0:
        return 0
    if n > 1e11:            # 毫秒
        n /= 1000.0
    return int(n)


def _cst(ts):
    """epoch 秒 → 'MM-DD HH:MM'（北京时间），无效返回空串。"""
    if not ts:
        return ""
    try:
        tz = datetime.timezone(datetime.timedelta(hours=8))
        return datetime.datetime.fromtimestamp(ts, tz).strftime("%m-%d %H:%M")
    except (ValueError, OverflowError, OSError):
        return ""


def _human(n):
    """大额 Token 数 → 可读短文本（卡片主数字用，避免 300,000,000 撑爆布局）。"""
    n = float(n or 0)
    if n >= 1e8:
        return "%.2f 亿" % (n / 1e8)
    if n >= 1e4:
        return "%.2f 万" % (n / 1e4)
    return "%d" % int(n)


def _window_text(p):
    """按上游 starts_at/ends_at 生成窗口文案（CST），不要用本机时钟猜 19:00。"""
    s, e = _cst(p.get("starts_at")), _cst(p.get("ends_at"))
    if s and e:
        return "%s → %s CST" % (s, e)
    if e:
        return "至 %s CST" % e
    return ""


# ───────────────────────── 凭据 ─────────────────────────
def load_accounts():
    """凭据来源（优先级从高到低）：
       1) 环境变量 ZCODE_TOKEN（+ ZCODE_SECRET 可选，用于派生 Device-Mid）
       2) ROOT/zcode_accounts.json 或 HERE/zcode_accounts.json
    """
    accs = {}
    tok = (os.environ.get("ZCODE_TOKEN", "") or "").strip()
    if tok:
        accs["ZCode"] = {"token": tok, "secret": (os.environ.get("ZCODE_SECRET") or "").strip()}
    for path in _acc_paths("zcode_accounts.json"):
        if not os.path.exists(path):
            continue
        try:
            data = dec_cred(json.load(open(path, encoding="utf-8")))
        except Exception:
            continue
        if isinstance(data, dict):
            items = [(str(k), v) for k, v in data.items()]
        elif isinstance(data, list):
            items = [(str(it.get("name") or "ZCode%d" % (i + 1)), it) for i, it in enumerate(data)]
        else:
            items = []
        for nm, v in items:
            if isinstance(v, dict) and v.get("token"):
                accs[nm] = {"token": v["token"].strip(),
                            "secret": (v.get("secret") or "").strip(),
                            "user_id": v.get("user_id")}
    return accs


# ───────────────────── 营销位（发现源） ─────────────────────
def _walk(obj, action_ids, plan_docs):
    """递归找 claim_zcode_plan 的 plan_id 与 zcode_plan 套餐文档。

    新 schema 里两者都不在顶层：前者藏在 banner.buttons[].action.args，
    后者藏在 banner.background.args.zcode_plan。递归比写死层级更抗上游微调。
    """
    if isinstance(obj, dict):
        act = obj.get("action")
        if isinstance(act, dict) and str(act.get("type") or "") == "claim_zcode_plan":
            args = act.get("args") if isinstance(act.get("args"), dict) else {}
            pid = args.get("plan_id") or act.get("plan_id")
            if pid:
                action_ids.append(str(pid))
        doc = obj.get("zcode_plan")
        if isinstance(doc, dict) and doc.get("plan_id"):
            plan_docs.append(doc)
        for v in obj.values():
            _walk(v, action_ids, plan_docs)
    elif isinstance(obj, list):
        for v in obj:
            _walk(v, action_ids, plan_docs)


def _parse_touch(j):
    """→ {ok, server_time, deliveries[], plans[], error}"""
    d = _data(j) if _ok(j) else {}
    deliveries = d.get("deliveries") or []
    if not isinstance(deliveries, list):
        deliveries = []
    now = _epoch(d.get("server_time")) or int(time.time())

    action_ids, docs = [], []
    _walk(deliveries, action_ids, docs)
    doc_by_id = {}
    for doc in docs:
        doc_by_id.setdefault(str(doc.get("plan_id")), doc)

    brief = []
    for x in deliveries:
        if not isinstance(x, dict):
            continue
        brief.append({
            "campaign_id": str(x.get("campaign_id") or x.get("campaignId") or ""),
            "resource_position": str(x.get("resource_position") or ""),
            "title": str(x.get("title") or x.get("name") or ""),
        })

    plans, seen = [], set()
    for pid in action_ids:
        if pid in seen:
            continue
        seen.add(pid)
        doc = doc_by_id.get(pid) or {}
        ents = [e for e in (doc.get("entitlements") or []) if isinstance(e, dict)]
        grant = 0
        for e in ents:
            grant += int(_num(e.get("grant_units") or e.get("grantUnits")))
        starts, ends = _epoch(doc.get("starts_at")), _epoch(doc.get("ends_at"))
        if ends and ends <= now:
            window = "expired"
        elif starts and starts > now:
            window = "upcoming"
        elif starts or ends:
            window = "active"
        else:
            window = "unknown"
        plans.append({
            "plan_id": pid,
            "name": str(doc.get("name") or pid),
            "starts_at": starts,
            "ends_at": ends,
            "grant_units": grant,
            "priority": _num(doc.get("priority")),
            "window": window,
            "window_text": _window_text({"starts_at": starts, "ends_at": ends}),
            "entitlements": [{"show_name": str(e.get("show_name") or ""),
                              "grant_units": int(_num(e.get("grant_units") or e.get("grantUnits")))}
                             for e in ents],
        })
    plans.sort(key=lambda p: -p["priority"])
    return {
        "ok": _ok(j),
        "server_time": now,
        "deliveries": brief,
        "plans": plans,
        "error": None if _ok(j) else ("营销位查询失败：%s" % str(j)[:110]),
    }


# ───────────────────── 已领额度（余额） ─────────────────────
def _parse_balance(j):
    """→ {ok, server_time, plans[], credits, state, window_text, error}

    state: active（生效中）/ pending（已领待生效）/ expired（已过期）/ none（无额度）
    """
    d = _data(j) if _ok(j) else {}
    now = _epoch(d.get("server_time")) or int(time.time())
    plans = [p for p in (d.get("plans") or []) if isinstance(p, dict)]
    balances = [b for b in (d.get("balances") or []) if isinstance(b, dict)]

    live, pending, expired = [], [], []
    for p in plans:
        st = str(p.get("status") or "").strip().lower()
        starts, ends = _epoch(p.get("starts_at")), _epoch(p.get("ends_at"))
        if ends and ends <= now:
            st = "expired"
        elif st == "pending" or (starts and starts > now):
            st = "pending"
        elif st not in ("active", "expired"):
            st = "active" if not st else st
        row = {"plan_id": str(p.get("plan_id") or ""),
               "name": str(p.get("name") or p.get("plan_id") or "Start Plan"),
               "status": st, "starts_at": starts, "ends_at": ends,
               "window_text": _window_text({"starts_at": starts, "ends_at": ends})}
        if st == "expired":
            expired.append(row)
        elif st == "pending":
            pending.append(row)
        else:
            live.append(row)

    # 过期套餐名下的额度桶不计入可用额度（官方 zaiStartPlanBilling.ts 同款过滤）
    expired_ids = {p["plan_id"] for p in expired if p["plan_id"]}
    total = used = remain = 0.0
    for b in balances:
        exp = _epoch(b.get("expires_at"))
        if exp and exp <= now:
            continue
        if b.get("plan_id") and str(b["plan_id"]) in expired_ids:
            continue
        t = _num(b.get("total_units"))
        u = _num(b.get("used_units"))
        r = _num(b.get("remaining_units"))
        if not r and t:
            r = max(t - u, 0.0)
        total += t
        used += u
        remain += r

    if live:
        state = "active"
    elif pending:
        state = "pending"
    elif expired:
        state = "expired"
    else:
        state = "none"
    win = ""
    for p in (live + pending):
        if p["window_text"]:
            win = p["window_text"]
            break
    return {
        "ok": _ok(j),
        "server_time": now,
        "plans": live + pending + expired,
        "credits": {"remain": remain, "total": total, "used": used},
        "state": state,
        "window_text": win,
        "error": None if _ok(j) else ("额度查询失败：%s" % str(j)[:110]),
    }


def _fetch(token, secret):
    """一次采集：余额 + 营销位（不再轮询废弃的 billing/current / billing/preview）。"""
    st_b, j_b = _req(token, "%s?app_version=%s" % (BALANCE_PATH, APP_VERSION), secret=secret)
    bal = _parse_balance(j_b)
    if st_b in (401, 403):
        return None, None, "login_expired"
    if st_b == 429:
        bal["error"] = "额度接口限流（HTTP 429），本轮暂按营销位结果展示"
    st_t, j_t = _req(token, "%s?seq=%d" % (TOUCH_PATH, _next_seq()), secret=secret)
    touch = _parse_touch(j_t)
    if st_t == 429:
        touch["error"] = "营销位接口限流（HTTP 429），下轮自动重试"
    return bal, touch, None


def _state_of(bal, touch):
    """状态判定：已领生效 / 已领待生效 / 有可领 / 未到窗口 / 上期已过期 / 暂无投放。"""
    # 采集失败 ≠ 没有投放；必须如实提示，避免把限流说成「今天没发鸡蛋」
    if not touch["ok"]:
        return "error", [], [], ("营销位接口限流，稍后重试" if bal["ok"] else "上游查询失败，稍后重试")
    claim_now = [p for p in touch["plans"] if p["window"] in ("active", "unknown")]
    upcoming = [p for p in touch["plans"] if p["window"] == "upcoming"]
    if bal["state"] in ("active", "pending"):
        return ("active" if bal["state"] == "active" else "pending",
                claim_now, upcoming,
                "已领·生效中" if bal["state"] == "active" else "已领·待生效")
    if claim_now:
        return "claimable", claim_now, upcoming, "有可领（需客户端点）"
    if upcoming:
        return "upcoming", claim_now, upcoming, "未到领取窗口"
    if bal["state"] == "expired":
        return "expired", claim_now, upcoming, "上期已过期"
    return "none", claim_now, upcoming, "暂无投放"


# ───────────────────────── 读取 ─────────────────────────
def read_account(name, ent):
    # 续期按钮预填用：ZCode 凭据无手机号，键名是 11 位手机号时兜底（用户以手机号备注命名）
    _phone = str(ent.get("phone") or (name if name.isdigit() and len(name) == 11 else "") or "")
    empty = {"name": name, "ok": False, "error": None, "level": "ZCode",
             "signed_today": False,
             "credits": {"remain": 0, "total": 0, "used": 0},
             "packages": [], "extra": {"phone": _phone}}
    token = (ent.get("token") or "").strip()
    if not token:
        empty["error"] = "未配置 token（请点「从本地客户端导入」）"
        return empty
    secret = (ent.get("secret") or "").strip()

    bal, touch, fatal = _fetch(token, secret)
    if fatal == "login_expired":
        empty["error"] = "登录态已失效，请在 ZCode 客户端重新登录后再次导入"
        return empty
    if bal is None or touch is None:
        empty["error"] = "上游查询失败，请稍后重试"
        return empty

    state, claim_now, upcoming, daily_status = _state_of(bal, touch)
    credits = bal["credits"]
    owned = bal["plans"]
    focus = (owned[:1] or claim_now[:1] or upcoming[:1] or [{}])[0]
    window_text = bal["window_text"] or (focus.get("window_text") or "")
    reward = claim_now[0].get("grant_units") if claim_now else 0
    if not reward and bal["state"] in ("active", "pending"):
        reward = int(credits["total"])

    extra = {
        "phone": _phone,
        "user_id": ent.get("user_id"),
        # 兼容前端既有字段
        "can_sign_in": bool(claim_now),
        "plan_count": len(owned),
        "claimable_count": len(claim_now),
        "delivery_count": len(touch["deliveries"]),
        "today_reward": reward or None,
        "today_kind": "Token",
        "captcha_required": bool(claim_now),
        "plans": [{"id": p.get("plan_id"), "name": p.get("name")} for p in (owned + claim_now)][:8],
        "deliveries": touch["deliveries"][:8],
        # 2026-11-14 新增：准确状态 + 额度展示
        "gift_state": state,
        "daily_status": daily_status,
        "credit_unit": "Token",
        "quota_text": _human(credits["remain"]) if credits["remain"] > 0 else None,
        "quota_remaining": int(credits["remain"]),
        "quota_total": int(credits["total"]),
        "quota_used": int(credits["used"]),
        "window_text": window_text,
        "upcoming_count": len(upcoming),
        "app_version": APP_VERSION,
        "balance_error": bal.get("error"),
        "touch_error": touch.get("error"),
    }
    lv = "ZCode"
    if owned:
        lv = "ZCode · " + owned[0]["name"]
    elif claim_now:
        lv = "ZCode · 有可领套餐"
    return {
        "name": name,
        "ok": True,
        "error": None,
        "level": lv,
        # 无可领 ≠ 已签；只有余额里确实存在本期套餐才算「今日已领」
        "signed_today": state in ("active", "pending"),
        "credits": {"remain": credits["remain"], "total": credits["total"],
                    "used": credits["used"]},
        "packages": [],       # 额度明细走 extra，避免通用「分」口径混淆
        "extra": extra,
    }


# ───────────────────────── 领取 ─────────────────────────
def run_task(name, ent, task_key):
    """只做发现与提示：外部 claim 必被 3007 滑块拦截，看板不伪造 claim / confirm 上报。"""
    if task_key != "checkin":
        return {"ok": False, "msg": "未知任务"}
    token = (ent.get("token") or "").strip()
    if not token:
        return {"ok": False, "msg": "未配置 token"}
    secret = (ent.get("secret") or "").strip()

    bal, touch, fatal = _fetch(token, secret)
    if fatal == "login_expired":
        return {"ok": False, "msg": "登录态已失效，请在 ZCode 客户端重新登录后再次导入"}
    if bal is None or touch is None:
        return {"ok": False, "msg": "上游查询失败，请稍后重试"}

    state, claim_now, upcoming, daily_status = _state_of(bal, touch)
    if state in ("active", "pending"):
        msg = "本期套餐已领取（%s）%s，无需重复领取" % (
            daily_status, ("，" + bal["window_text"]) if bal["window_text"] else "")
        return {"ok": True, "msg": msg, "state": "already"}
    if claim_now:
        names = "、".join("%s（+%s Token）" % (p["name"], _human(p["grant_units"]))
                         for p in claim_now[:3] if p["grant_units"])
        if not names:
            names = "、".join(p["name"] for p in claim_now[:3])
        win = claim_now[0].get("window_text") or ""
        return {"ok": False,
                "msg": "有 %d 个待领套餐（%s）%s；领取需阿里云滑块验证，请在 ZCode 客户端"
                       "左下角「领 Token」Banner 点一下（外部请求会被 3007 拦截）"
                       % (len(claim_now), names, ("，窗口 " + win) if win else ""),
                "state": "manual"}
    if upcoming:
        win = upcoming[0].get("window_text") or "以客户端显示为准"
        return {"ok": True, "msg": "本期套餐尚未到领取窗口（%s），到点后再点领取" % win,
                "state": "upcoming"}
    if state == "expired":
        return {"ok": True, "msg": "上一期赠送套餐已过期，等待下一期投放", "state": "expired"}
    if state == "error":
        return {"ok": False, "msg": "上游查询失败或限流，尚未确认是否有可领套餐，请稍后重试",
                "state": "error"}
    return {"ok": True,
            "msg": "暂无可领额度（赠送为不定时发放，通常 19:00 起投放，稍后再试）",
            "state": "none"}
