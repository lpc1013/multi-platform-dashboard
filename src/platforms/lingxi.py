# -*- coding: utf-8 -*-
"""
WPS 灵犀（智点）平台适配器
════════════════════════════════════════════════════════════════════════
凭据：wps_sid cookie（从本机 WPS 灵犀客户端解密得到，见 local_import.read_lingxi）

接口（全部来自灵犀客户端 app.asar 内的真实调用，非猜测）：
  GET  /api/public/v1/tasks                     任务列表（含 daily_check_in）
  POST /api/public/v1/tasks/{task_key}/claim    领取（签到 task_key = daily_check_in）
  GET  /api/public/v1/credits/balance           智点余额（按批次列出）

客户端的领取逻辑（asar 中原文）：
  const kZ="/api/public/v1/tasks";
  function dVe(t){return Et.get(kZ, TZ({params:t}))}
  function Bne(t,e){return Et.post(`${kZ}/${t}/claim`, void 0, TZ(...))}
  const Ble="daily_check_in";
均带 withCredentials:true → 即靠 wps_sid cookie 鉴权。
"""
import os
import json
import time
import threading
import urllib.request
import urllib.error
import urllib.parse

try:
    from ._util import dec_cred, enc_cred
except ImportError:  # 被独立脚本直接加载时的兜底
    dec_cred = enc_cred = (lambda o: o)



try:                       # 包内导入（server.py: import platforms.lingxi）
    from ._util import to_float as _num
except ImportError:        # 直接以脚本运行（python platforms/lingxi.py）时的兜底
    def _num(v, default=0.0):
        try:
            return float(v)
        except (TypeError, ValueError):
            return default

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

LABEL = "WPS 灵犀"
TASKS = [{"key": "checkin", "label": "每日签到"}]

BASE = "https://lingxi.wps.cn"
CHECKIN_KEY = "daily_check_in"
TASKS_PATH = "/api/public/v1/tasks"
BALANCE_PATH = "/api/public/v1/credits/balance"

# ── 反代（agent-runtime）协议常量 ─────────────────────────────────────
# 2026-12-21 本机实测打通：一次对话 = 三步握手（建会话 → 领 run → chat/completions）。
# 协议来自桌面客户端 app-server，社区记录高度一致（lingxi2api / magpie-wps-lingxi /
# dsh-connect-lingxi），本机三账号逐项复验通过。踩坑（实测）：自定义头值必须是
# `lingxi_claw`（写成 cowork_client/agent 会被当非法客户端 → 首帧直接 AuditFailed），
# 且必须补 x-kso-* 设备指纹 Cookie，缺则 401。
SESSIONS_PATH = "/api/aioffice/v1/cowork/sessions"       # 建会话（session_id）
RUNS_PATH = "/api/public/v1/credits/runs"                 # 领 run（计费单元）
CHAT_PATH = "/api/public/v1/agent-runtime/chat/completions"  # SSE 推理
PLANS_PATH = "/api/aioffice/v1/sessions/plans"            # 模型目录（key/倍率/上下文）
PROFILE_PATH = "/api/public/v1/account/profile"           # 身份（uid/昵称）校验

CLIENT_TYPE = "lingxi_claw"        # X-Client-Type / X-Cc-Agent-Type 必须同值
CLIENT_LANG = "zh-CN"
KSO_APP_NAME = "win-lingxi-desktop"
KSO_APP_VERSION = "1.3.31"

# 目录拉取失败时的静态兜底（2026-12-21 实测目录，仅用于离线不空列表）
_FALLBACK_MODELS = [
    {"key": "deepseek-v4.1-flash-1214", "name": "DeepSeek V4.1 Flash",
     "multiplier": "~0.12x", "max_context_tokens": 1048576, "max_new_tokens": 131072},
    {"key": "deepseek-v4-pro-0813", "name": "DeepSeek V4 Pro",
     "multiplier": "0.40x", "max_context_tokens": 1048576, "max_new_tokens": 131072},
    {"key": "qwen3.8_flash", "name": "Qwen3.8-Flash",
     "multiplier": "~0.08x", "max_context_tokens": 1048576, "max_new_tokens": 131072},
    {"key": "GLM-5.3-Flash", "name": "GLM-5.3-Flash",
     "multiplier": "~0.11x", "max_context_tokens": 1048576, "max_new_tokens": 131072},
    {"key": "kimi-k3", "name": "Kimi-K3",
     "multiplier": "1.60x", "max_context_tokens": 1048576, "max_new_tokens": 1048576},
    {"key": "hy4-flash", "name": "Hy4-Flash",
     "multiplier": "0.04x", "max_context_tokens": 1048576, "max_new_tokens": 65536},
]
# 模型目录缓存（60s；热路径不重复打上游）
# 2026-12-21：缓存改为「按账号」且**始终生效**。旧实现只在 ent is None 时查缓存，
# 而 resolve_dsflash_model / model_ids / pick_default_model 全都传了 ent —— 于是
# 每次 ds-flash 请求与每次反代面板加载都要对每个灵犀号打一次 /sessions/plans
# （超时 (10,25) 秒，2 个号顺序执行 → 面板卡 8~10 秒，且拉高首字延迟）。
_CAT_TTL = 1800
_CAT_FAIL_TTL = 20
_cat_cache = {}          # acct_key -> (ts, models_list, ok)
_cat_refreshing = set()
_cat_lock = threading.Lock()


def _acct_key(ent, name=""):
    if name:
        return str(name)
    s = str((ent or {}).get("wps_sid") or (ent or {}).get("token") or "")
    return ("tok:" + s[:32]) if s else "default"

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) WPS-LingXi/1.3.13 Chrome/146.0.7680.177 Safari/537.36")


# ───────────────────────── 凭据 ─────────────────────────
def load_accounts():
    """凭据来源（优先级从高到低）：
       1) 环境变量 LINGXI_WPS_SID（单账号）
       2) 凭据文件 ROOT/lingxi_accounts.json 或 HERE/lingxi_accounts.json
          dict: {"灵犀·A": {"wps_sid": "V02S..."}}
          list: [{"name": "灵犀·A", "wps_sid": "..."}]
    """
    accs = {}
    sid = (os.environ.get("LINGXI_WPS_SID", "") or "").strip()
    if sid:
        accs["灵犀"] = {"wps_sid": sid}
    for path in _acc_paths("lingxi_accounts.json"):
        if not os.path.exists(path):
            continue
        try:
            data = dec_cred(json.load(open(path, encoding="utf-8")))
        except Exception:
            continue
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, dict) and v.get("wps_sid"):
                    accs[str(k)] = {"wps_sid": v["wps_sid"].strip()}
        elif isinstance(data, list):
            for i, it in enumerate(data):
                if isinstance(it, dict) and it.get("wps_sid"):
                    nm = str(it.get("name") or "灵犀%d" % (i + 1))
                    accs[nm] = {"wps_sid": it["wps_sid"].strip()}
    return accs


# ───────────────────────── HTTP ─────────────────────────
def _req(ent, path, method="GET", body=None, timeout=25):
    """返回 (http_status, parsed_json_or_text)"""
    sid = (ent.get("wps_sid") or "").strip()
    if not sid:
        raise RuntimeError("未配置 wps_sid")
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(
        BASE + path, data=data, method=method,
        headers={
            "Cookie": "wps_sid=" + sid,
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "Origin": BASE,
            "Referer": BASE + "/",
            "User-Agent": _UA,
        })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(raw)
            except Exception:
                return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw
    except Exception as e:
        return -1, str(e)[:160]


def _tasks(ent):
    st, j = _req(ent, TASKS_PATH)
    if st != 200 or not isinstance(j, dict):
        return None, "任务列表查询失败（HTTP %s）：%s" % (st, str(j)[:100])
    return (j.get("data") or {}), None


def _balance(ent):
    st, j = _req(ent, BALANCE_PATH)
    if st != 200 or not isinstance(j, dict):
        return None, "智点余额查询失败（HTTP %s）：%s" % (st, str(j)[:100])
    return (j.get("data") or {}), None


def _find_daily(tasks_data):
    for t in (tasks_data.get("tasks") or []):
        if t.get("task_key") == CHECKIN_KEY:
            return t
    return None


# ───────────────────────── 读取 ─────────────────────────
def read_account(name, ent):
    # 续期按钮预填用：ent.phone 优先，键名本身是 11 位手机号时兑底（本地导入的条目常以手机号命名）
    _phone = str(ent.get("phone") or (name if name.isdigit() and len(name) == 11 else "") or "")
    empty = {"name": name, "ok": False, "error": None, "level": "?",
             "signed_today": False,
             "credits": {"remain": 0, "total": 0, "used": 0},
             "packages": [], "extra": {"phone": _phone}}
    if not (ent.get("wps_sid") or "").strip():
        empty["error"] = "未配置 wps_sid（请点「从本地客户端导入」）"
        return empty

    td, err = _tasks(ent)
    if td is None:
        # 登录态失效的典型表述
        if "401" in str(err) or "403" in str(err) or "未登录" in str(err):
            empty["error"] = "wps_sid 已失效，请在灵犀客户端重新登录后再次导入"
        else:
            empty["error"] = err
        return empty

    daily = _find_daily(td)
    signed = bool(daily and daily.get("status") == "claimed")
    ex = (daily or {}).get("extra") or {}
    days = ex.get("check_in_days") or []
    today_day = ex.get("today_day")
    today_item = next((d for d in days if d.get("day") == today_day), None)
    # 今日可领 / 已领
    can_sign = bool(daily and daily.get("status") in ("incomplete", "claimable"))

    bd, berr = _balance(ent)
    total = used = remain = 0
    packages = []
    if bd:
        # 赠送批（bonus_credits）+ 购买批（purchased_credits）都要列，
        # 只取前者会漏掉付费购买的智点。
        for key, kind in (("bonus_credits", "赠送"), ("purchased_credits", "购买")):
            for b in (bd.get(key) or []):
                v = _num(b.get("value"))
                c = _num(b.get("consumed"))
                r = _num(b.get("balance"))
                if r == 0 and v == 0:
                    continue
                packages.append({
                    "name": b.get("sku_key") or "智点",
                    "amount": v,
                    "remain": r,
                    "used": c,
                    "expire": _fmt_time(b.get("expire_time")),
                    "source": "measured",
                    "kind": kind,
                    "perpetual": False,
                })
        # 批次求和（作为兜底）
        total = sum(p["amount"] for p in packages)
        used = sum(p["used"] for p in packages)
        remain = sum(p["remain"] for p in packages)

        # 接口聚合字段更权威，用它校准：
        #   total_balance / total_bonus / total_purchased / total_contract 都是「剩余」口径，
        #   不能当「总量」；总量要取 bonus_summary/purchased_summary 的 total_value。
        if bd.get("total_balance") is not None:
            remain = _num(bd.get("total_balance"))
        agg_total = 0.0
        for sk in ("bonus_summary", "purchased_summary"):
            s = bd.get(sk)
            if isinstance(s, dict):
                agg_total += _num(s.get("total_value"))
        if agg_total:
            total = agg_total
        # 合约/订阅类积分没有 total_value 可查，只知「剩余」→ 保证总量不小于剩余
        if remain > total:
            total = remain
        used = max(0.0, total - remain)

    # 按到期时间排序（最近的在前）；不截断——前端会按到期日分组并自带「更晚到期」汇总，
    # 后端若先截断会让那部分汇总少算。
    packages.sort(key=lambda p: (p.get("expire") or "9999"))
    pending = [t for t in (td.get("tasks") or []) if t.get("status") == "claimable"]

    return {
        "name": name, "ok": True, "error": None,
        "level": "灵犀专业版" if bd and bd.get("enabled") else "灵犀",
        "signed_today": signed,
        "credits": {"remain": round(remain), "total": round(total), "used": round(used)},
        "packages": packages,
        "extra": {
            "phone": _phone,
            "can_sign_in": can_sign,
            "today_day": today_day,
            "streak_days": len(days),
            "total_claimed": _num(td.get("total_claimed_credits")),
            "today_reward": (today_item or {}).get("reward") or (daily or {}).get("reward_amount"),
            "pending_claims": len(pending) + (1 if can_sign else 0),
            "one_time_pending": [t.get("title") for t in pending][:4],
            "pkg_count": len(packages),
        },
    }


def _fmt_time(s):
    """ISO8601 → 本地 yyyy-mm-dd hh:mm（解析失败返回 None）"""
    if not s:
        return None
    try:
        t = str(s).replace("Z", "+00:00")
        import datetime as _dt
        d = _dt.datetime.fromisoformat(t)
        return d.astimezone().strftime("%Y-%m-%d %H:%M")
    except Exception:
        return str(s)[:16] if isinstance(s, str) else None


# ───────────────────────── 任务 ─────────────────────────
def run_task(name, ent, task_key):
    if task_key != "checkin":
        return {"ok": False, "msg": "未知任务"}
    if not (ent.get("wps_sid") or "").strip():
        return {"ok": False, "msg": "未配置 wps_sid"}

    # 先查状态，已签到就不重复请求
    td, err = _tasks(ent)
    if td is None:
        return {"ok": False, "msg": err}
    daily = _find_daily(td)
    if daily and daily.get("status") == "claimed":
        return {"ok": True, "msg": "今日已签到（灵犀智点）", "flag": "ALREADY_TODAY"}
    if daily is None:
        return {"ok": False, "msg": "任务列表中未找到「每日签到」任务"}

    st, j = _req(ent, "%s/%s/claim" % (TASKS_PATH, CHECKIN_KEY), method="POST")
    if st != 200 or not isinstance(j, dict):
        return {"ok": False, "msg": "签到请求失败（HTTP %s）：%s" % (st, str(j)[:120])}
    if j.get("result") != "ok":
        return {"ok": False, "msg": str(j.get("hint") or j.get("message") or str(j)[:120])}

    d = j.get("data") or {}
    gain = None
    if isinstance(d.get("extra"), dict):
        gain = d["extra"].get("today_reward")
    if gain is None:
        gain = (daily or {}).get("reward_amount")
    total_claimed = d.get("total_claimed_credits")
    msg = "签到成功，+%s 智点" % (int(gain) if gain else "?")
    if total_claimed is not None:
        msg += "（累计已领 %s）" % int(_num(total_claimed))
    return {"ok": True, "msg": msg, "flag": "SUCCESS", "gain": gain}


# ═══════════════════ 反代：agent-runtime 对话（2026-12-21 接入）═══════════════════
# 契约与 platforms/raccoon.chat_stream 一致：**生成器**，迭代时才握手与开流；
# 产出行是标准 OpenAI chat.completion.chunk（`data: {...}`）+ 末尾 `data: [DONE]`。
# 这样 openai_proxy.relay 的流式/非流式两条路径都不用改（非流式聚合读 delta.content）。
import requests

_LLM_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
           "(KHTML, like Gecko) WPS-LingXi/1.3.31 Chrome/146.0.7680.177 Safari/537.36")

# 设备指纹：稳定派生（同一账号恒定 → 上游不当成「新设备」反复风控）
def lingxi_device_id(ent, name=""):
    seed = str((ent or {}).get("user_id") or (ent or {}).get("phone") or name or "lingxi")
    import hashlib
    return hashlib.sha256(("dashboard-lingxi-" + seed).encode("utf-8")).hexdigest()


def _agent_headers(ent, name="", agent=False):
    sid = str((ent or {}).get("wps_sid") or "").strip()
    if not sid:
        raise RuntimeError("灵犀未配置 wps_sid")
    # 用户 cookie + 客户端指纹三键（缺 x-kso-* 直接 401，实测）
    cookie = ("wps_sid=%s; x-kso-app-name=%s; x-kso-app-version=%s; x-kso-device-id=%s"
              % (sid, KSO_APP_NAME, KSO_APP_VERSION, lingxi_device_id(ent, name)))
    h = {"Cookie": cookie, "Accept": "application/json, text/event-stream",
         "User-Agent": _LLM_UA, "Origin": BASE, "Referer": BASE + "/"}
    if agent:
        import uuid
        h.update({"Content-Type": "application/json",
                  "X-Client-Type": CLIENT_TYPE, "X-Client-Lang": CLIENT_LANG,
                  "X-Cc-Agent-Type": CLIENT_TYPE, "X-Request-Id": uuid.uuid4().hex})
    return h


def _post(path, ent, name, body, agent=False, timeout=(15, 600), stream=False):
    return requests.post(BASE + path, headers=_agent_headers(ent, name, agent),
                         json=body, timeout=timeout, stream=stream)


def _models_fetch(ent, name):
    models = []
    ok = False
    try:
        r = requests.get(BASE + PLANS_PATH, headers=_agent_headers(ent or {}, name),
                         timeout=(10, 25))
        if r.status_code == 200:
            models = ((r.json() or {}).get("data") or {}).get("models") or []
    except Exception:
        models = []
    if not models:
        models = [dict(m) for m in _FALLBACK_MODELS]
    else:
        ok = True
    out = [{"id": m.get("key"), "name": m.get("name") or m.get("key"),
            "multiplier": m.get("multiplier") or "",
            "context": m.get("max_context_tokens"),
            "max_tokens": m.get("max_new_tokens"),
            "multimodal": bool(m.get("support_multimodal"))}
           for m in models if m.get("key")]
    return out, ok


def _models_refresh(ent, name, key):
    try:
        out, ok = _models_fetch(ent, name)
        with _cat_lock:
            _cat_cache[key] = (time.time(), out, ok)
    except Exception:
        pass
    finally:
        with _cat_lock:
            _cat_refreshing.discard(key)


def list_models(ent=None, name=""):
    """登录后取真实模型目录（GET /sessions/plans 的 data.models）；失败回落静态表。
    按账号 TTL 缓存（成功 1800s / 失败 20s）；2026-12-21 加 stale-while-revalidate：
    过期时先返回旧目录、后台异步刷新，避免每次过期后首个请求同步卡 25s。"""
    now = time.time()
    key = _acct_key(ent, name)
    with _cat_lock:
        c = _cat_cache.get(key)
        if c is not None:
            ttl = _CAT_TTL if c[2] else _CAT_FAIL_TTL
            if now - c[0] < ttl:
                return [dict(m) for m in c[1]]
            if key not in _cat_refreshing:
                _cat_refreshing.add(key)
                threading.Thread(target=_models_refresh, args=(ent, name, key),
                                 daemon=True).start()
            return [dict(m) for m in c[1]]
    out, ok = _models_fetch(ent, name)
    with _cat_lock:
        _cat_cache[key] = (time.time(), out, ok)
        _cat_refreshing.discard(key)
    return [dict(m) for m in out]


def model_ids(ent=None, name=""):
    return [m["id"] for m in list_models(ent, name)]


def pick_default_model(ent=None, name=""):
    """默认模型：优先 DeepSeek V4.1 Flash（倍率最低那档），否则目录首个。"""
    ids = model_ids(ent, name)
    for m in ids:
        if str(m).lower().startswith("deepseek-v4.1-flash"):
            return m
    return ids[0] if ids else "deepseek-v4.1-flash-1214"


def resolve_dsflash_model(ent=None, name=""):
    """DS-Flash 统一池哨兵：返回该号目录里**真实存在**的 DS V4.1 Flash 行名；
    目录里没有就返回 ""（调用方跳过该号，绝不硬发一个会被静默回落的名字）。"""
    for m in model_ids(ent, name):
        if str(m).lower().startswith("deepseek-v4.1-flash"):
            return m
    return ""


def read_profile(ent, name=""):
    """身份（uid/昵称）——续期按钮预填与账号去重都用它。返回 dict 或 None。"""
    try:
        r = requests.get(BASE + PROFILE_PATH, headers=_agent_headers(ent, name),
                         timeout=(10, 25))
        if r.status_code != 200:
            return None
        d = (r.json() or {}).get("data") or {}
        return {"user_id": str(d.get("id") or ""), "nickname": d.get("name") or ""}
    except Exception:
        return None


# ── 请求体归一（上游只吃字符串 content / 字符串 tool_choice）──────────────
def _norm_messages(msgs):
    """分段 content（[{type:text,text}]）→ 字符串；图片分段丢弃（转成占位文本，
    不静默删掉用户内容）。上游对数组 content 直接 400 InvalidArgument。"""
    out = []
    for m in (msgs or []):
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        # 上游只认 system/user/assistant/tool；developer 会 400（2026-11-29 实测）
        if role == "developer":
            role = "system"
        c = m.get("content")
        if isinstance(c, list):
            parts, imgs = [], 0
            for p in c:
                if isinstance(p, dict) and p.get("type") == "text":
                    parts.append(str(p.get("text") or ""))
                elif isinstance(p, dict) and p.get("type") in ("image_url", "input_image"):
                    imgs += 1
            txt = "\n".join(parts)
            if imgs:
                txt += ("\n[用户随消息附带了 %d 张图片；本通道当前不支持图片输入，"
                        "已忽略图片内容]" % imgs)
            c = txt
        nm = {"role": role, "content": "" if c is None else str(c)}
        for k in ("name", "tool_call_id"):
            if m.get(k):
                nm[k] = m[k]
        if m.get("tool_calls"):
            nm["tool_calls"] = m["tool_calls"]
        out.append(nm)
    return out


def _norm_tool_choice(tc):
    """对象形态 → 字符串（指定函数→required，其余→auto）。仅字符串可用。"""
    if isinstance(tc, dict):
        return "required" if (tc.get("function") or {}).get("name") else "auto"
    if isinstance(tc, str) and tc in ("auto", "none", "required"):
        return tc
    return None


def _infer_schema_type(node):
    """无 `type` 的 schema 推一个上游认的 type（2026-12-22 实测：缺 type 直接 AIError）。"""
    if not isinstance(node, dict):
        return "string"
    if "properties" in node or "additionalProperties" in node:
        return "object"
    if "items" in node:
        return "array"
    if "enum" in node and isinstance(node.get("enum"), list) and node["enum"]:
        first = next((e for e in node["enum"] if e is not None), None)
        if isinstance(first, bool):
            return "boolean"
        if isinstance(first, (int, float)):
            return "number"
        return "string"
    return "string"


def _schema_rank(node):
    """anyOf/oneOf 只能留一支（上游不认组合）：优先对象（带 properties，信息量最大）。"""
    if not isinstance(node, dict):
        return 0
    if node.get("type") == "object" or "properties" in node:
        return 3
    if node.get("type") == "array" or "items" in node:
        return 2
    return 1


def _flatten_schema(node, depth=0, seen=None):
    """把 JSON Schema 压成灵犀 agent-runtime 认的**朴素形状**（2026-12-22 实测，勿删注释）。

    上游的 schema 转换器只认最朴素的 JSON Schema；以下关键字会让首帧直接回
    `HTTP 200 + {"code":"AIError","message":"AI服务异常"}`（不扣费，不给原因）：
      · `anyOf` / `oneOf` / `allOf` / `const` / `$ref`
      · 某个 schema 节点缺 `type`（只有 description、只有 enum、空 {}）
    （实测：带 anyOf 的 schema → AIError；把 anyOf 压成单支后立刻 Success。）
    真实客户端（WorkBuddy / ZCode / MCP 工具）的 schema 大量带 anyOf/$ref/const，
    这就是「一点积分没消耗就 AIError 冷却」的根因。

    压平规则（尽量保信息、宁可放宽类型）：
      · `anyOf`/`oneOf` → 过滤 null 支后取 `_schema_rank` 最高的一支递归压平；
      · `allOf` → 合并为一个对象（properties 合并、required 并集）；
      · `$ref` → 若有 `$defs`/`definitions` 且能解析就内联，否则丢弃；
      · `const` → 转 `enum:[值]`；`enum` 无 `type` → 推 type；
      · `type` 为数组 → 取第一个非 null 值；`type` 缺失 → `_infer_schema_type` 推一个；
      · `not`/`$defs`/`definitions` 等上游不认的关键字丢弃（带环路保护）。
    """
    if not isinstance(node, dict):
        return {}
    seen = seen if seen is not None else set()
    if depth > 32:                       # 递归上限（防深嵌套打爆栈）
        return {"type": "object", "properties": {}}
    out = {}
    defs = node.get("$defs") or node.get("definitions") or {}
    # 组合类型 → 拆成单支
    for key in ("anyOf", "oneOf"):
        br = node.get(key)
        if isinstance(br, list) and br:
            cands = [b for b in br if isinstance(b, dict) and b.get("type") != "null"]
            if not cands:
                cands = [b for b in br if isinstance(b, dict)]
            if cands:
                pick = max(cands, key=_schema_rank)
                merged = _flatten_schema(pick, depth + 1, seen)
                # 保留同级其它约束（description 等），组合体自身属性退让给选中支
                for k, v in node.items():
                    if k not in ("anyOf", "oneOf", "allOf", "properties", "items", "type",
                                 "$defs", "definitions", "$ref", "not", "additionalProperties"):
                        merged.setdefault(k, v)
                out.update(merged)
                return out
    if isinstance(node.get("allOf"), list) and node["allOf"]:
        parts = [p for p in node["allOf"] if isinstance(p, dict)]
        if parts:
            merged = {}
            for p in parts:
                flat = _flatten_schema(p, depth + 1, seen)
                for k, v in flat.items():
                    if k == "properties" and isinstance(v, dict) and isinstance(merged.get("properties"), dict):
                        merged["properties"].update(v)
                    elif k == "required" and isinstance(v, list):
                        merged["required"] = sorted(set((merged.get("required") or []) + v))
                    else:
                        merged[k] = v
            for k, v in node.items():
                if k not in ("allOf", "$defs", "definitions", "$ref", "not"):
                    merged.setdefault(k, v)
            out.update(merged)
            return out
    # 普通对象：逐字段递归
    for k, v in node.items():
        if k in ("$defs", "definitions", "not", "additionalProperties"):
            continue
        if k == "$ref":
            ref = str(v or "")
            name = ref.rsplit("/", 1)[-1] if "/" in ref else ref
            target = defs.get(name) if isinstance(defs, dict) else None
            if isinstance(target, dict) and ref not in seen:
                out.update(_flatten_schema(target, depth + 1, seen | {ref}))
            continue
        if k == "const":
            out["enum"] = [v]
            continue
        if k == "type":
            if isinstance(v, list):
                vals = [x for x in v if x != "null"]
                out["type"] = vals[0] if vals else _infer_schema_type(node)
            elif isinstance(v, str) and v == "null":
                out["type"] = _infer_schema_type(node)
            else:
                out["type"] = v if isinstance(v, str) else _infer_schema_type(node)
            continue
        if k == "properties" and isinstance(v, dict):
            out["properties"] = {pk: _flatten_schema(pv, depth + 1, seen) for pk, pv in v.items()}
            continue
        if k == "items":
            out["items"] = _flatten_schema(v, depth + 1, seen)
            continue
        out[k] = v
    # 缺 type 补齐（节点可能是 {}、{description}、{enum}）
    if not out.get("type"):
        out["type"] = _infer_schema_type(out)
    # 对象节点必带 properties（上游要求对象含 properties；缺了同样 AIError）
    if out.get("type") == "object" and not isinstance(out.get("properties"), dict):
        out["properties"] = {}
    if isinstance(out.get("properties"), dict):
        for pk, pv in list(out["properties"].items()):
            out["properties"][pk] = _flatten_schema(pv, depth + 1, seen)
    return out


def _sanitize_tools(tools):
    """把 OpenAI 工具定义清洗成**灵犀上游能吃**的形状（2026-12-21 实测，勿删注释）。

    灵犀 agent-runtime 对 tools 极敏感：以下任一形态都会让上游**首帧直接回
    HTTP 200 + {"code":"AIError","message":"AI服务异常"}**（不扣费、不给原因），
    而这个错误既不是账号问题、也不是内容审核，只是「工具声明不合法」：
      ① function.parameters 缺失 / 为 null / 非 dict / type!="object"；
      ② function.parameters["properties"] 缺失或不是 dict（上游要求对象含 properties）；
      ③ 工具名重复（同名两个 → AIError；大小写不同不算重复）；
      ④ 工具名 / description 为空。
      ⑤ **schema 关键字上游不认**（2026-12-22 从社区 + 实测补全）：
         anyOf / oneOf / allOf / const / $ref，以及某个节点缺 `type`
         （只有 description / 只有 enum / 空对象）→ 同样 AIError
         （实测：带 anyOf 的 schema 回 AIError，压成单支后立刻 Success）。
    真实客户端（WorkBuddy / ZCode / MCP 工具）生成的 schema 常见 ①②③⑤，于是「动不动就冷却」
    ——旧代码把这个 AIError 当成账号级错误冷却 60s，账号其实一直是好的。

    清洗策略（尽量保信息、只补齐不删工具）：
      · parameters 归一为 {"type":"object","properties":{...}}，缺失 properties 补 {}；
      · 全部 properties / items 递归 `_flatten_schema` 压平（组合类型 → 单支，缺 type 补推）；
      · 重名工具 → 第 2 个起追加 `_2`/`_3`（函数名同步替换，保证模型调用名可对上）；
      · 无名/非 dict 工具丢弃；description 缺省补空串。
    返回 (清洗后 tools, 名字重映射 {旧名→[新名...]})，供历史 tool_calls 同步改名。"""
    out, seen, remap = [], {}, {}
    for t in (tools or []):
        if not isinstance(t, dict):
            continue
        fn = t.get("function")
        if not isinstance(fn, dict):
            continue
        name = str(fn.get("name") or "").strip()
        if not name:
            continue
        # 重名消歧（同名多份是上游 AIError 的一个硬触发点）
        seen[name] = seen.get(name, 0) + 1
        new_name = name if seen[name] == 1 else "%s_%d" % (name, seen[name])
        remap.setdefault(name, []).append(new_name)
        # parameters 归一 + schema 压平
        p = fn.get("parameters")
        if not isinstance(p, dict):
            p = {}
        props = p.get("properties")
        if not isinstance(props, dict):
            props = {}
        np = {k: v for k, v in p.items() if k not in ("properties", "anyOf", "oneOf", "allOf",
                                                      "const", "$ref", "not", "$defs", "definitions")}
        np["type"] = "object"
        np["properties"] = {pk: _flatten_schema(pv, 1) for pk, pv in props.items()}
        if "required" in np and not isinstance(np.get("required"), list):
            np.pop("required", None)
        if isinstance(np.get("required"), list):
            # required 中不存在的字段会让上游拒（只保留 properties 里真有的）
            np["required"] = [r for r in np["required"] if r in np["properties"]]
            if not np["required"]:
                np.pop("required", None)
        nfn = {"name": new_name, "parameters": np}
        if fn.get("description"):
            nfn["description"] = str(fn["description"])
        # 保留 strict（上游对 strict:true 的合法 schema 不报错，实测）
        if "strict" in fn:
            nfn["strict"] = fn["strict"]
        out.append({"type": "function", "function": nfn})
    return out, remap


def _apply_tool_remap(msgs, remap):
    """历史 assistant.tool_calls 里若引用了被去重的工具名，同步改成消歧后的名字，
    避免「声明里叫 f_2、历史里叫 f」对不上导致上游再报错。仅当确有重名时生效。"""
    dup = {k: v for k, v in (remap or {}).items() if len(v) > 1}
    if not dup:
        return msgs
    # 按出现顺序消费：第 i 次调用的旧名 → 第 i 个新名
    used = {k: 0 for k in dup}
    for m in (msgs or []):
        if not isinstance(m, dict):
            continue
        tcs = m.get("tool_calls")
        if not isinstance(tcs, list):
            continue
        for tc in tcs:
            fn = (tc or {}).get("function") or {}
            nm = fn.get("name")
            if nm in dup:
                lst = dup[nm]
                i = used[nm]
                fn["name"] = lst[i] if i < len(lst) else lst[-1]
                used[nm] = i + 1
    return msgs


def _build_body(openai_body, model):
    msgs = _norm_messages(openai_body.get("messages"))
    tools, remap = _sanitize_tools(openai_body.get("tools"))
    if remap:
        msgs = _apply_tool_remap(msgs, remap)
    b = {"stream": True, "model": model, "messages": msgs}
    for k in ("temperature", "top_p", "presence_penalty", "frequency_penalty", "stop"):
        if openai_body.get(k) is not None:
            b[k] = openai_body[k]
    mt = openai_body.get("max_tokens") or openai_body.get("max_completion_tokens")
    ba = dict(openai_body.get("base_llm_arguments") or {})
    if mt:
        ba["max_tokens"] = int(mt)
    if ba:
        b["base_llm_arguments"] = ba
    re_ = openai_body.get("reasoning_effort")
    if re_ in ("low", "high", "max"):
        b["reasoning_effort"] = re_
        b["llm_arguments"] = {"reasoning_effort": re_}
    if tools:
        b["tools"] = tools
    tc = _norm_tool_choice(openai_body.get("tool_choice"))
    if tc:
        b["tool_choice"] = tc
    return b


# ── 错误语义（审核拦截 ≠ 登录失效，务必分开）────────────────────────────
class LingxiError(RuntimeError):
    """带 HTTP 语义的上游错误：status 供池层判断是否换号/重连。

    kind 用于把「请求体问题」与「账号问题」分开：
      · "request" —— 上游对**这次请求体**报 AIError/InvalidArgument（工具声明非法等），
        账号本身是好的，重试同一句仍会失败；**绝不能冷却账号**，应如实透传给调用方。
      · 其它（默认 "account"/"audit"）—— 账号级/审核类，按原逻辑换号/冷却。"""
    def __init__(self, status, message, kind="account"):
        super().__init__(message)
        self.status = int(status or 502)
        self.message = str(message)
        self.kind = kind


def _classify(status, text):
    """上游错误 → (HTTP 语义, 原因文案)。审核拦截映射 400（不是 401）——
    否则会把好账号误标成「未登录」并从池里摘掉。"""
    s = str(text or "")
    low = s.lower()
    if "auditfailed" in low or "审核" in s or "不断学习中" in s:
        return 400, "灵犀内容审核拦截：%s" % s[:120]
    # 参数/请求体错误：上游对非法请求体回 InvalidArgument（400）。这不是账号问题，
    # 若归成 502 会被当成瞬时错误反复重试同一句（且可能冷却账号）。映射 400 让它透传。
    if "invalidargument" in low or "参数错误" in s or "invalid argument" in low:
        return 400, "灵犀请求参数错误（请求体形状不合法）：%s" % s[:120]
    # 2026-12-22 实证：AIError / AI服务异常（HTTP 200 外壳 + code=AIError）是**请求级
    # 拒绝**，不是账号问题 —— 实测验了 4 个账号 × 纯文本/合法工具/嵌套 schema/
    # tool_calls 历史/多模态/10 万字系统提示/6 并发 全部 Success 且扣 1 智点；
    # 线上 AIError 的余额前后不变（0 扣费），同一时刻 WB 国际版对同一批请求回
    # `11140 request illegal`、果办回 429 —— 三个平台同批被拒，说明是请求体本身
    # 不合法（上游不解释细节），不是某个号坏了。映射 400 + kind=request → 池层
    # 不冷却账号、不换号（换号同一句仍会被拒），如实透传。旧代码把它归成
    # `502 灵犀上游错误 200` → 按账号级处理 → 满池「冷却 15s」刷屏（287 次）。
    if "aierror" in low or "ai服务异常" in s:
        return 400, "灵犀请求被拒（AIError）：上游判定该请求体不合法（不扣费），请检查请求内容后重试：%s" % s[:120]
    if status in (401, 403):
        if any(k in low for k in ("unauthor", "登录", "凭据", "credential", "cookie", "sid")):
            return 401, "灵犀 wps_sid 已失效，请在客户端重新登录后导入：%s" % s[:120]
        return 403, "灵犀拒绝访问（权限）：%s" % s[:120]
    if status == 402:
        return 402, "灵犀智点额度不足：%s" % s[:120]
    if status == 429:
        return 429, "灵犀限流：%s" % s[:120]
    if status >= 500:
        return status, "灵犀上游错误 %s：%s" % (status, s[:120])
    return 502, "灵犀上游错误 %s：%s" % (status, s[:120])


def chat_stream(ent, openai_body, name=""):
    """灵犀 agent-runtime 推理：三步握手 + 私有 SSE → OpenAI SSE。
    生成器：首次 next() 才真正握手（池层预读首帧即可无感换号）。"""
    model = str(openai_body.get("model") or "").strip()
    if model in ("", "auto", "default", "@deepseek"):
        model = pick_default_model(ent, name)
    body = _build_body(openai_body, model)

    # ① 建会话
    try:
        r1 = _post(SESSIONS_PATH, ent, name,
                   {"session_type": "cowork_client", "agent_version": 2,
                    "env": {"device_id": lingxi_device_id(ent, name),
                            "device_name": "dashboard", "work_space_dir": ""}},
                   timeout=(10, 30))
    except Exception as e:
        raise LingxiError(502, "灵犀建立会话失败（连接层）：%s" % str(e)[:160])
    if r1.status_code != 200:
        st, msg = _classify(r1.status_code, r1.text[:300])
        raise LingxiError(st, msg)
    try:
        session_id = str((r1.json() or {}).get("data", {}).get("session_id") or "")
    except Exception:
        session_id = ""
    if not session_id:
        raise LingxiError(502, "灵犀未返回 session_id：%s" % r1.text[:160])

    # ② 领 run（计费单元；每轮新建）
    import time as _t
    users = [m for m in (body.get("messages") or []) if m.get("role") == "user"]
    last_text = str((users[-1] or {}).get("content") or "")[:4000] if users else ""
    try:
        r2 = _post(RUNS_PATH, ent, name,
                   {"client_request_id": str(int(_t.time() * 1000)), "session_id": session_id,
                    "model_provider": "lingxi", "model_id": model,
                    "agent_input": {"text": last_text, "files": [], "file_ids": [],
                                    "expect_model": model, "refs": [],
                                    "permission_mode": "default", "current_mode": "agent",
                                    "browser_plugin_enabled": False}},
                   timeout=(10, 30))
    except Exception as e:
        raise LingxiError(502, "灵犀领取 run 失败（连接层）：%s" % str(e)[:160])
    if r2.status_code != 200:
        st, msg = _classify(r2.status_code, r2.text[:300])
        raise LingxiError(st, msg)
    try:
        d2 = (r2.json() or {}).get("data") or {}
        run_id = str(d2.get("run_id") or "")
    except Exception:
        run_id = ""
    if not run_id:
        raise LingxiError(502, "灵犀未返回 run_id：%s" % r2.text[:160])

    # ③ 对话（SSE）
    h = _agent_headers(ent, name, agent=True)
    h["X-Cc-Session-ID"] = session_id
    h["X-Cc-Run-ID"] = run_id
    try:
        resp = requests.post(BASE + CHAT_PATH, headers=h, json=body,
                             timeout=(15, 600), stream=True)
    except Exception as e:
        raise LingxiError(502, "灵犀对话连接失败：%s" % str(e)[:160])
    if resp.status_code != 200:
        st, msg = _classify(resp.status_code, resp.text[:300])
        try:
            resp.close()
        except Exception:
            pass
        # 400 InvalidArgument = 请求体形状问题（如 tools.parameters 不合法），**不是**账号问题：
        # 换号重试同一句仍会 400，且绝不能冷却账号。带 kind=request 让池层直接透传。
        raise LingxiError(st, msg, kind=("request" if st == 400 else "account"))

    yield from _iter_agent_sse(resp, model, ent=ent, name=name)


def _read_iter(resp):
    """urllib 风格响应（有 .read(n)）→ 分块迭代器，供单元测试与兼容路径使用。"""
    while True:
        try:
            b = resp.read(4096)
        except Exception:
            return
        if not b:
            return
        yield b


def _iter_agent_sse(resp, model, ent=None, name=""):
    """灵犀私有 SSE → OpenAI chat.completion.chunk。
    上游帧：{"code":"Success","usage":{...},"choices":[{"text","reasoning_content",
    "tool_calls","finish_reason"}]}；正文在 choices[].text（不是 delta.content），
    没有 [DONE]，靠 finish_reason 收尾 —— 这里补齐成标准 OpenAI 形状。"""
    import codecs, uuid as _u
    dec = codecs.getincrementaldecoder("utf-8")("replace")
    buf = ""
    cid = "chatcmpl-lingxi-" + _u.uuid4().hex[:20]
    created = int(time.time())
    tool_map = {}     # index -> 聚合中的 tool_call（arguments 字符串拼接）
    meaningful = False
    final_usage = None
    finish = None
    # requests 流式响应用 iter_content（无 .read）；与小浣熊的 urllib 口径兼容：
    # 若对象带 read()（urllib 风格）也照用，方便单元测试注入假响应。
    _byte_iter = resp.iter_content(4096) if hasattr(resp, "iter_content") \
        else _read_iter(resp)

    def _frame(delta=None, fr=None):
        out = {"id": cid, "object": "chat.completion.chunk", "created": created,
               "model": model,
               "choices": [{"index": 0, "delta": delta or {}, "finish_reason": fr}]}
        return "data: %s" % json.dumps(out, ensure_ascii=False)

    def _flush_tools():
        """把聚合好的 tool_calls 作为一帧完整下发（上游按 index 增量给片段）。"""
        if not tool_map:
            return None
        tcs = []
        for i in sorted(tool_map):
            cur = tool_map[i]
            tcs.append({"index": i, "id": cur["id"], "type": "function",
                        "function": {"name": cur["name"],
                                     "arguments": cur["arguments"]}})
        return _frame({"tool_calls": tcs})

    try:
        while True:
            chunk = next(_byte_iter, None)
            if chunk is None:
                break
            buf += dec.decode(chunk)
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                line = line.rstrip("\r")
                if not line.startswith("data:"):
                    continue
                payload = line[5:].strip()
                if not payload:
                    continue
                try:
                    j = json.loads(payload)
                except Exception:
                    continue
                if not isinstance(j, dict):
                    continue
                code = str(j.get("code") or "")
                if code and code not in ("Success", "success"):
                    # 2026-12-22：首帧即 AIError（请求被拒）→ kind=request 直接透传 400，
                    # 绝不冷却账号（实测 AIError 不扣智点、同句换号同样被拒）。
                    st, msg = _classify(200, "%s %s" % (code, j.get("message") or ""))
                    _k = ("request" if st == 400 else "account") if not meaningful else "account"
                    raise LingxiError(st if st >= 400 else 400, msg, kind=_k)
                u = j.get("usage")
                if isinstance(u, dict) and (u.get("total_tokens") or 0) > 0:
                    final_usage = {"prompt_tokens": int(u.get("prompt_tokens") or 0),
                                   "completion_tokens": int(u.get("completion_tokens") or 0),
                                   "total_tokens": int(u.get("total_tokens") or 0)}
                    if u.get("cached_tokens"):
                        final_usage["prompt_tokens_details"] = {
                            "cached_tokens": int(u.get("cached_tokens") or 0)}
                for ch in (j.get("choices") or []):
                    txt = ch.get("text")
                    rc = ch.get("reasoning_content")
                    if rc:
                        meaningful = True
                        yield _frame({"reasoning_content": str(rc)})
                    if txt:
                        meaningful = True
                        yield _frame({"content": str(txt)})
                    for tc in (ch.get("tool_calls") or []):
                        idx = tc.get("index") or 0
                        fn = tc.get("function") or {}
                        cur = tool_map.get(idx)
                        if cur is None:
                            tool_map[idx] = {"id": tc.get("id") or "",
                                             "name": fn.get("name") or "",
                                             "arguments": fn.get("arguments") or ""}
                        else:
                            if tc.get("id"):
                                cur["id"] = tc["id"]
                            if fn.get("name"):
                                cur["name"] += fn["name"]
                            if fn.get("arguments"):
                                cur["arguments"] += fn["arguments"]
                        meaningful = True
                    if ch.get("finish_reason"):
                        finish = ch["finish_reason"]
        if not meaningful:
            raise LingxiError(502, "灵犀没有返回模型内容（空流）")
        tf = _flush_tools()
        if tf:
            yield tf
        yield _frame({}, finish or "stop")
        if final_usage:
            yield "data: %s" % json.dumps(
                {"id": cid, "object": "chat.completion.chunk", "created": created,
                 "model": model, "choices": [], "usage": final_usage},
                ensure_ascii=False)
        yield "data: [DONE]"
    finally:
        try:
            resp.close()
        except Exception:
            pass


if __name__ == "__main__":
    accs = load_accounts()
    print("账号:", list(accs.keys()))
    for nm, ent in accs.items():
        r = read_account(nm, ent)
        print("[%s] ok=%s signed=%s 剩余=%s/%s 连续=%s 可签=%s err=%s"
              % (nm, r["ok"], r["signed_today"], r["credits"]["remain"], r["credits"]["total"],
                 (r["extra"] or {}).get("streak_days"), (r["extra"] or {}).get("can_sign_in"),
                 r["error"]))
