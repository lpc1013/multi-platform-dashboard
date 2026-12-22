# -*- coding: utf-8 -*-
"""
千问办公（QwenWork CN）· 看板平台适配器
════════════════════════════════════════════════════════════════════════
接口口径（2026-12-01 本机实测，客户端 2.1.0-26111906）：
    余额      GET  https://gateway.qwenwork.cn/api/v1/adapter/user/balance
    钱包明细  GET  .../api/v1/adapter/user/wallets
    账号上下文 GET  .../api/v1/adapter/user/account-context?include=user,plan,quota,page,data_sharing
    配额占比  GET  .../api/v2/quota/usage
    续期      POST .../api/v1/deviceToken/refresh   {"refresh_token":..., "target":"c"}

鉴权：Authorization: Bearer <JWT>。JWT iss=qwenwork.cn、aud=oauth_app、
      app_id=qwenwork-desktop-app，寿命约 5 天（不是 30 天）。

要点（踩坑记录，勿回退）：
  * **没有可自动化的签到**。生产栈 gateway.qwenwork.cn 的 adapter 不存在
    /user/daily-credit-notice/claim（实测 404）；该路由只在 daily 栈，
    且那是另一套账号体系（prod token 打过去 401 INVALID_TOKEN，还要 cookie + csrf）。
    所以本适配器 TASKS 为空 —— 不做「假签到」，宁可显示「无签到任务」。
  * **refresh 是轮换式一次性**（与 Qoder 同源）：响应必带新 refresh_token，
    旧 RT 当场作废 → 必须一次成功并原子落盘，失败要另存紧急备份。
  * **refreshTokenExpiresAt 字段不可信**：客户端 auth-v2.dat 里该值显示已过期
    （2026-11-26），但 2026-12-01 实测仍能刷新成功；且续期响应不回传该字段。
    → 绝不能用它判断 RT 是否可用，只在真的 400/401/403 时才认定会话失效。
  * 额度是**积分制**：个人免费版**每月赠送 100**（月度额度，非每日签到），实测一次短对话约 0.47 积分。
    balance 是权威口径，wallets 只用于拆分月度/长期明细。

签名：模型推理网关需要 COSY 签名（见 qw_sign/），本文件只负责账号与额度，
      推理链路在 openai_proxy 里走 provider="qwenwork"。
"""
import os
import sys
import json
import time
import hashlib
import threading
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

try:                       # 凭据数据目录
    from .. import data_dir as _dd
except ImportError:
    try:
        import data_dir as _dd
    except ImportError:
        _dd = None


def _acc_paths(name):
    """凭据文件读点候选：DATA_DIR → ROOT → HERE。"""
    if _dd is not None:
        return _dd.candidates(name)
    return [os.path.join(ROOT, name), os.path.join(HERE, name)]


PLATFORM = "qwenwork"
LABEL = "千问办公"
# 无签到任务：千问办公是「每月赠送积分」（月度额度），不做每日签到（证据见模块注释）
TASKS = []

BASE = (os.environ.get("QWENWORK_HOST") or "https://gateway.qwenwork.cn").rstrip("/")
BALANCE_PATH = "/api/v1/adapter/user/balance"
WALLETS_PATH = "/api/v1/adapter/user/wallets"
ACCOUNT_PATH = "/api/v1/adapter/user/account-context?include=user,plan,quota,page,data_sharing"
USAGE_PATH = "/api/v2/quota/usage"
REFRESH_PATH = "/api/v1/deviceToken/refresh"
# 网页授权（手机号验证码）族的端点，与上面 deviceToken 家族并列
OAUTH_ORIGIN = "https://qwenwork.cn"
OAUTH_TOKEN_URL = OAUTH_ORIGIN + "/auth/oauth/token"
OAUTH_CLIENT_ID = "qwenwork-desktop-app"
OAUTH_SCOPE = "openid offline_access qwen_work"
INFER_PATH = "/algo/api/v2/service/pro/sse/agent_chat_generation"

# 个人钱包「历史获得」接口（2026-12-21 发现，来自桌面端 2.7.1 的 getPersonalWalletPage）：
#   GET https://qwenwork.cn/user/v2/wallets?lifecycle=active|expired|upcoming&limit=20&cursor=...
# 注意：主机是 **qwenwork.cn**（网页/个人侧），不是 gateway.qwenwork.cn（adapter）。
# 返回 items[] = {credit_name, period_type, source, balance, valid_from, valid_to}，
# 带游标分页（has_more / next_cursor）。expired 列表 = 历史上发放过、已到期/用完的额度批次。
WEB_BASE = (os.environ.get("QWENWORK_WEB_HOST") or "https://qwenwork.cn").rstrip("/")
WALLETS_V2_PATH = "/user/v2/wallets"
WALLETS_V2_PAGE = 20
WALLETS_V2_MAX_PAGES = 20      # 最多 400 条，足够覆盖个人账号历史

APP_VERSION = "2.1.0"
APP_RELEASE = "2.1.0-26111906"

# ── 续期控制（RT 一次性，务必保守）──────────────────────────────
REFRESH_LEAD = 24 * 3600          # 仅到期前 24h 内主动续期
REFRESH_FAIL_COOLDOWN = 300
_REFRESH_LOCK = threading.RLock()
_REFRESH_FAIL_UNTIL = {}


def client_headers(version=None, release=None):
    """客户端指纹头。上游对版本灰度敏感，缺版本头会走到奇怪的降级分支。"""
    v = version or APP_VERSION
    rel = release or APP_RELEASE
    build = rel.split("-")[-1] if "-" in rel else rel
    return {
        "Accept": "application/json",
        "User-Agent": "QwenWork/%s" % v,
        "X-QwenWork-Version": v,
        "X-QwenWork-Release-Version": rel,
        "X-QwenWork-Build": build,
        "X-QwenWork-Platform": "win32",
        "X-QwenWork-Arch": "x64",
        "X-QwenWork-Channel": "stable",
        "X-QwenWork-App-Mode": "standard",
    }


def _hdr(token, extra=None):
    h = client_headers()
    h["Authorization"] = "Bearer " + token
    h["Content-Type"] = "application/json"
    if extra:
        h.update(extra)
    return h


def _req(token, path, method="GET", body=None, timeout=25):
    """返回 (status_code, parsed_json_or_text)"""
    try:
        r = requests.request(method.upper(), BASE + path, headers=_hdr(token),
                             data=(json.dumps(body) if body is not None else None),
                             timeout=timeout)
    except Exception as e:
        return 0, {"error": str(e)[:160]}
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {"raw": r.text[:300]}


def _req_abs(url, token, params=None, timeout=20):
    """请求绝对 URL（用于 qwenwork.cn 网页侧接口，非 gateway）。"""
    try:
        r = requests.get(url, headers=_hdr(token), params=params or None, timeout=timeout)
    except Exception as e:
        return 0, {"error": str(e)[:160]}
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {"raw": r.text[:300]}


def _wallets_v2(token, lifecycle="active"):
    """分页拉全 /user/v2/wallets（active/expired/upcoming）。

    返回 (items, err)。items 为合并后的条目列表（每项含 period_type/source/balance/...）。
    上游按 lifecycle 分别查询，必须分别拉再合并。
    """
    out, cursor, pages = [], "", 0
    while pages < WALLETS_V2_MAX_PAGES:
        pages += 1
        params = {"lifecycle": lifecycle, "limit": str(WALLETS_V2_PAGE)}
        if cursor:
            params["cursor"] = cursor
        st, j = _req_abs(WEB_BASE + WALLETS_V2_PATH, token, params=params)
        if st != 200 or not isinstance(j, dict) or j.get("code") != "ok":
            return (out if out else None), "HTTP %s %s" % (st, str(j)[:120])
        d = j.get("data") if isinstance(j.get("data"), dict) else {}
        items = d.get("items") if isinstance(d.get("items"), list) else []
        out.extend([x for x in items if isinstance(x, dict)])
        if not d.get("has_more"):
            break
        nc = d.get("next_cursor") or ""
        if not nc or nc == cursor:
            break
        cursor = nc
    return out, None


# 官方个人版权益页（qwenwork.cn/docs/benefits/personal）公布的发放额。
# 钱包条目只返回当前 balance（已消耗后是小数/0），不返回「发放额」；
# 已用完的 expired 条目 balance=0 无法反推。这里按官方规则把 source 映射到发放额，
# 命中才计入「累计获得」；未命中（如 campaign_* 活动）不计入、并在 granted_src 标 unknown，
# 避免拿 balance 当发放额把分母算小、又能如实反映「历史获得」。
_GRANT_RULES = {
    "user_registration": 300.0,      # 新用户注册赠送 300（90 天）
    "monthly_gift": 100.0,           # 每月 1 日赠送 100（当月有效）
    "daily_refresh": 100.0,          # 每日登录赠送 100（2026-11-01 后新号取消）
    "subscription": None,            # 按套餐 500/2000/4000 → 用 balance 推断
}
_SUB_PLAN_GRANTS = (500.0, 2000.0, 4000.0)


def _grant_of_wallet(item):
    """单笔钱包的「发放额」。返回 (amount, src) 或 (None, "unknown")."""
    src = str(item.get("source") or "")
    try:
        bal = float(item.get("balance") or 0)
    except (TypeError, ValueError):
        bal = 0.0
    # 1) 官方规则命中
    if src in _GRANT_RULES:
        g = _GRANT_RULES[src]
        if g is not None:
            return g, "rule"
    # 2) 订阅：按套餐基础积分（balance 未用的就是整额）
    if src == "subscription":
        for g in _SUB_PLAN_GRANTS:
            if bal <= g:
                return g, "rule"
        return (bal if bal > 0 else None), "rule"
    # 3) 营销/推荐/reactivated 等：未消耗完的 balance 即整额
    if bal > 0 and abs(bal - round(bal)) < 1e-6:
        return bal, "balance"
    # 4) 活动类（campaign_*）等未知：不编造
    return None, "unknown"


def _granted_from_wallets(items):
    """按官方规则汇总「历史累计获得」。返回 (granted, unknown_n, src)。"""
    granted, unknown_n, hit = 0.0, 0, 0
    for it in items or []:
        g, src = _grant_of_wallet(it)
        if g is None:
            unknown_n += 1
            continue
        granted += g
        hit += 1
    if hit <= 0:
        return None, unknown_n, "none"
    return granted, unknown_n, "wallets"


def machine_id_of(ent):
    """稳定的设备指纹：按 uid 派生，令牌轮换也不漂移（签名侧要求一号一盐）。"""
    mid = (ent.get("machine_id") or "").strip()
    if mid:
        return mid
    uid = str(ent.get("user_id") or ent.get("uid") or "")
    if not uid:
        return "ofm-qwenwork"
    return "ofm-" + hashlib.sha256(uid.encode("utf-8")).hexdigest()[:20]


# ───────────────────────── 静默续期 ─────────────────────────
def _exp_epoch(v):
    s = str(v or "").strip()
    if not s:
        return 0.0
    try:
        dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return 0.0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.timestamp()


def _need_renew(ent):
    """只在「距到期 < 24h 或已过期」时主动续期。RT 一次性，绝不无脑每轮刷。"""
    exp = _exp_epoch(ent.get("expires_at"))
    return bool(exp and exp - time.time() < REFRESH_LEAD)


def _pick(j, keys):
    if not isinstance(j, dict):
        return ""
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    for src in (j, d):
        for k in keys:
            v = src.get(k)
            if v:
                return v
    return ""


def _exp_iso(j, prefix=""):
    """expires_at（ISO / 秒 / 毫秒时间戳）或 expires_in → ISO Z 串。"""
    if not isinstance(j, dict):
        return ""
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    for src in (j, d):
        v = src.get(prefix + "expires_at")
        if isinstance(v, str) and v.strip():
            return v.strip()
        if isinstance(v, (int, float)) and v > 0:
            secs = float(v) / 1000.0 if v > 1e11 else float(v)
            return datetime.datetime.fromtimestamp(secs, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        secs = src.get(prefix + "expires_in")
        try:
            if secs and float(secs) > 0:
                return datetime.datetime.fromtimestamp(
                    time.time() + float(secs), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (TypeError, ValueError):
            pass
    return ""


def _refresh_post(rt, timeout=25):
    """续期端点按客户端口径：不带 Authorization，只发 JSON。"""
    hdr = client_headers()
    hdr["Content-Type"] = "application/json"
    try:
        r = requests.post(BASE + REFRESH_PATH, headers=hdr,
                          data=json.dumps({"refresh_token": rt, "target": "c"}),
                          timeout=timeout)
    except Exception as e:
        return 0, {"error": str(e)[:160]}
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {"raw": r.text[:300]}


def _oauth_refresh_post(rt, timeout=25):
    """网页授权（手机号验证码登录）颁发的 RT 走标准 OAuth 刷新端点。

    ⚠ 两条续期链不可混用：客户端导入的 RT 是 deviceToken 家族（target=c），
      网页授权拿到的是 /auth/oauth/token 家族。用错端点一律 400 invalid_grant，
      旧实现会把它误判成「会话已失效」→ 明明能续的号被迫重新登录。
      以凭据里的 refresh_kind 决定首选链，失败再试另一条。
    """
    data = {"grant_type": "refresh_token", "refresh_token": rt,
            "client_id": OAUTH_CLIENT_ID, "scope": OAUTH_SCOPE}
    hdr = {"Content-Type": "application/x-www-form-urlencoded",
           "Accept": "application/json",
           "User-Agent": "QwenWork/%s" % APP_VERSION}
    try:
        r = requests.post(OAUTH_TOKEN_URL, headers=hdr, data=data, timeout=timeout)
    except Exception as e:
        return 0, {"error": str(e)[:160]}
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {"raw": r.text[:300]}


def _persist(name, ent):
    """走 cred_store.save_cred：DPAPI 加密 + 原子写 + 身份键名沿用。"""
    try:
        import cred_store
    except Exception as e:
        return False, "凭据模块不可用：%s" % str(e)[:100]
    fields = {k: v for k, v in dict(ent).items() if k != "name"}
    try:
        use = cred_store.save_cred("qwenwork", fields, name)
        return True, str(use)
    except Exception as e:
        return False, str(e)[:120]


def _emergency_backup(name, ent):
    """回写失败的第二落点：新 RT 单独加密存一份（丢了就等于断链）。"""
    try:
        import data_dir
        import cred_store
        p = data_dir.path("qwenwork_rt_emergency.json")
        d = cred_store.read_json(p, {})
        if not isinstance(d, dict):
            d = {}
        d[name] = {"token": ent.get("token") or "",
                   "refresh_token": ent.get("refresh_token") or "",
                   "expires_at": ent.get("expires_at") or "",
                   "saved_at": time.time()}
        cred_store.write_json(p, d)
        return p
    except Exception as e:
        print("[千问办公 续期] 紧急备份也失败：%r" % (e,))
        return ""


def load_accounts():
    """凭据来源（优先级从高到低）：
       1) 环境变量 QWENWORK_TOKEN（+ QWENWORK_REFRESH_TOKEN 可选）
       2) 凭据文件 qwenwork_accounts.json（cred_store.save_cred 写入，字段已 DPAPI 加密）
    """
    accs = {}
    tok = (os.environ.get("QWENWORK_TOKEN", "") or "").strip()
    if tok:
        accs["千问办公"] = {"token": tok,
                            "refresh_token": (os.environ.get("QWENWORK_REFRESH_TOKEN", "") or "").strip()}
    for path in _acc_paths("qwenwork_accounts.json"):
        if not os.path.exists(path):
            continue
        try:
            data = dec_cred(json.load(open(path, encoding="utf-8")))
        except Exception:
            continue
        if isinstance(data, dict):
            items = [(str(k), v) for k, v in data.items()]
        elif isinstance(data, list):
            items = [(str(it.get("name") or "千问办公%d" % (i + 1)), it) for i, it in enumerate(data)]
        else:
            items = []
        for nm, v in items:
            if isinstance(v, dict) and v.get("token"):
                accs[nm] = {"token": str(v["token"]).strip(),
                            "refresh_token": (v.get("refresh_token") or "").strip(),
                            "expires_at": v.get("expires_at"),
                            "user_id": v.get("user_id"),
                            "email": v.get("email"),
                            "machine_id": v.get("machine_id") or "",
                            "name": nm}
    return accs


def try_refresh(name, ent, force=False):
    """用 refresh_token 换新令牌，成功后原子写回并就地更新 ent。返回 (ok, msg)。

    ⚠ RT 轮换式一次性：一次调用最多打上游一次，且必须先落盘再更新内存。
    """
    now = time.time()
    cool = _REFRESH_FAIL_UNTIL.get(name, 0)
    if cool > now:
        return False, "自动续期刚失败（冷却中，%d 秒后可重试）" % int(cool - now)
    if not force and not _need_renew(ent):
        return True, "令牌仍有效，无需续期"

    with _REFRESH_LOCK:
        fresh = load_accounts().get(name) or {}
        frt = (fresh.get("refresh_token") or "").strip()
        old_rt = (ent.get("refresh_token") or "").strip()
        if frt and frt != old_rt:
            for k in ("token", "refresh_token", "expires_at"):
                if fresh.get(k):
                    ent[k] = fresh[k]
            return True, "凭据已被其它进程续期，本次直接采用磁盘上的新令牌"
        if not force and not _need_renew(ent):
            return True, "令牌仍有效，无需续期"
        rt = (ent.get("refresh_token") or "").strip()
        if not rt:
            return False, "缺少 refresh_token，无法自动续期（请在千问办公客户端重新登录后导入）"

        # 双链续期：按凭据来源决定首选端点，失败再试另一条（端点用错只会 invalid_grant，
        # 不会消耗 RT —— 所以退一步重试是安全的）
        kind = str(ent.get("refresh_kind") or "device").strip().lower()
        chain = ([("oauth", _oauth_refresh_post), ("device", _refresh_post)]
                 if kind == "oauth" else
                 [("device", _refresh_post), ("oauth", _oauth_refresh_post)])
        st, j, used = 0, {}, kind
        for _name, fn in chain:
            try:
                st, j = fn(rt)
            except Exception as e:
                st, j = 0, {"error": str(e)[:120]}
            if st == 200 and _pick(j, ("device_token", "token", "access_token")):
                used = _name
                break
            if st in (400, 401, 403):
                continue          # 该链不认这枚 RT → 换另一条链
            break                 # 网络/5xx：不再换链，直接报错
        if st in (400, 401, 403) and not _pick(j, ("device_token", "token", "access_token")):
            _REFRESH_FAIL_UNTIL[name] = time.time() + REFRESH_FAIL_COOLDOWN
            print("[千问办公 续期] %s ❌ 服务端拒绝 HTTP %s（两条链均不受理）" % (name, st))
            return False, "服务端拒绝续期（HTTP %s）：会话已失效，请重新登录后导入" % st
        tok = _pick(j, ("device_token", "token", "access_token"))
        nrt = _pick(j, ("refresh_token",))
        if st != 200 or not tok or not nrt:
            _REFRESH_FAIL_UNTIL[name] = time.time() + REFRESH_FAIL_COOLDOWN
            last = "HTTP %s %s" % (st, str(j)[:100])
            print("[千问办公 续期] %s ❌ %s" % (name, last))
            return False, "自动续期失败（%s）" % last

        new_ent = dict(ent)
        new_ent["token"] = str(tok).strip()
        new_ent["refresh_token"] = str(nrt).strip()
        new_ent["refresh_kind"] = used     # RT 由哪条链签发，下次续期照此优先
        iso = _exp_iso(j)
        if iso:
            new_ent["expires_at"] = iso

        ok, info = _persist(name, new_ent)
        if not ok:
            bak = _emergency_backup(name, new_ent)
            msg = ("⚠ 已签发新令牌但凭据回写失败（%s）；新 refresh_token 已另存 %s，"
                   "请勿重复发起续期" % (info, bak or "（备份亦失败）"))
            print("[千问办公 续期] %s ❌ %s" % (name, msg))
            ent.update(new_ent)
            return True, msg
        ent.update(new_ent)
        _REFRESH_FAIL_UNTIL.pop(name, None)
        msg = "已自动续期，新令牌有效至 %s" % (iso or "?")
        print("[千问办公 续期] %s ✅ %s" % (name, msg))
        return True, msg


# ───────────────────────── 额度读取 ─────────────────────────
def _balance(token):
    st, j = _req(token, BALANCE_PATH)
    if st != 200:
        return None, "HTTP %s %s" % (st, str(j)[:120])
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    try:
        return float(d.get("balance") or 0), None
    except (TypeError, ValueError):
        return None, "余额字段不是数字：%s" % str(d)[:80]


def _wallets(token):
    st, j = _req(token, WALLETS_PATH)
    if st != 200:
        return None, "HTTP %s %s" % (st, str(j)[:120])
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    return d, None


def _plan_name(token):
    st, j = _req(token, ACCOUNT_PATH)
    if st != 200:
        return ""
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    plan = d.get("plan") if isinstance(d.get("plan"), dict) else {}
    return str(plan.get("name") or "")


def read_account(name, ent):
    empty = {"name": name, "ok": False, "error": None, "level": "千问办公",
             "signed_today": False,
             "credits": {"remain": 0, "total": 0, "used": 0},
             "packages": [], "extra": {}}
    token = (ent.get("token") or "").strip()
    if not token:
        empty["error"] = "未配置 token（请点「从本地客户端导入」）"
        return empty

    renew_msg, renewed = "", False
    if _need_renew(ent):
        old = token
        ok, m = try_refresh(name, ent)
        token = (ent.get("token") or token).strip()
        renewed = token != old
        renew_msg = m

    # ── 6 个只读请求（balance / wallets / v2 active / v2 expired / plan）全并发 ──
    # 实测每个 ~1.0~1.5s，串行 6 个 ~8s；叠在 tasks 的 8s 软超时上就会「超过 8.0s
    # 未返回」→ 整号被标 stale → 看板显示「读取余额失败 HTTP 0 ...」。全部并发后
    # 总耗时 ≈ 最慢那个（~1.5~3s）。失败也不影响主结果：余额失败走原错误分支；
    # 钱包/明细失败按空处理（与原逻辑一致）。注意续期逻辑保持原样（余额 401/403 时）。
    v2_err = None
    _bal_f = None
    try:
        import concurrent.futures as _cf
        _ex = _cf.ThreadPoolExecutor(max_workers=6)
        _bal_f = _ex.submit(_balance, token)
        _f_wal = _ex.submit(_wallets, token)
        _f_v2a = _ex.submit(_wallets_v2, token, "active")
        _f_v2e = _ex.submit(_wallets_v2, token, "expired")
        _f_plan = _ex.submit(_plan_name, token)
        try:
            wal, _werr = _f_wal.result(timeout=6)
        except Exception:
            wal, _werr = None, None
        try:
            _a_its, _a_err = _f_v2a.result(timeout=6)
        except Exception:
            _a_its, _a_err = None, None
        try:
            _e_its, _e_err = _f_v2e.result(timeout=6)
        except Exception:
            _e_its, _e_err = None, None
        try:
            plan = _f_plan.result(timeout=6) or ""
        except Exception:
            plan = ""
        try:
            bal, err = _bal_f.result(timeout=6)
        except Exception:
            bal, err = None, "余额请求异常"
        _ex.shutdown(wait=False)
    except Exception:
        bal, err = _balance(token)
        wal, _werr = _wallets(token)
        _a_its, _a_err = _wallets_v2(token, "active")
        _e_its, _e_err = _wallets_v2(token, "expired")
        plan = _plan_name(token)

    # 401/403 且未续期 → 强制续期再取余额（与旧逻辑一致）
    if bal is None and ("401" in str(err) or "403" in str(err)) and not renewed:
        old = token
        ok, m = try_refresh(name, ent, force=True)
        if ok:
            token = (ent.get("token") or token).strip()
            renewed = token != old
            bal, err = _balance(token)
        elif "冷却中" not in m:
            renew_msg = m

    if bal is None:
        if "401" in str(err) or "403" in str(err):
            if renewed:
                empty["error"] = "已自动续期但上游仍拒绝（HTTP 401/403），账号可能被吊销，请重新登录后导入"
            elif (ent.get("refresh_token") or "").strip():
                empty["error"] = "登录态已失效且自动续期失败：%s；请在千问办公客户端重新登录后导入" % renew_msg
            else:
                empty["error"] = "登录态已失效且无 refresh_token，请在千问办公客户端重新登录后导入"
        else:
            empty["error"] = "读取余额失败：%s" % err
        empty["extra"]["renew_msg"] = renew_msg
        return empty
    wallet_total = 0.0          # wallets 侧汇总（更新有滞后，仅作总额参照）
    detail = {}                 # 月度/长期拆分，只做说明，不重复计入 packages
    if isinstance(wal, dict):
        for item in ((wal.get("active_wallets") or {}).get("wallets") or []):
            try:
                wallet_total += float(item.get("balance") or 0)
            except (TypeError, ValueError):
                continue
        for key, label in (("monthly_credits", "月度积分"), ("longterm_credits", "长期积分")):
            blk = wal.get(key) if isinstance(wal.get(key), dict) else {}
            try:
                detail[label] = round(float(blk.get("total_balance") or 0), 4)
            except (TypeError, ValueError):
                detail[label] = 0.0
    v2_items = []
    if _a_err and not _a_its:
        v2_err = _a_err
    if _a_its:
        v2_items.extend(_a_its)
    if _e_err and not _e_its and not v2_err:
        v2_err = _e_err
    if _e_its:
        v2_items.extend(_e_its)
    granted, unknown_n, granted_src = _granted_from_wallets(v2_items)
    if granted and granted > 0:
        total = max(granted, bal)
        total_src = "wallets" if granted_src == "wallets" else "fallback"
    else:
        # 拉不到/无规则命中 → 分母退化，标 fallback 让前端不报 100%
        total = max(wallet_total, bal)
        total_src = "fallback"
    used = max(total - bal, 0.0)
    packages = []
    wallet_batches = []
    if total > 0:
        # 2026-12-21：按 wallet 逐笔列「到期批次」——实测一个号有 2~3 个钱包
        # （月度 2027-01-01 / 赠送 2027-01-21 / 长期 2027-03-01），只取 ws[0] 会把
        # 最早到期时刻误当全部额度到期（与 DS 池「先到期先用」排序同口径）。
        # 注意：packages 仍是**一行汇总**（amount=total / remain=bal，保持既有求和口径），
        # 到期批次单独放 extra.wallet_batches（只做展示与排序，不参与 packages 求和）。
        try:
            ws = (wal or {}).get("active_wallets", {}).get("wallets") or []
            for w in ws:
                if not isinstance(w, dict):
                    continue
                try:
                    wb = float(w.get("balance") or 0)
                except (TypeError, ValueError):
                    wb = 0.0
                if wb > 0:
                    wallet_batches.append({"valid_to": w.get("valid_to") or "",
                                           "balance": round(wb, 4)})
            wallet_batches.sort(key=lambda x: (x["valid_to"] == "", x["valid_to"]))
        except Exception:
            wallet_batches = []
        expire = wallet_batches[0]["valid_to"] if wallet_batches else None
        packages.append({
            "name": "办公积分", "amount": round(total, 4), "remain": round(bal, 4),
            "used": round(used, 4), "expire": expire, "source": "measured",
            "perpetual": False, "kind": "积分",
        })

    # 2026-12-21 用户核实：千问办公是「每月赠送积分」（月度额度），**不是每日签到**。
    # 旧文案按「每日积分」口径写（daily_credits）会误导成有每日任务，这里改为月度口径。
    monthly_cred = detail.get("月度积分", 0.0) if isinstance(detail, dict) else 0.0
    if monthly_cred and monthly_cred > 0:
        _dstatus = "无签到任务（每月赠送积分，本期月度额度 %s，服务端自动发放）" % monthly_cred
    else:
        _dstatus = "无签到任务（每月赠送积分由服务端自动发放，无需手动领取）"
    return {
        "name": name, "ok": True, "error": None,
        "level": ("千问办公 · " + plan) if plan else "千问办公",
        "signed_today": False,   # 无签到任务，见模块注释
        "credits": {"remain": round(bal, 4), "total": round(total, 4),
                    "used": round(used, 4), "total_src": total_src,
                    "granted": round(granted, 4) if granted else None,
                    "granted_unknown": unknown_n},
        "packages": packages,
        "extra": {
            "can_sign_in": False,
            "total_src": total_src,
            "granted": round(granted, 4) if granted else None,
            "granted_unknown": unknown_n,
            "granted_src": granted_src,
            "wallets_v2_err": v2_err,
            "nickname": str(ent.get("name") or "").strip(),   # auth-v2 里的账号昵称
            "daily_status": _dstatus,
            "monthly_credits": monthly_cred,
            "user_id": ent.get("user_id") or "",
            "email": ent.get("email") or "",
            "machine_id": machine_id_of(ent),
            "expires_at": ent.get("expires_at"),
            "renewed": renewed,
            "renew_msg": renew_msg,
            "wallet_detail": detail,
            "wallet_batches": wallet_batches,
            "note": "每月赠送积分（月度额度）；生产栈无领取接口（实测 404），额度只能消费不能养",
        },
    }


def run_task(name, ent, task_key):
    """无任何可自动化的领取任务 —— 明确回绝，不做假签到。"""
    return {"ok": False, "msg": "千问办公每月赠送积分由服务端自动发放，无手动领取任务（生产栈无 daily-credit 接口）"}


# ───────────────────────── 签名组件定位 ─────────────────────────
# 推理网关要求 COSY 签名，只能由客户端内置的 qoder_auth_wasm_bg.wasm 生成。
# 定位优先级：显式环境变量 → 运行中的客户端进程路径 → 注册表 → 常见安装位置。
# 客户端升级会换目录（<app>\<version>\resources\...），所以每次启动重新探测，
# 不做长期缓存，避免升级后指向已删除的旧版本目录。
WASM_REL = os.path.join("resources", "qoder-auth-wasm", "qoder_auth_wasm_bg.wasm")
APP_EXES = ("qwenworkcn.exe", "qwenwork.exe")


def _proc_image_path(exe_names):
    """Toolhelp32 枚举进程映像路径（免 psutil 依赖）。失败返回空串。"""
    try:
        import ctypes
        from ctypes import wintypes
    except Exception:
        return ""
    TH32CS_SNAPPROCESS = 0x00000002
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                    ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                    ("szExeFile", wintypes.WCHAR * 260)]

    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap in (0, -1, 0xFFFFFFFF):
            return ""
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        found = ""
        try:
            if not k32.Process32FirstW(snap, ctypes.byref(entry)):
                return ""
            while True:
                if (entry.szExeFile or "").lower() in exe_names:
                    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False,
                                        entry.th32ProcessID)
                    if h:
                        try:
                            buf = ctypes.create_unicode_buffer(32768)
                            size = wintypes.DWORD(32768)
                            if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size)):
                                found = buf.value
                        finally:
                            k32.CloseHandle(h)
                    if found:
                        return found
                if not k32.Process32NextW(snap, ctypes.byref(entry)):
                    return ""
        finally:
            k32.CloseHandle(snap)
        return found
    except Exception:
        return ""


def _from_exe(exe):
    """从 <app>\\<ver>\\QwenWorkCN.exe 推出 wasm 路径与版本号。"""
    if not exe or not os.path.isfile(exe):
        return ""
    app_dir = os.path.dirname(exe)
    cand = os.path.join(app_dir, WASM_REL)
    if os.path.isfile(cand):
        return cand
    # 有些安装布局把 resources 放在上层
    parent = os.path.dirname(app_dir)
    for base in (app_dir, parent):
        p = os.path.join(base, WASM_REL)
        if os.path.isfile(p):
            return p
    return ""


def _from_registry():
    """注册表 Uninstall 项里找 InstallLocation / DisplayIcon。"""
    try:
        import winreg
    except Exception:
        return ""
    roots = [(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
             (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
             (winreg.HKEY_LOCAL_MACHINE,
              r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall")]
    hits = []
    for root, path in roots:
        try:
            with winreg.OpenKey(root, path) as k:
                n = winreg.QueryInfoKey(k)[0]
                for i in range(n):
                    try:
                        sub = winreg.EnumKey(k, i)
                        with winreg.OpenKey(k, sub) as sk:
                            def _get(name):
                                try:
                                    return str(winreg.QueryValueEx(sk, name)[0])
                                except OSError:
                                    return ""
                            disp = _get("DisplayName")
                            if "千问" not in disp and "qwenwork" not in disp.lower():
                                continue
                            for fld in ("DisplayIcon", "InstallLocation"):
                                v = _get(fld).strip('"')
                                if v:
                                    hits.append(v.split(",")[0].strip('"'))
                    except OSError:
                        continue
        except OSError:
            continue
    for h in hits:
        p = _from_exe(h if h.lower().endswith(".exe") else os.path.join(h, "QwenWorkCN.exe"))
        if p:
            return p
    return ""


def find_wasm():
    """返回 (wasm_path, version, release) —— 找不到时 wasm_path 为空串。"""
    for env_key in ("QWENWORK_WASM_PATH",):
        p = (os.environ.get(env_key) or "").strip()
        if p and os.path.isfile(p):
            return p, _version_of(p), _release_of(p)
    env_app = (os.environ.get("QWENWORK_APP_PATH") or "").strip()
    if env_app:
        p = _from_exe(os.path.join(env_app, "QwenWorkCN.exe"))
        if p:
            return p, _version_of(p), _release_of(p)
    p = _from_exe(_proc_image_path(set(APP_EXES)))
    if p:
        return p, _version_of(p), _release_of(p)
    p = _from_registry()
    if p:
        return p, _version_of(p), _release_of(p)
    # 常见位置兜底。客户端各版本文案不一（本机实测是 <root>\QianwenWork\QwenWorkCN，
    # 老资料里写作 QwenWork，二者差一个 "ian" 不是大小写差异），所以除枚举已知名外，
    # 再扫一层 <root>\*\QwenWorkCN，避免升级/换装后再次定位失败。
    guesses = []
    for root in (os.environ.get("LOCALAPPDATA") or "", os.environ.get("ProgramFiles") or "",
                 os.environ.get("ProgramFiles(x86)") or "", "E:\\qianwen", "D:\\qianwen",
                 "C:\\qianwen"):
        if not root:
            continue
        guesses += [os.path.join(root, "Programs", "QwenWorkCN"),
                    os.path.join(root, "QianwenWork", "QwenWorkCN"),
                    os.path.join(root, "QwenWork", "QwenWorkCN"),
                    os.path.join(root, "QwenWorkCN")]
        try:
            for d in os.listdir(root):
                p2 = os.path.join(root, d, "QwenWorkCN")
                if os.path.isdir(p2):
                    guesses.append(p2)
        except OSError:
            pass
    for g in guesses:
        if not os.path.isdir(g):
            continue
        try:
            versions = sorted([d for d in os.listdir(g)
                               if os.path.isdir(os.path.join(g, d))], reverse=True)
        except OSError:
            continue
        for v in versions:
            p = os.path.join(g, v, WASM_REL)
            if os.path.isfile(p):
                return p, _version_of(p), _release_of(p)
    return "", APP_VERSION, APP_RELEASE


def _release_of(wasm_path):
    """<app>\\<release>\\resources\\... → release 目录名，如 2.1.0-26111906。"""
    try:
        d = os.path.dirname(os.path.dirname(os.path.dirname(wasm_path)))
        name = os.path.basename(d)
        return name if name and name[0].isdigit() else APP_RELEASE
    except Exception:
        return APP_RELEASE


def _version_of(wasm_path):
    rel = _release_of(wasm_path)
    return rel.split("-")[0] if "-" in rel else rel


# ───────────────────────── 签名 sidecar 客户端 ─────────────────────────
SIGN_PORT = int(os.environ.get("QW_SIGN_PORT") or 8798)
SIGN_URL = "http://127.0.0.1:%d" % SIGN_PORT
# 与 qw_sign/server.mjs 的默认值保持一致：后端重启后要能复用已在跑的 sidecar
SIGN_TOKEN = os.environ.get("QW_SIGN_TOKEN") or "dashboard-local-sign"
_SIDECAR = {"proc": None, "wasm": "", "err": "", "started": 0}
_SIDECAR_LOCK = threading.RLock()


def _node_runtimes():
    """可用的 JS 运行时。优先客户端自带的 Electron（与 wasm 同源，必能加载）。"""
    out = []
    env_node = (os.environ.get("QW_NODE") or "").strip()
    if env_node and os.path.isfile(env_node):
        out.append((env_node, {}))
    exe = _proc_image_path(set(APP_EXES))
    if exe and os.path.isfile(exe):
        out.append((exe, {"ELECTRON_RUN_AS_NODE": "1"}))
    import shutil as _sh
    for name in ("node", "node.exe"):
        w = _sh.which(name)
        if w:
            out.append((w, {}))
            break
    for p in (os.path.join(os.environ.get("ProgramFiles") or "", "nodejs", "node.exe"),
              os.path.join(os.environ.get("LOCALAPPDATA") or "", "Programs", "nodejs", "node.exe")):
        if p and os.path.isfile(p):
            out.append((p, {}))
    return out


def sign_health(timeout=2.5):
    try:
        r = requests.get(SIGN_URL + "/health",
                         headers=({"Qw-Sign-Token": SIGN_TOKEN} if SIGN_TOKEN else {}),
                         timeout=timeout)
        if r.status_code == 200:
            return r.json()
    except Exception:
        pass
    return None


def ensure_sidecar(force=False):
    """确保签名 sidecar 在跑。返回 (ok, msg)。失败不抛异常 —— 反代侧据此降级跳过。"""
    with _SIDECAR_LOCK:
        h = sign_health()
        if h and not force:
            _SIDECAR.update({"wasm": _SIDECAR.get("wasm") or find_wasm()[0]})
            return True, "sidecar 已在运行（pid %s）" % h.get("pid")
        wasm, ver, rel = find_wasm()
        if not wasm:
            _SIDECAR["err"] = "未找到签名组件，请确认已安装千问办公客户端"
            return False, _SIDECAR["err"]
        server_js = os.path.join(HERE, "..", "qw_sign", "server.mjs")
        server_js = os.path.abspath(server_js)
        if not os.path.isfile(server_js):
            _SIDECAR["err"] = "缺少签名组件脚本 %s" % server_js
            return False, _SIDECAR["err"]

        import subprocess
        last = ""
        for rt, extra_env in _node_runtimes():
            env = dict(os.environ)
            env.update(extra_env)
            env["QW_SIGN_PORT"] = str(SIGN_PORT)
            if SIGN_TOKEN:
                env["QW_SIGN_TOKEN"] = SIGN_TOKEN
            try:
                creation = 0
                if os.name == "nt":
                    creation = 0x08000000  # CREATE_NO_WINDOW
                proc = subprocess.Popen([rt, server_js], env=env, cwd=os.path.dirname(server_js),
                                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                        creationflags=creation)
            except Exception as e:
                last = "%s 启动失败：%s" % (os.path.basename(rt), str(e)[:80])
                continue
            for _ in range(40):        # 最多等 4s
                time.sleep(0.1)
                if proc.poll() is not None:
                    last = "%s 立即退出（exit %s）" % (os.path.basename(rt), proc.returncode)
                    break
                h = sign_health(timeout=1.0)
                if h:
                    _SIDECAR.update({"proc": proc, "wasm": wasm, "err": "", "started": time.time()})
                    print("[千问办公] 签名 sidecar 已启动：%s（%s）" % (h.get("pid"), os.path.basename(rt)))
                    return True, "sidecar 已启动（pid %s，运行时 %s）" % (h.get("pid"), os.path.basename(rt))
            try:
                proc.terminate()
            except Exception:
                pass
        _SIDECAR["err"] = last or "没有可用的 Node 运行时"
        print("[千问办公] 签名 sidecar 启动失败：%s" % _SIDECAR["err"])
        return False, _SIDECAR["err"]


def stop_sidecar():
    with _SIDECAR_LOCK:
        p = _SIDECAR.get("proc")
        _SIDECAR["proc"] = None
        if p is None:
            return
        try:
            p.terminate()
            p.wait(timeout=3)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass


def sign_request(uid, name, email, access, machine_id, model, body_json, timeout=30):
    """调用 sidecar 签名。返回 (ok, dict_or_err, ms)。"""
    payload = {"wasm_path": _SIDECAR.get("wasm") or find_wasm()[0],
               "version": _version_of(_SIDECAR.get("wasm") or ""),
               "release_version": _release_of(_SIDECAR.get("wasm") or ""),
               "uid": uid, "name": name or "", "email": email or "",
               "access": access, "machine_id": machine_id,
               "model": model, "body": body_json}
    t0 = time.time()
    try:
        r = requests.post(SIGN_URL + "/sign",
                          headers=({"Qw-Sign-Token": SIGN_TOKEN} if SIGN_TOKEN else {}),
                          json=payload, timeout=timeout)
    except Exception as e:
        return False, "签名服务不可用：%s" % str(e)[:120], int((time.time() - t0) * 1000)
    ms = int((time.time() - t0) * 1000)
    if r.status_code != 200:
        try:
            err = (r.json() or {}).get("error") or r.text[:160]
        except Exception:
            err = r.text[:160]
        return False, err, ms
    try:
        return True, r.json(), ms
    except Exception:
        return False, "签名服务返回了非 JSON", ms


# ───────────────────────── 推理转发 ─────────────────────────
class QWError(RuntimeError):
    """带 HTTP 语义的上游错误（openai_proxy 据此决定换号/冷却）。"""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = int(status)
        self.message = message


MODEL_ALIASES = {
    # 客户端档位别名 → 上游真实键（免费版实测全部放行）
    "qwork-lite": "lite", "qwork-auto": "flash", "qwork-advanced": "pro",
    "qwork-ultimate": "flagship",
}
# 上游真实档位键（2026-12-01 实测免费版四个全放行）。反代面板的模型下拉与
# ds-flash 池通道都以此为准，不要在 webapi/index.html 另抄一份。
TIER_MODELS = ("deepseek-flash", "deepseek-v4-pro", "lite", "flash")
# 默认档位：客户端 auto 档，也是 ds-flash 池通道实际使用的模型
DEFAULT_MODEL = "deepseek-flash"
# 思考预算补偿：上游思考链与正文共用 max_tokens，给正文留出空间
REASONING_ALLOWANCE = 1500

_QUOTA_RE = None
_AUTH_RE = None


def _re_quota():
    global _QUOTA_RE
    if _QUOTA_RE is None:
        import re
        _QUOTA_RE = re.compile(
            r"quota[_ .-]*(?:exceed|exhaust)|insufficient[_ .-]*(?:quota|balance|credit)|"
            r"credit[s]?[_ .-]*(?:exhaust|insufficient)|额度(?:已)?(?:用尽|耗尽|不足)|"
            r"积分(?:已)?(?:耗尽|用完|不足)", re.I)
    return _QUOTA_RE


def _re_auth():
    global _AUTH_RE
    if _AUTH_RE is None:
        import re
        _AUTH_RE = re.compile(
            r"invalid[_ .-]*(?:grant|token)|(?:refresh[_ .-]*token).*(?:invalid|expired|revoked)|"
            r"unauthorized|登录.*(?:失效|过期)", re.I)
    return _AUTH_RE


def _as_obj(v):
    if isinstance(v, str):
        try:
            return json.loads(v)
        except Exception:
            return {"message": v}
    return v


def upstream_error(value, http_status=200):
    """把上游错误信封归一到 QWError；无错误返回 None（同社区实现口径）。"""
    cur = _as_obj(value)
    outer = int(http_status or 200)
    for _ in range(6):
        if not isinstance(cur, dict):
            break
        if isinstance(cur.get("choices"), list):
            return None
        try:
            scv = int(cur.get("statusCodeValue") or 0)
            if scv >= 400:
                outer = scv
        except (TypeError, ValueError):
            pass
        if cur.get("body") is not None:
            cur = _as_obj(cur["body"])
            continue
        if cur.get("error") is not None:
            cur = _as_obj(cur["error"])
            continue
        code = cur.get("code", cur.get("errorCode", cur.get("status_code")))
        msg = str(cur.get("message") or cur.get("msg") or cur.get("errorMessage")
                  or cur.get("error_message") or "")
        text = "%s %s" % (code if code is not None else "", msg)
        try:
            cnum = int(code)
        except (TypeError, ValueError):
            cnum = 0
        if outer == 429 or cnum == 429 or _re_quota().search(text):
            return QWError(429, msg or "千问办公积分已用尽或请求受限")
        if outer in (401, 403) or cnum in (401, 403) or _re_auth().search(text):
            return QWError(401, msg or "千问办公登录已失效")
        if (outer >= 400 or cnum >= 400
                or (code is not None and str(code) not in ("0", "200", "ok", "success", "SUCCESS"))):
            cand = outer if outer in (400, 403, 408, 409, 422, 425, 500, 502, 503, 504) else (
                cnum if 400 <= cnum < 600 else 502)
            return QWError(cand, msg or str(code) or "千问办公请求失败")
        return None
    return QWError(outer, "千问办公请求失败") if outer >= 400 else None


def _last_user_text(messages):
    for m in reversed(messages or []):
        if m.get("role") != "user":
            continue
        c = m.get("content")
        if isinstance(c, str):
            return c
        if isinstance(c, list):
            return "\n".join(str(p.get("text") or "") for p in c
                             if isinstance(p, dict) and p.get("type") == "text")
    return ""


def build_upstream_body(openai_body):
    """OpenAI 请求 → 千问办公 agent_chat_generation 请求体。"""
    import uuid as _uuid
    src = dict(openai_body or {})
    model = str(src.get("model") or "").strip() or "deepseek-flash"
    model = MODEL_ALIASES.get(model.lower(), model)

    msgs = []
    for m in (src.get("messages") or []):
        if not isinstance(m, dict):
            continue
        role = m.get("role")
        if role not in ("system", "developer", "user", "assistant", "tool"):
            continue
        mm = dict(m)
        if role == "developer":
            mm["role"] = "system"
        msgs.append(mm)

    tools = src.get("tools") or []
    if not isinstance(tools, list):
        tools = []
    tools = [t for t in tools if isinstance(t, dict) and t.get("type") == "function"
             and isinstance((t.get("function") or {}).get("name"), str)]

    try:
        max_tokens = int(src.get("max_completion_tokens") or src.get("max_tokens") or 8192)
    except (TypeError, ValueError):
        max_tokens = 8192
    if max_tokens <= 0:
        max_tokens = 8192
    # 上游默认开启思考（实测 reasoning_content 恒有），思考 token 与正文共用额度。
    # 不预留的话，客户端给 24~64 这种小 max_tokens 会只拿到思考、正文为空。
    if max_tokens >= 16:
        max_tokens += REASONING_ALLOWANCE
    max_tokens = min(max_tokens, 32000)

    parameters = {"max_tokens": max_tokens}
    for k in ("temperature", "top_p", "stop", "seed", "response_format",
              "tool_choice", "parallel_tool_calls"):
        if src.get(k) is not None:
            parameters[k] = src[k]

    text = _last_user_text(msgs)
    system = "\n\n".join(m["content"] for m in msgs
                         if m.get("role") == "system" and isinstance(m.get("content"), str))
    effort = src.get("reasoning_effort")
    reasoning = effort is not None and str(effort).lower() not in ("none", "off")
    rid = str(_uuid.uuid4())
    return {
        "request_id": rid, "request_set_id": rid, "chat_record_id": rid,
        "session_id": str(_uuid.uuid4()), "stream": True, "chat_task": "FREE_INPUT",
        "chat_context": {"text": text, "features": [],
                         "extra": {"context": [],
                                   "modelConfig": {"key": model, "is_reasoning": reasoning},
                                   "originalContent": text},
                         "chatPrompt": "", "imageUrls": None},
        "is_reply": True, "is_retry": False, "source": 1, "version": "3",
        "agent_id": "agent_common", "task_id": "common",
        "session_type": "qoder_work", "aliyun_user_type": "",
        "model_config": {"key": model, "display_name": model, "model": "",
                         "format": "openai", "is_vl": True, "is_reasoning": reasoning,
                         "api_key": "", "url": "", "source": "system",
                         "max_input_tokens": 131072},
        "system": system, "messages": msgs, "tools": tools, "parameters": parameters,
        "business": {"product": "qoder_work", "type": "agent", "version": "1",
                     "feature_switches": {}},
    }, model


_DONE = object()


def _unwrap(obj):
    """剥掉上游可能的 {body: "<json>"} 多层信封。"""
    cur = obj
    for _ in range(6):
        if not isinstance(cur, dict):
            return cur
        if cur.get("body") is None:
            return cur
        cur = cur["body"]
        if isinstance(cur, str):
            s = cur.strip()
            if not s:
                return None
            if s == "[DONE]":
                return _DONE
            try:
                cur = json.loads(s)
            except Exception:
                raise QWError(502, "千问办公返回了无效的响应信封")
    return cur


def chat_stream(ent, openai_body, name=""):
    """调千问办公推理网关，返回 SSE 行迭代器（标准 OpenAI chunk）。
    生成器内部恒以流式打开；非流式聚合由 openai_proxy 统一处理。"""
    ok, msg = ensure_sidecar()
    if not ok:
        raise QWError(503, "千问办公签名组件不可用：%s" % msg)
    token = (ent.get("token") or "").strip()
    if not token:
        raise QWError(401, "千问办公未配置 token，请从本地客户端导入")
    if _need_renew(ent) and name:
        try:
            try_refresh(name, ent)
            token = (ent.get("token") or token).strip()
        except Exception:
            pass

    body, model = build_upstream_body(openai_body)
    machine = machine_id_of(ent)
    ok, out, ms = sign_request(str(ent.get("user_id") or ""), "",
                               str(ent.get("email") or ""), token, machine,
                               model, json.dumps(body, ensure_ascii=False))
    if not ok:
        low = str(out).lower()
        if "401" in low or "auth" in low or "token" in low:
            raise QWError(401, "千问办公签名失败（鉴权）：%s" % str(out)[:120])
        raise QWError(502, "千问办公签名失败：%s" % str(out)[:140])

    headers = dict(out.get("headers") or {})
    headers.update({
        "Accept": "text/event-stream",
        "Content-Type": "application/json",
        "X-Request-Id": str(__import__("uuid").uuid4()),
        "X-Model-Key": model,
        "X-Model-Source": "system",
        "Cosy-MachineId": machine,
        "Cosy-MachineToken": machine,
        "Cosy-Version": _version_of(_SIDECAR.get("wasm") or "") or APP_VERSION,
        "Cosy-ClientType": "6",
        "Cosy-Business-Product": "qoder_work",
        "Cosy-Business-Type": "agent",
        "Cosy-Scene": "qwork",
        "Cosy-MachineOS": "x64_win32",
        "Cosy-MachineType": "5",
        "Cosy-Data-Policy": "disagree",
        "Login-Version": "v2",
        "User-Agent": "QwenWork/%s" % APP_VERSION,
    })
    try:
        r = requests.post(out.get("url") or (BASE + INFER_PATH), headers=headers,
                          data=(out.get("body") or "").encode("utf-8"),
                          timeout=(15, 600), stream=True,
                          proxies={"http": None, "https": None})
    except Exception as e:
        raise QWError(502, "千问办公连接失败：%s" % str(e)[:140])

    if r.status_code >= 400:
        try:
            txt = r.text[:4000]
        except Exception:
            txt = ""
        # stream=True：错误体读完即 close（2026-12-22 补，防连接占用到 GC）
        try:
            r.close()
        except Exception:
            pass
        err = upstream_error(txt, r.status_code)
        raise err or QWError(r.status_code if r.status_code in (400, 403, 429) else 502,
                             "千问办公返回 HTTP %s %s" % (r.status_code, txt[:160]))
    if "application/json" in (r.headers.get("content-type") or ""):
        try:
            try:
                j = r.json()
            except Exception:
                raise QWError(502, "千问办公返回了无效 JSON")
            err = upstream_error(j, r.status_code)
            if err:
                raise err
            comp = _unwrap(j)
            if not isinstance(comp, dict) or not isinstance(comp.get("choices"), list):
                raise QWError(502, "千问办公返回了无效的模型响应")
            comp = dict(comp)
            comp["object"] = "chat.completion.chunk"
            comp["model"] = model
            comp["choices"] = [dict(c, delta=c.get("message") or c.get("delta") or {},
                                    message=None) for c in comp["choices"]]
            yield "data: %s" % json.dumps(comp, ensure_ascii=False)
            yield "data: [DONE]"
            return
        finally:
            # 非流式 JSON 响应也来自 stream=True 的 Response：读完后统一 close
            # （2026-12-22 补：此前仅无效 JSON 分支 close，err/形状校验分支漏关）。
            try:
                r.close()
            except Exception:
                pass

    yield from _iter_frames(r, model)


def _iter_frames(resp, model):
    """逐帧解信封 → 改写 model → 产出 data: 行。

    断流语义（与「已向客户端写字节后绝不重试」的池铁律对齐）：
      · 一个有效帧都没收到 → 抛错，外层可安全换号/重连（此时客户端零字节）；
      · 已产出内容但未见 finish_reason → 补 [DONE] 正常收尾并记日志，
        绝不抛错（抛出去会触发重连，把已显示的内容再吐一遍）。
    """
    finished = False
    meaningful = False
    try:
        for raw in resp.iter_lines(chunk_size=4096):
            if not raw:
                continue
            try:
                line = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
            except Exception:
                continue
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if not data:
                continue
            if data == "[DONE]":
                yield "data: [DONE]"
                return
            try:
                j = json.loads(data)
            except Exception:
                continue
            err = upstream_error(j, 200)
            if err:
                raise err
            j = _unwrap(j)
            if j is _DONE:
                yield "data: [DONE]"
                return
            if not isinstance(j, dict) or not j:
                continue
            if not isinstance(j.get("choices"), list) and not j.get("usage"):
                continue
            meaningful = True
            j["model"] = model
            for ch in (j.get("choices") or []):
                if isinstance(ch, dict) and ch.get("finish_reason") is not None:
                    finished = True
            yield "data: %s" % json.dumps(j, ensure_ascii=False)
        if not meaningful:
            raise QWError(502, "千问办公没有返回模型内容")
        if not finished:
            print("[千问办公] ⚠ 响应未见 finish_reason 即结束，已按截断收尾")
        yield "data: [DONE]"
    finally:
        try:
            resp.close()
        except Exception:
            pass
