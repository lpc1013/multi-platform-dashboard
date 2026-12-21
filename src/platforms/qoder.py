# -*- coding: utf-8 -*-
"""
Qoder CN（阿里 Qoder 国内版）每日领取 100 Credits · 看板平台适配器
════════════════════════════════════════════════════════════════════════
接口口径（逆向自客户端 + 本机实测，2026-10 验证）：
    活动列表  GET  https://openapi.qoder.com.cn/sash/api/v1/me/campaigns
    领取      POST https://openapi.qoder.com.cn/sash/api/v1/me/campaigns/{campaignId}/claim
    额度      GET  https://openapi.qoder.com.cn/api/v2/quota/usage

鉴权：Authorization: Bearer <dt-…>（token 来自客户端 auth.v1.dat，见 local_import.read_qoder）

要点（踩坑）：
  * 2026-09 官方从旧 daily-check-in 迁到 campaigns 框架：必须先 GET 当日列表拿到
    当天的 campaignId，再 POST claim；用旧 id 重放只会得到 409 AlreadyExists。
  * 必须打 openapi.qoder.com.cn；打 qoder.com.cn 会 401 missing cookie header。
  * 领取是幂等的（重复跑不会重复发币）。
  * 每日 10:00（UTC+8）刷新，领取后 30 天有效。

续期（2026-11-13 加，逆向自客户端 app.asar 0.5.6）：
    POST /api/v1/deviceToken/refresh   body {"refresh_token": <drt-…>}
    → 200 {token|device_token, refresh_token, expires_at|expires_in, ...}
  * access_token（dt-）寿命 30 天，refresh_token（drt-）寿命 1 年且**轮换式一次性**：
    响应必带新 refresh_token，旧 RT 当场作废 → 必须一次成功并原子写回，
    否则该账号直接断链（这也是绝不能拿它做"探测"的原因）。
  * 400/401/403 = 服务端拒绝该会话，只能重新登录；其它非 200 视为瞬时故障。
  * 因此只在「到期前 24h / 已到期 / 401 兜底」时续期，绝不无脑每轮刷新。
"""
import os
import sys
import glob
import json
import time
import threading
import subprocess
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

PLATFORM = "qoder"
LABEL = "Qoder CN"
TASKS = [{"key": "checkin", "label": "每日领取 100 Credits", "daily": True}]

BASE = (os.environ.get("QODER_HOST") or "https://openapi.qoder.com.cn").rstrip("/")
CAMPAIGNS_PATH = "/sash/api/v1/me/campaigns"
CLAIM_PATH = "/sash/api/v1/me/campaigns/%s/claim"
USAGE_PATH = "/api/v2/quota/usage"
USERINFO_PATH = "/api/v1/userinfo"
REFRESH_PATH = "/api/v1/deviceToken/refresh"

UA = "Qoder"

# ── 续期控制（RT 一次性，务必保守）──────────────────────────────
REFRESH_LEAD = 24 * 3600          # 仅到期前 24h 内主动续期
REFRESH_FAIL_COOLDOWN = 300       # 续期失败后 5 分钟内不再打上游（避免每轮状态刷新重复消耗）
_REFRESH_LOCK = threading.RLock()  # 进程内互斥 + 双检，防并发把同一把 RT 用两次
_REFRESH_FAIL_UNTIL = {}           # {账号名: epoch}，失败冷却表（进程级）


def _machine_identity():
    """Qoder CN 设备身份（2026-12 起 campaign 下发依赖它，缺了上游不下发每日 100 Credits）。

    来源：客户端/CLI 自带的 runtime-info helper（环境 0 = CN 站；国际站是 3）：
      ~/.qoder-cn/.bin/umid-*/runtime-info.exe 0
      → {"machineToken","machineType","machineCode","vmInfo"}
    可用 QODERCN_RUNTIME_INFO 指定 helper 路径或直接给 JSON。结果进程内缓存 1h。
    """
    now = time.time()
    if _IDENT["ts"] and now - _IDENT["ts"] < 3600:
        return _IDENT["v"]
    raw = ""
    src = (os.environ.get("QODERCN_RUNTIME_INFO") or "").strip()
    try:
        if src.startswith("{"):
            raw = src
        else:
            cands = [src] if src else []
            home = os.path.expanduser("~")
            cands += glob.glob(os.path.join(home, ".qoder-cn", ".bin", "umid-*",
                                            "runtime-info.exe"))
            cands += glob.glob(os.path.join(home, ".qoder-cn", ".bin", "umid-*",
                                            "runtime-info"))
            for p in cands:
                if not p or not os.path.isfile(p):
                    continue
                try:
                    out = subprocess.check_output([p, "0"], timeout=6,
                                                  stderr=subprocess.DEVNULL)
                    raw = out.decode("utf-8", "replace").strip()
                    if raw.startswith("{"):
                        break
                except Exception:
                    raw = ""
        j = json.loads(raw) if raw.startswith("{") else {}
        ident = {k: str(j.get(k) or "") for k in
                 ("machineToken", "machineType", "machineCode")}
    except Exception:
        ident = {"machineToken": "", "machineType": "", "machineCode": ""}
    _IDENT["ts"], _IDENT["v"] = now, ident
    return ident


_IDENT = {"ts": 0.0, "v": None}


def _hdr(token):
    h = {
        "Authorization": "Bearer " + token,
        "Cosy-ClientType": "10",
        "User-Agent": UA,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    ident = _machine_identity()
    if ident.get("machineToken"):
        h["Cosy-MachineToken"] = ident["machineToken"]
    if ident.get("machineType"):
        h["Cosy-MachineType"] = ident["machineType"]
    if ident.get("machineCode"):
        h["Cosy-MachineCode"] = ident["machineCode"]
    return h


def _req(token, path, method="GET", body=None, timeout=25):
    """返回 (status_code, parsed_json_or_text)"""
    try:
        r = requests.request(method.upper(), BASE + path,
                             headers=_hdr(token),
                             data=(json.dumps(body) if body is not None else None),
                             timeout=timeout, verify=False)
    except Exception as e:
        return 0, {"error": str(e)[:160]}
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {"raw": r.text[:300]}


# ───────────────────────── 静默续期 ─────────────────────────
def _exp_epoch(v):
    """ISO 到期串 → epoch 秒；解析不出返回 0（交给 401 兜底，不误判）。"""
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
    """兼容扁平响应与 {data:{...}} 包裹，按 keys 顺序取第一个非空值。"""
    if not isinstance(j, dict):
        return ""
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    for src in (j, d):
        for k in keys:
            v = src.get(k)
            if v:
                return v
    return ""


def _exp_iso(j):
    """把 expires_at（ISO 串 / 秒或毫秒时间戳）或 expires_in 统一成 ISO Z 串。"""
    if not isinstance(j, dict):
        return ""
    d = j.get("data") if isinstance(j.get("data"), dict) else {}
    for src in (j, d):
        v = src.get("expires_at")
        if isinstance(v, str) and v.strip():
            return v.strip()
        if isinstance(v, (int, float)) and v > 0:
            secs = float(v) / 1000.0 if v > 1e11 else float(v)
            return datetime.datetime.fromtimestamp(
                secs, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        secs = src.get("expires_in")
        try:
            if secs and float(secs) > 0:
                return datetime.datetime.fromtimestamp(
                    time.time() + float(secs),
                    datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except (TypeError, ValueError):
            pass
    return ""


def _refresh_post(rt, timeout=25):
    """续期端点按客户端口径：不带 Authorization，只发 JSON。"""
    hdr = {"Accept": "application/json", "Content-Type": "application/json",
           "User-Agent": UA}
    try:
        r = requests.post(BASE + REFRESH_PATH, headers=hdr,
                          data=json.dumps({"refresh_token": rt}),
                          timeout=timeout, verify=False)
    except Exception as e:
        return 0, {"error": str(e)[:160]}
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {"raw": r.text[:300]}


def _persist(name, ent):
    """续期结果回写：走 cred_store.save_cred（DPAPI 加密 + 原子写 + 身份键名沿用）。
    直接 json.dump 会把新令牌写成明文并和别的进程抢文件，绝不可取。"""
    try:
        import cred_store
    except Exception as e:
        return False, "凭据模块不可用：%s" % str(e)[:100]
    fields = {k: v for k, v in dict(ent).items() if k != "name"}
    try:
        use = cred_store.save_cred("qoder", fields, name)
        return True, str(use)
    except Exception as e:
        return False, str(e)[:120]


def _emergency_backup(name, ent):
    """主凭据回写失败时的第二落点：新 RT 单独存一份（同样加密 + 原子写）。
    RT 一次性决定了「丢了新 RT = 账号断链」，不能只打一行日志了事。"""
    try:
        import data_dir
        import cred_store
        p = data_dir.path("qoder_rt_emergency.json")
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
        print("[Qoder 续期] 紧急备份也失败：%r" % (e,))
        return ""


def try_refresh(name, ent, force=False):
    """用 refresh_token 换新令牌，成功后原子写回并就地更新 ent。返回 (ok, msg)。

    force=True 跳过「仍有效就不刷」检查，供 401/403 兜底重试用。
    ⚠ RT 轮换式一次性：一次调用最多打上游一次，且必须先落盘再更新内存。
    """
    now = time.time()
    cool = _REFRESH_FAIL_UNTIL.get(name, 0)
    if cool > now:
        return False, "自动续期刚失败（冷却中，%d 秒后可重试）" % int(cool - now)
    if not force and not _need_renew(ent):
        return True, "令牌仍有效，无需续期"

    with _REFRESH_LOCK:
        # 双检①：别的线程/进程可能已续过并写盘。磁盘 RT 变了就直接采用，
        # 绝不能拿内存里的旧 RT 再打一次上游（会当场作废新 RT）。
        fresh = load_accounts().get(name) or {}
        frt = (fresh.get("refresh_token") or "").strip()
        old_rt = (ent.get("refresh_token") or "").strip()
        if frt and frt != old_rt:
            for k in ("token", "refresh_token", "expires_at",
                      "refresh_token_expires_at"):
                if fresh.get(k):
                    ent[k] = fresh[k]
            return True, "凭据已被其它进程续期，本次直接采用磁盘上的新令牌"
        # 双检②：等锁期间别的线程刚刷完
        if not force and not _need_renew(ent):
            return True, "令牌仍有效，无需续期"
        rt = (ent.get("refresh_token") or "").strip()
        if not rt:
            return False, ("缺少 refresh_token，无法自动续期"
                           "（请在 Qoder CN 客户端重新登录后点「从本地客户端导入」）")

        st, j = _refresh_post(rt)
        if st in (400, 401, 403):
            _REFRESH_FAIL_UNTIL[name] = time.time() + REFRESH_FAIL_COOLDOWN
            print("[Qoder 续期] %s ❌ 服务端拒绝 HTTP %s" % (name, st))
            return False, ("服务端拒绝续期（HTTP %s）：会话已失效，"
                           "请重新登录后导入" % st)
        tok = _pick(j, ("device_token", "token", "access_token"))
        nrt = _pick(j, ("refresh_token",))
        if st != 200 or not tok or not nrt:
            _REFRESH_FAIL_UNTIL[name] = time.time() + REFRESH_FAIL_COOLDOWN
            last = "HTTP %s %s" % (st, str(j)[:100])
            print("[Qoder 续期] %s ❌ %s" % (name, last))
            return False, "自动续期失败（%s）" % last

        new_ent = dict(ent)
        new_ent["token"] = str(tok).strip()
        new_ent["refresh_token"] = str(nrt).strip()
        iso = _exp_iso(j)
        if iso:
            new_ent["expires_at"] = iso
        rtexp = _pick(j, ("refresh_token_expires_at",))
        if rtexp:
            new_ent["refresh_token_expires_at"] = str(rtexp)

        # ★ 必须先落盘：新 RT 已签发、旧 RT 已作废，写失败只剩紧急备份这一条路。
        ok, info = _persist(name, new_ent)
        if not ok:
            bak = _emergency_backup(name, new_ent)
            msg = ("⚠ 已签发新令牌但凭据回写失败（%s）；新 refresh_token 已另存 %s，"
                   "请勿重复发起续期" % (info, bak or "（备份亦失败）"))
            print("[Qoder 续期] %s ❌ %s" % (name, msg))
            ent.update(new_ent)   # 至少让本次进程内能继续跑
            return True, msg
        ent.update(new_ent)
        _REFRESH_FAIL_UNTIL.pop(name, None)
        msg = "已自动续期，新令牌有效至 %s" % (iso or "?")
        print("[Qoder 续期] %s ✅ %s" % (name, msg))
        return True, msg


# ───────────────────────── 身份反查 ─────────────────────────
def fetch_user_info(token, mode="bearer"):
    """GET /api/v1/userinfo（Bearer）反查账号身份 —— 客户端 fetchUser 用的同一接口。
    字段口径逆向自 0.4.3 app.asar：id/user_id/uid、name/username/user_name、
    security_mobile（手机号）、email。返回 None 表示令牌无效/接口不可用。
    OAuth 授权落盘时用它填 user_id/phone，身份指纹稳定（令牌轮换也不丢身份）。"""
    st, j = _req(token, USERINFO_PATH)
    if st != 200 or not isinstance(j, dict):
        return None
    d = j.get("data") if isinstance(j.get("data"), dict) else j
    uid = d.get("id") or d.get("user_id") or d.get("uid")
    if not uid:
        return None
    return {
        "user_id": str(uid),
        "name": str(d.get("name") or d.get("username") or d.get("user_name") or ""),
        "phone": str(d.get("security_mobile") or "").strip() or "",
        "email": str(d.get("email") or ""),
    }


# ───────────────────────── 凭据 ─────────────────────────
def load_accounts():
    """凭据来源（优先级从高到低）：
       1) 环境变量 QODER_TOKEN（+ QODER_REFRESH_TOKEN 可选）
       2) 凭据文件 ROOT/qoder_accounts.json 或 HERE/qoder_accounts.json
    """
    accs = {}
    tok = (os.environ.get("QODER_TOKEN", "") or "").strip()
    if tok:
        accs["Qoder"] = {"token": tok,
                         "refresh_token": (os.environ.get("QODER_REFRESH_TOKEN", "") or "").strip()}
    for path in _acc_paths("qoder_accounts.json"):
        if not os.path.exists(path):
            continue
        try:
            data = dec_cred(json.load(open(path, encoding="utf-8")))
        except Exception:
            continue
        if isinstance(data, dict):
            items = [(str(k), v) for k, v in data.items()]
        elif isinstance(data, list):
            items = [(str(it.get("name") or "Qoder%d" % (i + 1)), it) for i, it in enumerate(data)]
        else:
            items = []
        for nm, v in items:
            if isinstance(v, dict) and v.get("token"):
                accs[nm] = {"token": v["token"].strip(),
                            "refresh_token": (v.get("refresh_token") or "").strip(),
                            "expires_at": v.get("expires_at"),
                            "refresh_token_expires_at": v.get("refresh_token_expires_at"),
                            "user_id": v.get("user_id"),
                            "phone": v.get("phone")}
    return accs


def _campaigns(token):
    st, j = _req(token, CAMPAIGNS_PATH)
    if st != 200 or not isinstance(j, dict):
        return None, "活动列表查询失败（HTTP %s）：%s" % (st, str(j)[:120])
    return j, None


def _usage(token):
    st, j = _req(token, USAGE_PATH)
    if st != 200 or not isinstance(j, dict):
        return None
    return j


def _claimable(camps):
    """可领的活动：CLAIMABLE 且未过期"""
    now = time.time()
    out = []
    for c in (camps.get("campaigns") or []):
        if c.get("actionType") != "CLAIM_BENEFIT":
            continue
        if c.get("claimStatus") != "CLAIMABLE":
            continue
        end = c.get("endAt")
        if end and float(end) < now:
            continue
        out.append(c)
    return out


_DAILY_NONE_MSG = "暂无可领取的活动（每日签到活动已下线，2026-11-24 核实）"


def _benefit_of(c):
    b = c.get("benefit") or {}
    amt = b.get("amount")
    kind = b.get("kind") or "CREDITS"
    return kind, amt


def _daily_state(camps):
    """当日签到活动的状态：CLAIMED（已领）/ CLAIMABLE（可领）/ none（当前窗口无活动）。
    ⚠ 每日活动 10:00（UTC+8）发放：00:00-10:00 之间昨日活动已过期、今日未发放，
    「无可领」≠「已领」——旧逻辑 not avail 会在这段时间把卡片误显示成「今日已签」。"""
    now = time.time()
    for c in (camps.get("campaigns") or []):
        if c.get("actionType") != "CLAIM_BENEFIT":
            continue
        end = c.get("endAt")
        if end and float(end) < now:
            continue   # 已过期的旧活动不算
        st = c.get("claimStatus")
        if st in ("CLAIMED", "CLAIMABLE"):
            return st
    return "none"


# ───────────────────────── 读取 ─────────────────────────
def read_account(name, ent):
    # 续期按钮预填用：ent.phone 优先，键名是 11 位手机号时兑底
    _phone = str(ent.get("phone") or (name if name.isdigit() and len(name) == 11 else "") or "")
    empty = {"name": name, "ok": False, "error": None, "level": "Qoder",
             "signed_today": False,
             "credits": {"remain": 0, "total": 0, "used": 0},
             "packages": [], "extra": {"phone": _phone}}
    token = (ent.get("token") or "").strip()
    if not token:
        empty["error"] = "未配置 token（请点「从本地客户端导入」）"
        return empty

    # ① 到期前主动续期；② 上游仍报 401/403 再强制续期并重试一次。
    # 绝不无脑每轮打续期：_need_renew 只在到期前 24h 内为真，且 RT 是一次性的。
    renew_msg, renewed = "", False
    if _need_renew(ent):
        old_token = token
        ok, m = try_refresh(name, ent)
        token = (ent.get("token") or token).strip()
        renewed = token != old_token
        renew_msg = m
    camps, err = _campaigns(token)
    # 刚续期成功却仍被拒 → 账号级问题，再刷只会白白消耗一次性 RT
    if camps is None and ("401" in str(err) or "403" in str(err)) and not renewed:
        old_token = token
        ok, m = try_refresh(name, ent, force=True)
        if ok:
            token = (ent.get("token") or token).strip()
            renewed = renewed or (token != old_token)
            camps, err = _campaigns(token)
        elif "冷却中" not in m:
            renew_msg = m     # 保留更有信息量的首次失败原因
        else:
            renew_msg = renew_msg or m
    if camps is None:
        if "401" in str(err) or "403" in str(err):
            if renewed:
                empty["error"] = ("已自动续期但上游仍拒绝（HTTP 401/403），"
                                  "账号可能被吊销，请重新登录后导入")
            elif (ent.get("refresh_token") or "").strip():
                empty["error"] = ("登录态已失效且自动续期失败：%s；"
                                  "请在 Qoder CN 客户端重新登录后导入" % renew_msg)
            else:
                empty["error"] = ("登录态已失效且无 refresh_token，"
                                  "请在 Qoder CN 客户端重新登录后导入")
        else:
            empty["error"] = err
        empty["extra"]["renew_msg"] = renew_msg
        return empty

    avail = _claimable(camps)
    daily = _daily_state(camps)   # CLAIMED / CLAIMABLE / none
    packages, remain, total, used = [], 0, 0, 0
    usage = _usage(token)
    if usage:
        for key, label in (("addOnQuota", "活动赠送额度"), ("userQuota", "订阅额度")):
            q = usage.get(key) or {}
            t = float(q.get("total") or 0)
            u = float(q.get("used") or 0)
            r = float(q.get("remaining") or 0)
            total += t
            used += u
            remain += r
            if t > 0:
                packages.append({
                    "name": label, "amount": t, "remain": r, "used": u,
                    "expire": None, "source": "measured", "perpetual": False,
                    "kind": "Credits",
                })
        user_type = usage.get("userType")
    else:
        user_type = None

    today = avail[0] if avail else None
    kind, amt = _benefit_of(today) if today else (None, None)

    return {
        "name": name, "ok": True, "error": None,
        "level": ("Qoder CN · " + str(user_type)) if user_type else "Qoder CN",
        # 以当日活动的 claimStatus 为准：CLAIMED=已签；CLAIMABLE/无活动=未签
        # （无活动时多为 10:00 前未发放，extra.daily_status 提示，不再误报「已签」）
        "signed_today": daily == "CLAIMED",
        "credits": {"remain": round(remain), "total": round(total), "used": round(used)},
        "packages": packages,
        "extra": {
            "can_sign_in": bool(avail),
            # 2026-11-24 实测：上游 CLAIM_BENEFIT 每日签到活动已下线（仅剩营销弹窗活动，
            # CreditDaddy #71 社区同期报告「当前无可领取的活动」），none 不再是「未到 10:00」
            "daily_status": {"CLAIMED": "今日已领取", "CLAIMABLE": "可领取",
                             "none": "暂无可领活动"}.get(daily, daily),
            "today_reward": amt,
            "today_kind": kind,
            "campaign_count": len(camps.get("campaigns") or []),
            "claimable_count": len(avail),
            "user_id": camps.get("uid"),
            "phone": _phone,
            "expires_at": ent.get("expires_at"),
            "refresh_token_expires_at": ent.get("refresh_token_expires_at"),
            "renewed": renewed,
            "renew_msg": renew_msg,
        },
    }


# ───────────────────────── 领取 ─────────────────────────
def run_task(name, ent, task_key):
    if task_key != "checkin":
        return {"ok": False, "msg": "未知任务"}
    token = (ent.get("token") or "").strip()
    if not token:
        return {"ok": False, "msg": "未配置 token"}

    # 签到前先保证令牌有效（与 read_account 同一套续期逻辑）
    renew_msg, renewed = "", False
    if _need_renew(ent):
        old_token = token
        ok, m = try_refresh(name, ent)
        token = (ent.get("token") or token).strip()
        renewed = token != old_token
        if not ok:
            renew_msg = m
    camps, err = _campaigns(token)
    if camps is None and ("401" in str(err) or "403" in str(err)) and not renewed:
        old_token = token
        ok, m = try_refresh(name, ent, force=True)
        if ok:
            token = (ent.get("token") or token).strip()
            renewed = token != old_token
            camps, err = _campaigns(token)
        elif "冷却中" not in m:
            renew_msg = m
    if camps is None:
        if "401" in str(err) or "403" in str(err):
            if renewed:
                return {"ok": False, "msg": ("已自动续期但上游仍拒绝（HTTP 401/403），"
                                             "账号可能被吊销，请重新登录后导入")}
            return {"ok": False, "msg": ("登录态已失效且自动续期失败：%s；"
                                         "请重新登录后导入" % renew_msg)}
        return {"ok": False, "msg": err}

    avail = _claimable(camps)
    if not avail:
        daily = _daily_state(camps)
        if daily == "CLAIMED":
            return {"ok": True, "msg": "今日已领取（活动状态 CLAIMED）"}
        # 2026-11-24：每日签到活动已从上游下线，"none" 多为真·无活动而非未到点
        return {"ok": True, "msg": _DAILY_NONE_MSG if daily == "none"
                else "当日活动窗口未开放，稍后再来"}

    msgs = []
    allok = True
    for c in avail:
        cid = c.get("campaignId")
        kind, amt = _benefit_of(c)
        st, j = _req(token, CLAIM_PATH % cid, method="POST", body={})
        if st == 200:
            got = ""
            if isinstance(j, dict):
                d = j.get("data") or {}
                got = d.get("amount") or d.get("credits") or amt
            msgs.append("已领取 +%s %s" % (got or amt or "", kind or "积分"))
        elif st in (400, 409):
            txt = json.dumps(j, ensure_ascii=False) if not isinstance(j, str) else j
            if "AlreadyExists" in txt or "已领取" in txt or "already" in txt.lower():
                msgs.append("该活动今日已领取")
            else:
                allok = False
                msgs.append("领取失败（HTTP %s）：%s" % (st, txt[:80]))
        elif st in (401, 403):
            return {"ok": False, "msg": ("领取时登录态被拒（自动续期未成功）：%s；"
                                          "请在 Qoder CN 客户端重新登录后导入"
                                          % (renew_msg or "上游返回 401/403"))}
        else:
            allok = False
            msgs.append("领取失败（HTTP %s）：%s" % (st, str(j)[:80]))
        time.sleep(0.4)

    return {"ok": allok, "msg": "；".join(msgs), "state": "claimed" if allok else "partial"}
