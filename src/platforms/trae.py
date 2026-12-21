# -*- coding: utf-8 -*-
"""
Trae（CN / SOLO CN）平台适配器
════════════════════════════════════════════════════════════════════════
凭据：从本机 Trae 客户端 storage.json 的 iCubeAuthInfo://icube.cloudide 解密得到
      （AES-128-CBC + SHA-512 密钥派生，见 local_import.read_trae）
      → token(Cloud-IDE-JWT) / userId / userRegion / device_id

接口（Trae 官方签到接口，社区脚本与客户端行为一致）：
  POST /trae/api/v2/ug/checkin_credits/status      今日签到状态
  POST /trae/api/v2/ug/checkin_credits/claim       每日签到
  POST /trae/api/v2/pay/ide_user_ent_usage         额度/权益明细
请求头：
  Authorization: Cloud-IDE-JWT <token>
  x-device-id:   <device_id>       ← claim 缺少它会被网关拒为 9004
  X-User-Region: CN
"""
import os
import json
import time
import base64
import datetime
import threading
import urllib.request
import urllib.error

try:
    from ._util import dec_cred, enc_cred
except ImportError:  # 被独立脚本直接加载时的兜底
    dec_cred = enc_cred = (lambda o: o)



try:                       # 包内导入（server.py: import platforms.trae）
    from ._util import to_float as _num
except ImportError:        # 直接以脚本运行（python platforms/trae.py）时的兜底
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

LABEL = "Trae"
TASKS = [{"key": "checkin", "label": "每日签到"}]

DEFAULT_HOST = "https://api.trae.cn"
STATUS_PATH = "/trae/api/v2/ug/checkin_credits/status"
CLAIM_PATH = "/trae/api/v2/ug/checkin_credits/claim"
USAGE_PATH = "/trae/api/v2/pay/ide_user_ent_usage"
REQ_SOURCE = 1          # 1 = Trae CN IDE（与 SOLO 积分互通）

# ───────────────────── 令牌续期（2026-10-28 新增）─────────────────────
# 铁律（2026-10-28 实地取证，勿回退）：
#   · JWT 只有 14 天寿命，到期后 status/claim 统一返回
#     HTTP 200 + {"code":1001,"enable":false,"message":"We're sorry, but we are
#     not able to authenticate you..."} —— **不是 HTTP 401**，极易被误判成
#     「签到活动下线/接口改版」。用活 token 复测同接口返回 code:0/enable:true，
#     证明协议未变，纯粹是令牌过期。
#   · 续期端点（旧端点仍可用，无需 DeviceProof）：
#       POST {host}/cloudide/api/v3/trae/oauth/ExchangeToken
#       {"ClientID": <ide|solo>, "RefreshToken": rt, "ClientSecret": "-", "UserID": ""}
#     → Result.{Token, RefreshToken, TokenExpireAt(ms), RefreshExpireAt(ms),
#                DeviceBindStatus, BoundDeviceID}
#   · **refresh_token 可重放**（同一把连用两次均 200，非一次性）：实测 2026-10-28
#     连续两次续期都成功且都拿到新 Token，故无需担心「取一次就烧掉」。
#   · ClientID 必须与签发该 refresh_token 的线一致：IDE 线 ono9krqynydwx5 通过；
#     SOLO 线 en1oxy7wnw8j9n 会 400/10101 "refresh token is not matched to the client"。
#     故按 IDE→SOLO 顺序试，任一成功即止。
#   · 新版 TRAE（2.3.97430，TraeWork+TraeCode 合并端）另有 DeviceProof(ECDSA-P256)
#     的 device-bound 续期路径，本模块不需要：无证明的旧端点仍被接受。
REFRESH_PATH = "/cloudide/api/v3/trae/oauth/ExchangeToken"
CLIENT_IDS = ("ono9krqynydwx5", "en1oxy7wnw8j9n")   # IDE_PC 优先，SOLO_PC 兜底
REFRESH_LEAD = 86400        # 提前 1 天续期（14 天有效期）
_REFRESH_LOCK = threading.Lock()

_UA = "Trae-CN/2.3.87413"


# ───────────────────────── 凭据 ─────────────────────────
def load_accounts():
    """凭据来源（优先级从高到低）：
       1) 环境变量 TRAE_TOKEN（单账号，需配合 TRAE_DEVICE_ID）
       2) 凭据文件 ROOT/trae_accounts.json 或 HERE/trae_accounts.json
          {"一只总柴": {"token": "...", "device_id": "...", "user_id": "...",
                        "region": "CN", "host": "https://api.trae.cn"}}
    """
    accs = {}
    tok = (os.environ.get("TRAE_TOKEN", "") or "").strip()
    if tok:
        accs["Trae"] = {"token": tok,
                        "device_id": (os.environ.get("TRAE_DEVICE_ID", "") or "").strip(),
                        "user_id": (os.environ.get("TRAE_USER_ID", "") or "").strip(),
                        "region": (os.environ.get("TRAE_REGION", "") or "CN").strip(),
                        "host": DEFAULT_HOST}
    for path in _acc_paths("trae_accounts.json"):
        if not os.path.exists(path):
            continue
        try:
            data = dec_cred(json.load(open(path, encoding="utf-8")))
        except Exception:
            continue
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, dict) and v.get("token"):
                    accs[str(k)] = v
        elif isinstance(data, list):
            for i, it in enumerate(data):
                if isinstance(it, dict) and it.get("token"):
                    nm = str(it.get("name") or "Trae%d" % (i + 1))
                    accs[nm] = it
    # 昵称预热（内存，不落盘）：read_account 超时走快照时靠它保住第一行真名
    for _nm, _ent in accs.items():
        if isinstance(_ent, dict) and not _ent.get("nickname"):
            _n = _trae_nick(_ent)
            if _n:
                _ent["nickname"] = _n
    return accs


# ───────────────────────── HTTP ─────────────────────────
def _call(ent, path, body, timeout=25):
    tok = (ent.get("token") or "").strip()
    if not tok:
        raise RuntimeError("未配置 token")
    host = (ent.get("host") or DEFAULT_HOST).rstrip("/")
    h = {
        "Authorization": "Cloud-IDE-JWT " + tok,
        "Content-Type": "application/json",
        "User-Agent": _UA,
        "Accept": "application/json, text/plain, */*",
    }
    did = (ent.get("device_id") or "").strip()
    if did:
        h["x-device-id"] = did
    uid = (ent.get("user_id") or "").strip()
    if uid:
        h["x-user-id"] = uid
        h["X-User-Id"] = uid
    region = (ent.get("region") or "").strip() if isinstance(ent.get("region"), str) else ""
    if region:
        h["X-User-Region"] = region
    req = urllib.request.Request(host + path, data=json.dumps(body).encode("utf-8"),
                                 headers=h, method="POST")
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


def _unwrap(j):
    """兼容扁平响应与 {code,data:{...}}"""
    if isinstance(j, dict) and "checked_in" not in j and isinstance(j.get("data"), dict) \
            and "checked_in" in j["data"]:
        return j["data"]
    return j if isinstance(j, dict) else {}


# ───────────────────── 令牌续期实现 ─────────────────────
def _jwt_exp(tok):
    """解 JWT 的 exp（不验签）；解不出返回 0.0。"""
    try:
        seg = str(tok or "").split(".")[1]
        seg += "=" * (-len(seg) % 4)
        pl = json.loads(base64.urlsafe_b64decode(seg).decode("utf-8", "ignore"))
        return float(pl.get("exp") or 0)
    except Exception:
        return 0.0


def _iso_of_ms(ms):
    """毫秒时间戳 → UTC ISO（与本地导入的 expired_at 同格式）。"""
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(float(ms) / 1000.0))
    except Exception:
        return ""


def _need_renew(ent, lead=REFRESH_LEAD):
    """令牌是否临期（exp 解得出且 < lead 秒）。解不出 exp 时返回 False，
    交给「1001/401 兜底续期」处理，避免对非 JWT 场景盲目刷新。"""
    exp = _jwt_exp(ent.get("token") or "")
    return bool(exp and exp - time.time() < lead)


def _post_json(host, path, body, timeout=25):
    """不带 Cloud-IDE-JWT 的裸 POST（续期端点的 Authorization 必须为空）。"""
    h = {"Content-Type": "application/json",
         "Accept": "application/json, text/plain, */*",
         "User-Agent": _UA, "x-cloudide-token": ""}
    req = urllib.request.Request(host.rstrip("/") + path,
                                 data=json.dumps(body).encode("utf-8"),
                                 headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"_raw": raw[:200]}
    except Exception as e:
        return -1, {"_raw": str(e)[:160]}


def _persist(name, ent):
    """续期结果回写凭据文件（保持原键名与其余字段）。

    必须走 cred_store.save_cred：它负责 SECRET_FIELDS 的 DPAPI 加密与原子写；
    直接 json.dump 会把 token 写成明文、并和其它进程的写入抢文件。
    """
    try:
        import cred_store
    except Exception:
        return False
    fields = {k: v for k, v in dict(ent).items() if k != "name"}
    try:
        cred_store.save_cred("trae", fields, name)
        return True
    except Exception as e:
        print("[Trae 续期] 凭据回写失败：%r" % (e,))
        return False


def try_refresh(name, ent, force=False):
    """用 refresh_token 换新 JWT，成功后就地更新 ent 并落盘。返回 (ok, msg)。

    force=True 时跳过「仍有效就不刷」的前置检查（供 1001/401 兜底重试用）。
    """
    rt = (ent.get("refresh_token") or "").strip()
    if not rt:
        return False, ("缺少 refresh_token，无法自动续期"
                       "（请在 Trae/TRAE 客户端重新登录后点「从本地客户端导入」）")
    if not force and not _need_renew(ent):
        return True, "令牌仍有效，无需续期"
    host = (ent.get("host") or DEFAULT_HOST).rstrip("/")
    last = "未知错误"
    with _REFRESH_LOCK:
        # 双检：等锁期间别的线程可能已经刷过（避免重复打上游）
        exp = _jwt_exp(ent.get("token") or "")
        if exp and exp - time.time() > REFRESH_LEAD and not force:
            return True, "令牌仍有效，无需续期"
        # 等锁后 refresh_token 可能已被前一个线程换掉 → 重新取
        rt = (ent.get("refresh_token") or rt).strip()
        for cid in CLIENT_IDS:
            st, j = _post_json(host, REFRESH_PATH,
                               {"ClientID": cid, "RefreshToken": rt,
                                "ClientSecret": "-", "UserID": ""})
            res = j.get("Result") if isinstance(j, dict) else None
            tok = (res or {}).get("Token") or ""
            if st == 200 and tok:
                # ⚠ 服务端会下发新的 RefreshToken：必须优先用它（客户端同款轮换）
                ent["token"] = tok
                if (res.get("RefreshToken") or "").strip():
                    ent["refresh_token"] = res["RefreshToken"].strip()
                iso = _iso_of_ms(res.get("TokenExpireAt"))
                if iso:
                    ent["expired_at"] = iso
                ok2 = _persist(name, ent)
                exp2 = _jwt_exp(tok)
                tail = (time.strftime("%m-%d %H:%M", time.localtime(exp2)) if exp2 else "?")
                msg = "已自动续期，新令牌有效至 %s" % tail
                if not ok2:
                    msg += "（⚠ 仅内存生效，凭据回写失败，重启后需重新导入）"
                print("[Trae 续期] %s ✅ %s" % (name, msg))
                return True, msg
            err = ((j.get("ResponseMetadata") or {}).get("Error") or {}) if isinstance(j, dict) else {}
            last = str((err.get("Data") or {}).get("__Message.error")
                       or err.get("Message") or j.get("_raw") if isinstance(j, dict) else j)
            last = "HTTP %s %s" % (st, str(last)[:90])
        print("[Trae 续期] %s ❌ %s" % (name, last))
        return False, ("自动续期失败（%s）：refresh_token 可能已随客户端轮换而失效，"
                       "请重新登录客户端后导入" % last)


def _auth_failed(st, d):
    """是否属于「令牌不被接受」。1001 = 两个区域通用的登录态失效码；
    20101 = Trae Global 的同类码（当前只接 CN，留作兼容）。"""
    if st in (401, 403):
        return True
    try:
        return int(d.get("code")) in (1001, 20101)
    except (TypeError, ValueError):
        return False


def _status_authed(name, ent):
    """查签到状态，并把续期做在前面。

    返回 (http_status, raw_json, unwrapped, renew_msg)。renew_msg 非空表示
    本次发生了续期（供上层在提示里带上「已自动续期」）。
    """
    msg = ""
    if _need_renew(ent):
        ok, m = try_refresh(name, ent)
        if ok and "已自动续期" in m:
            msg = m
    st, j = _status(ent)
    d = _unwrap(j)
    if _auth_failed(st, d):
        # exp 未到期也可能被服务端提前判失效（时钟偏差/上游吊销）→ 强制续期再试一次
        ok, m = try_refresh(name, ent, force=True)
        if ok:
            msg = m
            st, j = _status(ent)
            d = _unwrap(j)
        else:
            msg = m
    return st, j, d, msg


def _status(ent):
    return _call(ent, STATUS_PATH, {"req_source": REQ_SOURCE})


def _usage(ent):
    return _call(ent, USAGE_PATH, {"require_usage": True, "req_source": REQ_SOURCE})


# ───────────────────────── 读取 ─────────────────────────
def read_account(name, ent):
    # 续期按钮预填用：Trae 落盘字段是 mobile；键名是 11 位手机号时兑底
    _phone = str(ent.get("phone") or ent.get("mobile")
                 or (name if name.isdigit() and len(name) == 11 else "") or "")
    empty = {"name": name, "ok": False, "error": None, "level": "?",
             "signed_today": False,
             "credits": {"remain": 0, "total": 0, "used": 0},
             "packages": [], "extra": {"phone": _phone, "nickname": _trae_nick(ent)}}
    if not (ent.get("token") or "").strip():
        empty["error"] = "未配置 token（请点「从本地客户端导入」）"
        return empty

    st, j, d, renew_msg = _status_authed(name, ent)
    if st == -1:
        empty["error"] = "签到状态查询异常：%s" % str(j)[:100]
        return empty
    if _auth_failed(st, d):
        # ⚠ 1001 是 HTTP 200 外壳包着的认证失败，绝不能再落到下面「签到不可用」分支
        #   （2026-10-28 实际表现：日志只显示 "当前账号签到不可用：We're sorry..."，
        #    看起来像签到活动下线，实际是令牌过期）
        empty["error"] = ("登录态已失效（%s）%s"
                          % ("HTTP 401" if st in (401, 403) else "code 1001",
                             ("；" + renew_msg) if renew_msg and "失败" in renew_msg
                             else "，请在 Trae/TRAE 客户端重新登录后点「从本地客户端导入」"))
        return empty
    if st != 200 or (d.get("code") not in (0, None) and "checked_in" not in d):
        empty["error"] = "签到状态查询失败（HTTP %s）：%s" % (st, _msg_of(d, j))
        return empty

    signed = bool(d.get("checked_in"))
    # did_checked_in = 「本设备今日已领过」，与 checked_in（本账号已领）是两个语义。
    # Trae 的签到名额是**按设备**发放的（x-device-id 维度）：同机多账号每天只有
    # 一个能领到，其余账号 status 会返回 checked_in=false + did_checked_in=true。
    # 旧实现只看 checked_in → 必然去 claim → 被上游回「当前设备今日已经签到」，
    # 每天在日志里留一条看似失败的记录（2026-10-28 实证：10-26/10-27 均出现）。
    device_signed = bool(d.get("did_checked_in"))
    day_credits = _num(d.get("credits"))
    extra_credits = _num(d.get("extra_credits"))
    enable = d.get("enable", True)

    # 额度
    total = used = remain = 0
    packages = []
    level = "免费版"
    us, uj = _usage(ent)
    if us == 200 and isinstance(uj, dict):
        summ = uj.get("usage_summary") or {}
        total = _num(summ.get("total_amount"))
        used = _num(summ.get("consumed_amount"))
        remain = max(0.0, total - used)
        if uj.get("is_pay_freshman"):
            level = "免费版（新人）"
        if uj.get("is_credits_billing"):
            level += " · 积分计费"
        for p in (uj.get("user_entitlement_pack_list") or []):
            base = p.get("entitlement_base_info") or {}
            quota = base.get("quota") or {}
            limit = _num(quota.get("credits_limit") or quota.get("credits_amount"))
            usage = p.get("usage") or {}
            pk_used = _num(usage.get("credits_amount"))
            if limit <= 0 and pk_used <= 0:
                continue
            packages.append({
                "name": p.get("group_name") or p.get("display_desc") or "权益包",
                "amount": limit,
                "remain": max(0.0, limit - pk_used),
                "used": pk_used,
                "expire": _fmt_ts(p.get("expire_time") or base.get("end_time")),
                "source": "measured",
                "perpetual": False,
            })
        packages.sort(key=lambda p: (p.get("expire") or "9999"))

    exp_at = (ent.get("expired_at") or "").strip()
    exp_days = None
    if exp_at:
        try:
            t = datetime.datetime.fromisoformat(exp_at.replace("Z", "+00:00"))
            exp_days = round((t - datetime.datetime.now(datetime.timezone.utc)).total_seconds() / 86400.0, 1)
        except Exception:
            exp_days = None

    return {
        "name": name, "ok": True, "error": None,
        "level": level,
        "signed_today": signed,
        # 用 round 而非 int 截断，保证 remain + used == total（否则会出现 429+1720≠2150）
        "credits": {"remain": round(remain), "total": round(total), "used": round(used)},
        "packages": packages,
        "extra": {
            "phone": _phone,
            "nickname": _trae_nick(ent),
            "can_sign_in": bool(enable and not signed and not device_signed),
            "device_checked_in": device_signed,
            "today_reward": int(day_credits or extra_credits or 0),
            "user_id": ent.get("user_id"),
            "region": ent.get("region"),
            "token_exp_days": exp_days,
            "pkg_count": len(packages),
            "renewed": renew_msg or None,
        },
    }


def _trae_nick(ent):
    """昵称：客户端 storage.json 里的 screen_name。

    Chromium 默认名「用户68388451332」对用户没有分辨力 → 丢弃（前端回退备注名）。
    """
    sn = str((ent or {}).get("screen_name") or "").strip()
    if sn.startswith("用户") and sn[2:].isdigit():
        return ""
    return sn[:40]


def _msg_of(d, j):
    if isinstance(d, dict):
        for k in ("message", "msg", "hint"):
            if d.get(k):
                return str(d[k])[:120]
    return str(j)[:120]


def _fmt_ts(ts):
    try:
        ts = float(ts)
        if ts <= 0:
            return None
        if ts > 1e12:
            ts /= 1000.0
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    except Exception:
        return None


# ───────────────────────── 任务 ─────────────────────────
def run_task(name, ent, task_key):
    if task_key != "checkin":
        return {"ok": False, "msg": "未知任务"}
    if not (ent.get("token") or "").strip():
        return {"ok": False, "msg": "未配置 token"}

    st, j, d, renew_msg = _status_authed(name, ent)
    if _auth_failed(st, d):
        return {"ok": False,
                "msg": "登录态已失效（%s）：%s"
                       % ("HTTP 401" if st in (401, 403) else "code 1001",
                          renew_msg or "请在 Trae/TRAE 客户端重新登录后重新导入")}
    if st != 200:
        return {"ok": False, "msg": "签到状态查询失败（HTTP %s）：%s" % (st, _msg_of(d, j))}

    if d.get("checked_in"):
        return {"ok": True, "flag": "ALREADY_TODAY",
                "msg": "今日已签到（Trae 积分）" + ("；" + renew_msg if renew_msg else "")}
    if d.get("did_checked_in"):
        # 名额按设备发：本机已由别的账号领走 → 本账号今天必然 claim 失败，
        # 直接如实返回，不要再去打上游领一句「当前设备今日已经签到」。
        return {"ok": True, "flag": "DEVICE_USED",
                "msg": "本设备今日签到名额已被其他账号领取（Trae 每台设备每天只发一次）"}
    if not d.get("enable", True):
        return {"ok": False, "msg": "当前账号签到不可用：%s" % _msg_of(d, j)}

    cs, cj = _call(ent, CLAIM_PATH, {"req_source": REQ_SOURCE})
    cd = _unwrap(cj) if isinstance(cj, dict) else {}
    if _auth_failed(cs, cd) and try_refresh(name, ent, force=True)[0]:
        # 令牌在 status 与 claim 之间失效（罕见）→ 续期后重试一次
        cs, cj = _call(ent, CLAIM_PATH, {"req_source": REQ_SOURCE})
        cd = _unwrap(cj) if isinstance(cj, dict) else {}
    if cs != 200:
        return {"ok": False, "msg": "签到请求失败（HTTP %s）：%s" % (cs, _msg_of(cd, cj))}
    code = cd.get("code", cj.get("code") if isinstance(cj, dict) else None)
    if code not in (0, None):
        return {"ok": False,
                "msg": str(cd.get("message") or cj.get("message") or "签到失败（code=%s）" % code)[:140]}
    gain = int(_num(d.get("credits") or d.get("extra_credits")))
    return {"ok": True, "flag": "SUCCESS",
            "msg": "签到成功，+%s 积分%s" % (gain if gain else "?",
                                          ("；" + renew_msg) if renew_msg else "")}


if __name__ == "__main__":
    accs = load_accounts()
    print("账号:", {k: (v.get("user_id"), v.get("device_id")) for k, v in accs.items()})
    for nm, ent in accs.items():
        r = read_account(nm, ent)
        print("[%s] ok=%s signed=%s %s 剩余=%s/%s 可签=%s err=%s"
              % (nm, r["ok"], r["signed_today"], r["level"],
                 r["credits"]["remain"], r["credits"]["total"],
                 (r["extra"] or {}).get("can_sign_in"), r["error"]))
