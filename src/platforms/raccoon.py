# -*- coding: utf-8 -*-
"""
商汤小浣熊（xiaohuanxiong.com）平台适配器
════════════════════════════════════════════════════════════════════════
凭据：手机号 + 密码（网页登录换取网页会话 JWT），token 失效时用已存密码自动重登。
  也可只存 access_token（手动粘贴），但那样 token 过期后无法自愈。

接口（全部来自上游真实调用，非猜测；参考 RobbsLuo/Coding2API、DaBinBinah/
xiaohuanxiong-bridge、zixiang0520/raccoon-checkin-web 三个开源仓库）：

  登录    POST /api/iam/v1/auth/login/password/phone   phone/password 走 AES-128-CFB
          POST /api/web/auth/v1/iam/confirm            登录后必须确认，否则 /api/web/* 全 400 200901
  续期    POST /api/web/auth/v1/refresh                 {refresh_token}（网页会话可能原样换回）
  用户    GET  /api/web/auth/v1/user_info              trusted_device / phone / nickname
  余额    GET  /api/web/points/v1/balance              available_points + 四个池
  账单    GET  /api/web/points/v2/bills?type=income    逐笔发放（daily_grant 带到期）
  签到    GET  /api/web/office/v3/setting_info         data.daily_point_claim{status,points}
          POST /api/web/points/v2/daily-claim/prepare  → claim_token
          POST /api/web/points/v2/daily-claim          {claim_token, captcha_param}
  模型    GET  /api/web/llm/v2/model_catalog
  聊天    POST /api/web/llm/v2/chat/completions        标准 OpenAI body（stream）

⚠ 签到现状（2026-12 起，重要）：上游把「每日积分」从「当日首次网页登录自动补发」
  改成了**网页端手动领取**，且第 3 步的 captcha_param 来自**阿里云滑块**（SceneId
  1pkmy0x3），纯后端拿不到，自己发 daily-claim 必然 400 1000201 captcha_invalid。
  所以本适配器的签到分三层尽力而为、绝不虚报成功：
    1) 页面启动序列（首页 + 启动 XHR + 心跳 + 埋点）——对「仍自动发放」的灰度账号
       能触发入账，随后账单里查到当日 daily_grant 即判成功；
    2) setting_info.daily_point_claim=claimed → 今日已签；
    3) =claimable 且需要滑块 → 如实返回「需网页端手动领取」并给出领取页链接，
       不计为失败（与官方/社区侧车同口径）。真正自动过滑块需要 Playwright 侧车，
       本机未装，故如实提示。
"""
import os
import json
import time
import base64
import uuid
import hashlib
import threading
import urllib.request
import urllib.error
from urllib.parse import quote

try:
    from ._util import dec_cred, enc_cred, to_float as _num
except ImportError:  # 被当顶层包导入（server.py 方式）→ 平铺导入
    from _util import dec_cred, enc_cred, to_float as _num

try:
    from ._aescfb import encrypt_login_param
except ImportError:
    from _aescfb import encrypt_login_param

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

try:
    from .. import data_dir as _dd
except ImportError:
    try:
        import data_dir as _dd
    except ImportError:
        _dd = None


def _acc_paths(name):
    if _dd is not None:
        return _dd.candidates(name)
    return [os.path.join(ROOT, name), os.path.join(HERE, name)]


LABEL = "商汤小浣熊"
TASKS = [{"key": "checkin", "label": "每日签到"}]

BASE = "https://xiaohuanxiong.com"
EP_LOGIN = "/api/iam/v1/auth/login/password/phone"
EP_CONFIRM = "/api/web/auth/v1/iam/confirm"
EP_REFRESH = "/api/web/auth/v1/refresh"
EP_USER = "/api/web/auth/v1/user_info"
EP_BALANCE = "/api/web/points/v1/balance"
EP_BILLS = "/api/web/points/v2/bills"
EP_SETTING = "/api/web/office/v3/setting_info"
EP_CLAIM_PREPARE = "/api/web/points/v2/daily-claim/prepare"
EP_CLAIM = "/api/web/points/v2/daily-claim"
EP_MODELS = "/api/web/llm/v2/model_catalog"
EP_CHAT = "/api/web/llm/v2/chat/completions"
EP_HOME = "/work/home?lang=zh"
EP_AGREE = "/api/iam/v1/products/work/agreement/check"
EP_ACTIVITY = "/api/web/office/v3/online_activities/current"
EP_HEARTBEAT = "/api/web/auth/v1/devices_current_heartbeat"
EP_BIND = "/api/web/auth/v1/devices_current_bind"
EP_METRICS = "/api/web/b/v1/m"
CLAIM_PAGE = BASE + "/work"

_NATION_CODE = "+86"
_MIN_PWD = 8          # 上游密码下限（实测 6 位回 param password invalid）
_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36")
_LLM_UA = "AsyncOpenAI/Python 2.8.0"
_PAGE_MACHINE_ID = ("simulator-f31d2afc795804bbff66711fdc50fd44228798698e70"
                    "438c70d4ba1501b248b8")
_CST_OFFSET = 8 * 3600

# 登录业务错误码 → 中文（与官方前端 72795 模块同表）
_AUTH_ERRORS = {
    200004: "手机号或密码错误", 200005: "用户不存在", 200006: "用户已存在",
    200009: "账号已被禁用", 200011: "旧密码验证错误", 200012: "登录凭证已过期",
    200013: "手机号或密码错误", 100002: "参数无效（手机号格式）",
    100003: "参数加密异常（服务端解密失败）",
}


# ───────────────────────── 通用工具 ─────────────────────────
def _today_cst(ts=None):
    t = time.time() if ts is None else ts
    return time.strftime("%Y-%m-%d", time.gmtime(t + _CST_OFFSET))


def _ts_epoch(ts):
    """ISO/epoch → epoch 秒（失败 0）。用于把每日积分批次的 expire_at 转成到期时刻。"""
    if ts is None:
        return 0.0
    try:
        if isinstance(ts, (int, float)):
            t = float(ts)
            return t / 1000.0 if t > 1e12 else t
        s = str(ts).replace(" ", "T")
        import datetime as _dt
        d = _dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=_dt.timezone.utc)
        return d.timestamp()
    except Exception:
        return 0.0


def _jwt_claims(token):
    """JWT 中间段 → claims；非 JWT 返回 {}。不验签（验签是上游的事）。"""
    try:
        seg = str(token or "").split(".")
        if len(seg) != 3 or not seg[1]:
            return {}
        text = seg[1].replace("-", "+").replace("_", "/")
        text += "=" * (-len(text) % 4)
        data = json.loads(base64.b64decode(text).decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _jwt_uid(token):
    c = _jwt_claims(token)
    for k in ("sub", "uid", "user_id"):
        v = str(c.get(k) or "").strip()
        if v:
            return v
    return ""


def _jwt_exp(token):
    exp = _jwt_claims(token).get("exp")
    return int(exp) if isinstance(exp, (int, float)) and not isinstance(exp, bool) else 0


def _derive_device_id(uid):
    """由 uid 稳定派生设备 id（≤64 字符；随机值会触发风控/绑定失败）。"""
    seed = "raccoon-device:%s" % (uid or "anonymous")
    digest = hashlib.md5(seed.encode("utf-8")).hexdigest()
    tail = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]
    formatted = "%s-%s-%s-%s-%s" % (tail[:8], tail[8:12], tail[12:16], tail[16:20], tail[20:32])
    return "dev%s-%s" % (digest[:16], formatted)   # dev(3)+16+-(1)+uuid(36)=56 ≤ 64


def _mask_phone(raw):
    d = "".join(ch for ch in str(raw or "") if ch.isdigit())
    if d.startswith("0086"):
        d = d[4:]
    elif d.startswith("86") and len(d) > 11:
        d = d[2:]
    if len(d) < 11:
        return ""
    return "%s****%s" % (d[:3], d[-4:])


def _ent_uid(ent):
    return str(ent.get("user_id") or "").strip() or _jwt_uid(ent.get("token"))


def _normalize_phone(raw):
    t = "".join(ch for ch in str(raw or "") if ch not in " -()（）\t")
    if t.startswith("+86"):
        t = t[3:]
    elif len(t) == 13 and t.startswith("86"):
        t = t[2:]
    return t


# ───────────────────────── 凭据 ─────────────────────────
def load_accounts():
    """凭据来源：ROOT/raccoon_accounts.json 或 HERE 同名文件。
       dict: {"小浣熊·A": {"token": "...", "refresh_token": "...", "phone": "...", "password": "..."}}
       list: [{"name": "小浣熊·A", ...}]
    """
    accs = {}
    for path in _acc_paths("raccoon_accounts.json"):
        if not os.path.exists(path):
            continue
        try:
            data = dec_cred(json.load(open(path, encoding="utf-8")))
        except Exception:
            continue
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, dict) and (v.get("token") or v.get("refresh_token")
                                            or (v.get("phone") and v.get("password"))):
                    accs[str(k)] = v
        elif isinstance(data, list):
            for i, it in enumerate(data):
                if isinstance(it, dict) and (it.get("token") or it.get("refresh_token")
                                             or (it.get("phone") and it.get("password"))):
                    nm = str(it.get("name") or "小浣熊%d" % (i + 1))
                    accs[nm] = it
    return accs


# ───────────────────────── HTTP ─────────────────────────
def _req(method, path, token="", body=None, extra=None, timeout=25,
         office_identity=""):
    """返回 (http_status, parsed_json_or_text)。token 空则不带头（登录用）。"""
    url = path if path.startswith("http") else BASE + path
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": _UA,
        "X-Client-Platform": "web",
        "X-Raccoon-Language": "zh",
    }
    if token:
        headers["Authorization"] = "Bearer " + token
    if office_identity:
        headers["X-Org-Code"] = office_identity
    if extra:
        headers.update(extra)
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
            try:
                return r.status, json.loads(raw) if raw else {}
            except Exception:
                return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw) if raw else {}
        except Exception:
            return e.code, {"raw": raw}
    except Exception as e:
        return -1, {"error": str(e)[:160]}


def _jdata(js):
    """兼容 {code,data:{...}} 与裸对象；返回 dict。"""
    if isinstance(js, dict):
        d = js.get("data")
        return d if isinstance(d, dict) else js
    return {}


def _err_msg(js, fallback):
    if isinstance(js, dict):
        for k in ("message", "msg", "hint", "error"):
            v = js.get(k)
            if isinstance(v, str) and v.strip():
                return v.strip()
    return fallback


# ───────────────────────── 登录 / 续期 ─────────────────────────
def login_password(phone, password):
    """手机号+密码 → (access_token, refresh_token)。抛 RuntimeError（中文）。"""
    phone = _normalize_phone(phone)
    if not phone or not password:
        raise RuntimeError("手机号或密码为空")
    if len(password) < _MIN_PWD:
        raise RuntimeError("密码少于 %d 位，上游不接受（请核对密码）" % _MIN_PWD)
    body = {
        "nation_code": _NATION_CODE,
        "phone": encrypt_login_param(phone),
        "password": encrypt_login_param(password),
    }
    st, js = _req("POST", EP_LOGIN, body=body, extra={
        "Origin": BASE, "Referer": BASE + "/login?lang=zh",
        "Accept-Language": "zh-Hans"})
    if st != 200:
        code = None
        if isinstance(js, dict):
            try:
                code = int(js.get("code"))
            except Exception:
                code = None
        raise RuntimeError(_AUTH_ERRORS.get(code, _err_msg(js, "登录失败（HTTP %s）" % st)))
    d = _jdata(js)
    access = str(d.get("access_token") or d.get("accessToken") or "").strip()
    refresh = str(d.get("refresh_token") or d.get("refreshToken") or "").strip()
    if not access:
        raise RuntimeError("登录响应缺少 access_token")
    # IAM 确认：不做的话 token 打 /api/web/* 全 400 200901
    try:
        _req("POST", EP_CONFIRM, token=access,
             body={"registration_attribution": {"registration_source": "web"}},
             extra={"Origin": BASE, "Referer": BASE + "/"})
    except Exception:
        pass
    return access, refresh


def refresh_token(ent, name=""):
    """用 refresh_token 换新 access；成功就地更新 ent（并落盘）。失败返回 False。"""
    rt = str(ent.get("refresh_token") or "").strip()
    if not rt:
        return False
    st, js = _req("POST", EP_REFRESH, body={"refresh_token": rt})
    if st != 200:
        return False
    d = _jdata(js)
    access = str(d.get("access_token") or "").strip()
    if not access:
        return False
    ent["token"] = access
    new_rt = str(d.get("refresh_token") or "").strip()
    if new_rt:
        ent["refresh_token"] = new_rt
    if name:
        try:
            _save_into_store(name, ent)
        except Exception:
            pass
    return True


def relogin(ent, name=""):
    """用已存手机号+密码重登；成功更新 ent（并落盘）。失败返回 False。"""
    phone = str(ent.get("phone") or "").strip()
    password = str(ent.get("password") or "").strip()
    if not (phone and password):
        return False
    try:
        access, refresh = login_password(phone, password)
    except Exception:
        return False
    ent["token"] = access
    if refresh:
        ent["refresh_token"] = refresh
    uid = _jwt_uid(access)
    if uid:
        ent["user_id"] = uid
    if name:
        try:
            _save_into_store(name, ent)
        except Exception:
            pass
    return True


def _save_into_store(name, ent):
    """把（可能已续期/重登的）凭据写回 raccoon_accounts.json（保持其它账号不变）。"""
    for path in _acc_paths("raccoon_accounts.json"):
        if not os.path.exists(path):
            continue
        with _file_lock(path):
            try:
                data = dec_cred(json.load(open(path, encoding="utf-8")))
            except Exception:
                data = {}
            if not isinstance(data, dict):
                data = {}
            data[name] = dict(ent)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(enc_cred(data), f, ensure_ascii=False, indent=2)
            os.replace(tmp, path)
            return True
    return False


import threading as _threading
_LOCKS = {}
_LOCKS_GUARD = _threading.Lock()


def _file_lock(path):
    with _LOCKS_GUARD:
        lk = _LOCKS.get(path)
        if lk is None:
            lk = _threading.RLock()
            _LOCKS[path] = lk
    return lk


def ensure_token(ent, name="", validate=True):
    """保证 access 可用：先试探 user_info（401 才算失效），再 refresh，再退到密码重登。
    返回 (ok, err)。"""
    token = str(ent.get("token") or "").strip()
    if token and validate:
        st, _js = _req("GET", EP_USER, token=token)
        if st == 200:
            return True, None
        if st not in (401, 403):
            # 非鉴权类异常（网络抖动/限额），不轻易判失效：有 token 就当可用继续
            return True, None
    # 需要续期
    if refresh_token(ent, name=name):
        st, _ = _req("GET", EP_USER, token=ent.get("token") or "")
        if st == 200:
            return True, None
    if relogin(ent, name=name):
        st, _ = _req("GET", EP_USER, token=ent.get("token") or "")
        if st == 200:
            return True, None
    if ent.get("token"):
        return True, None      # 有 token 但不验证通过：交由后续接口如实报错
    return False, "登录态失效，且无手机号/密码可自动重登"


# ───────────────────────── 余额 / 账单 / 设置 ─────────────────────────
def _balance(ent):
    st, js = _req("GET", EP_BALANCE, token=ent.get("token") or "")
    if st != 200:
        return None, "余额查询失败（HTTP %s）：%s" % (st, _err_msg(js, "")[:80])
    return _jdata(js), None


def _income_bills(ent, limit=50):
    """type=income 的流水（只含发放类：daily_grant / reward_grant）。"""
    st, js = _req("GET", "%s?type=income&paging.limit=%d" % (EP_BILLS, limit),
                  token=ent.get("token") or "")
    if st != 200:
        return []
    d = _jdata(js)
    items = d.get("items") if isinstance(d.get("items"), list) else d.get("bills")
    return items if isinstance(items, list) else []


def _income_bills_all(ent, max_pages=10, limit=200):
    """把 income 流水翻页拉全（用于「历史累计获得」分母，2026-12-21）。

    旧 `_income_bills` 只取一页（默认 50 条），发放笔数多时会把分母截断、
    百分比虚高。这里按 next_cursor 翻页直到 has_more=False（最多 max_pages 页，
    防止异常分页拖死状态读取）。任一步失败返回已拿到的部分。"""
    out, cursor = [], ""
    for _ in range(max_pages):
        url = "%s?type=income&paging.limit=%d" % (EP_BILLS, limit)
        if cursor:
            url += "&paging.cursor=%s" % quote(str(cursor), safe="")
        try:
            st, js = _req("GET", url, token=ent.get("token") or "")
        except Exception:
            break
        if st != 200:
            break
        d = _jdata(js)
        items = d.get("items") if isinstance(d.get("items"), list) else d.get("bills")
        if isinstance(items, list):
            out.extend(items)
        if not d.get("has_more"):
            break
        cursor = d.get("next_cursor") or ""
        if not cursor:
            break
    return out


def _setting(ent):
    """setting_info（带桌面端头，触发当日发放并读 daily_point_claim）。"""
    st, js = _req("GET", EP_SETTING, token=ent.get("token") or "",
                  extra={"X-Client-Name": "raccoon-work",
                         "X-Client-Platform": "desktop-linux",
                         "X-Client-Version": "v1.1.5",
                         "X-Raccoon-Language": "zh"})
    if st != 200:
        return None, "设置信息查询失败（HTTP %s）" % st
    return _jdata(js), None


def _daily_claim_state(setting):
    c = (setting or {}).get("daily_point_claim")
    if not isinstance(c, dict):
        return None, None
    st = str(c.get("status") or c.get("state") or "").strip().lower()
    pts = c.get("points")
    return st or None, pts


def _today_grant_points(items, today=None):
    """流水里今日 positive daily_grant 的点数之和（权威『签到成功』判据）。"""
    today = today or _today_cst()
    total = 0.0
    for it in items or []:
        if not isinstance(it, dict):
            continue
        biz = str(it.get("biz_type") or "")
        try:
            pts = float(it.get("points") or 0)
        except (TypeError, ValueError):
            pts = 0.0
        if biz != "daily_grant" or pts <= 0:
            continue
        ts = it.get("grant_at") or it.get("created_at")
        day = _parse_ts_day(ts)
        if day == today:
            total += pts
    return total


def _parse_ts_day(ts):
    if ts is None:
        return ""
    try:
        if isinstance(ts, (int, float)):
            t = ts / 1000.0 if ts > 1e12 else float(ts)
            return _today_cst(t)
        s = str(ts).replace(" ", "T")
        import datetime as _dt
        d = _dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=_dt.timezone.utc)
        return _today_cst(d.timestamp())
    except Exception:
        return str(ts)[:10]


def _fmt_expire(ts):
    try:
        if isinstance(ts, (int, float)):
            t = ts / 1000.0 if ts > 1e12 else float(ts)
        else:
            s = str(ts).replace(" ", "T")
            import datetime as _dt
            d = _dt.datetime.fromisoformat(s.replace("Z", "+00:00"))
            if d.tzinfo is None:
                d = d.replace(tzinfo=_dt.timezone.utc)
            t = d.timestamp()
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
    except Exception:
        return None


def _packages(balance, items):
    """余额四个池 → 明细包；并能从流水里算出「最早到期时刻」，供 DS 池排序用。

    2026-12-21（用户策略「先免费、先到期先用」）：实测小浣熊的每日积分是**有效期 7 天**
    的批次（daily_grant.expire_at = 发放日 +7 天，subtitle 也写「有效期 7 天」），
    奖励积分「有效期 1 年」，并非「当日过期」。这类**未过期就结转、临期先花**的额度
    不算「每日免费」（故不加每日条），但其到期时刻要参与 DS 池「先到期先用」排序。

    这里给「每日积分 / 奖励积分」两个池补上 expire（取对应流水里**未过期批次的
    最早 expire_at**）；无法从流水定位时保持 None（排序时按无到期垫底）。"""
    pkgs = []
    daily_exp = _pool_expire(items, "daily_grant")
    reward_exp = _pool_expire(items, "reward_grant")
    pools = (("每日积分", "daily_points", daily_exp, True),
             ("奖励积分", "reward_points", reward_exp, True),
             ("月度积分", "monthly_points", None, True),
             ("充值积分", "topup_points", None, not bool(balance.get("topup_frozen"))))
    for name, key, exp, usable in pools:
        v = balance.get(key)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0:
            pkgs.append({"name": name, "amount": float(v), "remain": float(v),
                         "used": 0.0, "expire": exp, "source": "measured",
                         "kind": "池", "perpetual": False, "usable": bool(usable),
                         "daily": (name == "每日积分")})
    return pkgs


def _pool_expire(items, biz_type):
    """某类流水（daily_grant / reward_grant）里**未过期批次的最早 expire_at**（ISO 或 None）。"""
    now = time.time()
    best, best_iso = 0.0, None
    for it in items or []:
        if not isinstance(it, dict) or str(it.get("biz_type") or "") != biz_type:
            continue
        try:
            pts = float(it.get("points") or 0)
        except (TypeError, ValueError):
            pts = 0.0
        if pts <= 0:
            continue
        iso = it.get("expire_at")
        ep = _ts_epoch(iso)
        if ep and ep > now and (best == 0.0 or ep < best):
            best, best_iso = ep, iso
    return best_iso


def read_account(name, ent):
    phone = str(ent.get("phone") or "").strip()
    empty = {"name": name, "ok": False, "error": None, "level": "小浣熊",
             "signed_today": False,
             "credits": {"remain": 0, "total": 0, "used": 0},
             "packages": [], "extra": {"phone": _mask_phone(phone)}}
    ok, err = ensure_token(ent, name=name)
    if not ok and not ent.get("token"):
        empty["error"] = err or "未配置凭据（请用手机号+密码登录，或粘贴 token）"
        return empty

    bd, berr = _balance(ent)
    if bd is None:
        low = str(berr)
        if "401" in low or "403" in low:
            empty["error"] = "登录态已失效，请重新用手机号+密码登录"
        else:
            empty["error"] = berr
        return empty

    avail = _num(bd.get("available_points"))
    if avail == 0:
        # 有的账号只返回 enterprise_topup_points；合并显示
        avail = _num(bd.get("enterprise_topup_points"))
    items = _income_bills(ent)

    # ── 分母口径：历史累计获得（不是「当前剩余」）2026-12-21 修正 ──
    # 旧实现 `total = avail` → 百分比恒为 100%（分子分母相等），用户实测发现
    # 「额度始终是 100%，弄不干净」。按约定口径：百分比 = 现在拥有 / 历史累计获得。
    # 数据源用 income 流水逐笔发放求和（daily_grant + reward_grant，实测该号
    # 300+300+3000=3600 而余额 3208 → 真实占比 89%，旧口径却报 100%）。
    # 流水拉不到/为空时才回退到「余额」，并置 total_src 标明口径，前端据此提示。
    granted = 0.0
    for _b in _income_bills_all(ent):
        try:
            granted += float(_b.get("points") or 0)
        except (TypeError, ValueError):
            continue
    if granted > 0:
        total, total_src = max(granted, avail), "ledger"   # 发放流水累加（权威）
    else:
        total, total_src = avail, "fallback"               # 无流水 → 只能当分母=余额
    setting, serr = _setting(ent)
    claim_state, claim_pts = _daily_claim_state(setting)
    today_grant = _today_grant_points(items)
    signed = (claim_state == "claimed") or (today_grant > 0)

    # 身份（user_info 拿昵称/脱敏手机号；失败不影响余额）
    nickname = str(ent.get("nickname") or "").strip()
    disp_phone = _mask_phone(phone)
    try:
        st, ujs = _req("GET", EP_USER, token=ent.get("token") or "")
        if st == 200:
            ud = _jdata(ujs)
            nickname = nickname or str(ud.get("nickname") or ud.get("name") or "").strip()
            disp_phone = disp_phone or _mask_phone(ud.get("phone"))
    except Exception:
        pass

    packages = _packages(bd, items)
    can_sign = (claim_state == "claimable") and not signed

    return {
        "name": name, "ok": True, "error": None,
        "level": "小浣熊（SenseNova）",
        "signed_today": signed,
        "credits": {"remain": round(avail), "total": round(total),
                    "used": round(max(0, total - avail)),
                    "granted": round(granted),          # 历史累计发放（分母来源）
                    "total_src": total_src},            # ledger=流水累加 / fallback=退化
        "packages": packages,
        "extra": {
            "phone": disp_phone,
            "nickname": nickname,
            "can_sign_in": can_sign,
            "claim_status": claim_state or "",
            "today_reward": today_grant or None,
            "daily_points": _num(bd.get("daily_points")),
            "monthly_points": _num(bd.get("monthly_points")),
            "reward_points": _num(bd.get("reward_points")),
            "total_src": total_src,
            "granted": round(granted),
            "setting_error": serr or None,
        },
    }


# ───────────────────────── 签到 ─────────────────────────
def _page_boot(ent, do_bind=False):
    """模拟浏览器打开 /work/home 的启动序列（灰度账号在此入账）。尽力而为，不抛错。"""
    token = str(ent.get("token") or "")
    uid = _ent_uid(ent)
    device_id = _derive_device_id(uid)
    headers = {
        "Authorization": "Bearer " + token,
        "Cookie": "xhx_token=" + token,
        "Accept-Language": "zh-CN,zh;q=0.9",
        "X-Client-Platform": "web",
        "X-Client-Version": "156.0.0.0",
        "X-Client-Device-ID": device_id,
        "X-Raccoon-Language": "zh",
        "Origin": BASE,
        "Referer": BASE + "/work/home?lang=zh",
    }
    try:
        _req("GET", EP_HOME, token=token, extra=dict(headers, Accept="text/html"))
    except Exception:
        pass
    for p in (EP_AGREE, EP_SETTING, EP_ACTIVITY):
        try:
            _req("GET", p, token=token, extra=headers)
        except Exception:
            pass
    try:
        _req("POST", EP_METRICS, token=token, extra=dict(headers, **{"Content-Type": "application/json"}),
             body={"common_header": {"client_agent": _UA, "machine_id": _PAGE_MACHINE_ID},
                   "metrics": [{"metric_type": "event", "event": {
                       "event_name": "activity",
                       "event_params": {"id": "1", "name": "activity",
                                        "prompt": str(int(time.time() * 1000))}}}]})
    except Exception:
        pass
    # 心跳（幂等只读，仅刷新 last_seen；不指望它签出积分）
    try:
        _req("POST", EP_HEARTBEAT, token=token, extra={
            "x-client-device-id": device_id, "x-client-platform": "web",
            "x-client-version": "156.0.0.0", "x-raccoon-language": "zh",
            "Content-Type": "application/json", "Accept": "application/json"})
    except Exception:
        pass


def run_task(name, ent, task_key):
    if task_key != "checkin":
        return {"ok": False, "msg": "未知任务"}
    ok, err = ensure_token(ent, name=name)
    if not ok and not ent.get("token"):
        return {"ok": False, "msg": err or "登录态失效"}

    # ① 先看今日是否已入账
    items = _income_bills(ent)
    grant = _today_grant_points(items)
    if grant > 0:
        return {"ok": True, "msg": "今日已签到，+%g 积分（账单已入账）" % grant,
                "flag": "ALREADY_TODAY", "gain": grant}

    # ② 页面启动序列（尽力触发灰度账号入账）
    _page_boot(ent)
    items = _income_bills(ent)
    grant = _today_grant_points(items)
    if grant > 0:
        return {"ok": True, "msg": "签到成功，+%g 积分" % grant,
                "flag": "SUCCESS", "gain": grant}

    # ③ 读每日领取状态
    setting, serr = _setting(ent)
    claim_state, claim_pts = _daily_claim_state(setting)
    if claim_state == "claimed":
        return {"ok": True, "msg": "今日已签到（每日积分已领取）", "flag": "ALREADY_TODAY"}
    if claim_state != "claimable":
        # 无 daily_point_claim（未灰度老号）或窗口未开放
        return {"ok": False,
                "msg": "未查到今日积分入账（需当天登录网页端；点「打开领取页」手动领取：%s）" % CLAIM_PAGE}

    # ④ claimable：尝试 prepare + claim；纯后端必撞阿里云滑块 1000201
    st, pjs = _req("POST", EP_CLAIM_PREPARE, token=ent.get("token") or "", body={})
    claim_token = ""
    if st == 200:
        claim_token = str(_jdata(pjs).get("claim_token") or "").strip()
    if claim_token:
        st2, cjs = _req("POST", EP_CLAIM, token=ent.get("token") or "",
                        body={"claim_token": claim_token, "captcha_param": "x"})
        code = None
        if isinstance(cjs, dict):
            try:
                code = int(cjs.get("code"))
            except Exception:
                code = None
        if st2 == 200 and code in (0, None):
            items = _income_bills(ent)
            g = _today_grant_points(items) or _num(_jdata(cjs).get("granted_points"))
            return {"ok": True, "msg": "签到成功，+%g 积分" % g,
                    "flag": "SUCCESS", "gain": g}
        if code == 1000204:
            return {"ok": True, "msg": "今日已签到（每日积分已领取）", "flag": "ALREADY_TODAY"}
    # 滑块拦截 / 领取繁忙 → 如实提示手动领取（不算失败）
    return {"ok": True,
            "msg": "今日可领积分，但领取需在网页端过阿里云验证：请打开 %s 「资源用量 › 积分明细 › 每日积分领取」完成验证（纯后端无法过滑块）" % CLAIM_PAGE,
            "flag": "MANUAL_REQUIRED"}


def _browser_claim_tokens(ent, name=""):
    """取「一键签到」注入浏览器用的 cookie：先确保 token 有效（refresh/密码重登），
    返回 {"xhx_token": tok} 或 None（无可用登录态）。2026-12-22 从 webapi 的
    _r_api_raccoon_open_claim 迁入适配器，统一走 tasks 的浏览器签到通道。"""
    try:
        ensure_token(ent, name=name)
    except Exception:
        pass
    tok = str(ent.get("token") or "").strip()
    return {"xhx_token": tok} if tok else None


def _already_signed_today(ent):
    """今日是否已签到（只读、不落盘）。

    与 read_account 同一判据：daily_point_claim.status == "claimed"（以
    business_date_timestamp 的 CST 日期 == 今天为准，跨天不会误判）
    或今日流水里有 positive daily_grant。
    setting 调用本身无副作用，不会触发领取。
    返回 (bool, reason)；reason 仅用于日志/调试。
    """
    setting, _serr = _setting(ent)
    claim_state, _pts = _daily_claim_state(setting)
    c = (setting or {}).get("daily_point_claim") if isinstance(setting, dict) else None
    bdt = c.get("business_date_timestamp") if isinstance(c, dict) else None
    day_ok = True
    if bdt:
        try:
            day_ok = (_parse_ts_day(bdt) == _today_cst())
        except Exception:
            day_ok = True
    if claim_state == "claimed" and day_ok:
        return True, "daily_point_claim=claimed"
    try:
        if _today_grant_points(_income_bills(ent)) > 0:
            return True, "today daily_grant > 0"
    except Exception:
        pass
    return False, "not signed today (state=%s)" % (claim_state or "?")


def browser_claim(name, ent, progress=None):
    """「一键签到」= 拉起浏览器自动过阿里云滑块（统一入口；只有这一条签到路径）。

    返回 (ok, msg)；与 run_task 的契约一致。滑块/依赖/登录态问题全部返回
    结构化 (False, 原因)，由任务层如实上报。

    2026-12-22：今日已签到 → 直接返回（不拉起浏览器窗口）；只有未签到才弹页面。
    """
    tokens = _browser_claim_tokens(ent, name=name)
    if not tokens:
        return False, "该账号无可用登录态，请先重新登录后再试"
    try:
        signed, _why = _already_signed_today(ent)
    except Exception:
        signed = False   # 探测失败不挡路：照常拉起浏览器（宁可多弹一次）
    if signed:
        return True, "今日已签到，无需重复签到（未弹出浏览器窗口）"
    try:
        import browser_login as blmod
    except Exception as e:
        return False, "浏览器签到模块不可用：%s" % str(e)[:120]
    ok, msg, _url = blmod.claim_via_browser("raccoon", tokens, progress=progress)
    return bool(ok), msg


# ───────────────────────── 模型目录 / 聊天 ─────────────────────────
#: 目录拉取失败时的静态兜底（来自上游 model_catalog 实测结构；sn- 系= SenseNova）
_FALLBACK_MODELS = ["sn-sensenova-6-8-flash", "sn-sensenova-6-8-flash-lite",
                    "sn-deepseek-v4-1-flash-1214", "sn-deepseek-v4-1-flash-1017",
                    "sn-glm-5-3", "sn-kimi-k3", "raccoon-chat-ml-5-5"]


def _deepseek_candidates(models):
    """从模型 id 列表里挑出 DeepSeek V4.1 Flash 家族的行名。
    小浣熊目录里该档位常带「快照日期」后缀（`-1017` / `-1214`，随版本发布换），
    也可能存在无后缀基名。优先无后缀，其次快照日期倒序（越新越靠前）。返回有序去重列表。"""
    base, dated = [], []
    seen = set()
    for m in models or []:
        if not isinstance(m, str) or m in seen:
            continue
        low = m.lower()
        if "deepseek" not in low or "flash" not in low:
            continue
        if low.startswith("sn-"):
            low = low[3:]
        # 统一连字符/点号后判断是否为 deepseek v4.1 flash 家族
        norm = low.replace(".", "-")
        if norm.startswith("deepseek-v4-1-flash") or norm.startswith("deepseek-v4-flash"):
            seen.add(m)
            segs = norm.split("-")
            if segs and segs[-1].isdigit():   # 尾段是快照日期 → dated
                dated.append((segs[-1], m))
            else:
                base.append(m)
    dated.sort(key=lambda x: x[0], reverse=True)
    return base + [m for _, m in dated]


def resolve_deepseek_model(ent=None, fallback="sn-deepseek-v4-1-flash-1214"):
    """运行时解析小浣熊目录里**当前真实存在**的 DeepSeek V4.1 Flash 行名。

    上游对未知模型「静默回落默认模型」——硬编码一个已被快照日期替换掉的名字，
    不会报错，只会悄悄换模型，属隐性错误。故：
      · 目录拉取成功：只认真实存在的那一档（返回其 id）；目录里没有 DeepSeek 档 → 返回 ""
        （调用方据此跳过该号，不把不存在的名字塞进通道）；
      · 目录拉取失败（网络/无 token）：返回 fallback 保守兜底（用户要求纳入该档）。"""
    models, ok = _fetch_catalog(ent)
    cands = _deepseek_candidates([m["id"] for m in models])
    if cands:
        return cands[0]
    return "" if ok else fallback


# 2026-12-21：model_catalog 无缓存 → 每次反代面板加载 / 每次 ds-flash 请求
# （resolve_deepseek_model、_thinking_levels）都要打一次上游 RTT，叠加灵犀后达秒级。
# 加按 token 区分的 TTL 缓存（成功 300s；失败 30s 短缓存避免抖动时反复打）。
_CAT_TTL = 1800
_CAT_FAIL_TTL = 30
_cat_cache = {}                  # token -> (ts, categories_list_or_None)
_cat_refreshing = set()
_cat_lock = threading.Lock()


def _cat_store(token, cats):
    with _cat_lock:
        _cat_cache[token] = (time.time(), cats)
        _cat_refreshing.discard(token)


def _catalog_categories(ent):
    """带 TTL 缓存的原始 model_catalog.categories（失败返回 None）。
    2026-12-21：stale-while-revalidate —— 缓存过期时**先返回旧目录并在后台刷新**，
    避免每 30 分钟首次打开反代面板 / 首次 ds-flash 请求都要同步等上游 ~8s。"""
    token = str((ent or {}).get("token") or "")
    if not token:
        return None
    now = time.time()
    kick = False
    with _cat_lock:
        c = _cat_cache.get(token)
        if c is not None:
            ttl = _CAT_TTL if c[1] is not None else _CAT_FAIL_TTL
            if now - c[0] < ttl:
                return c[1]
            if c[1] is not None:
                if token not in _cat_refreshing:
                    _cat_refreshing.add(token)
                    kick = True
                stale = c[1]
                if not kick:
                    return stale
                threading.Thread(target=_cat_refresh, args=(token,), daemon=True).start()
                return stale
    st, js = _req("GET", EP_MODELS, token=token)
    cats = None
    if st == 200:
        d = _jdata(js)
        cats = d.get("categories") if isinstance(d.get("categories"), list) else []
    _cat_store(token, cats)
    return cats


def _cat_refresh(token):
    try:
        st, js = _req("GET", EP_MODELS, token=token)
        if st == 200:
            d = _jdata(js)
            cats = d.get("categories") if isinstance(d.get("categories"), list) else []
            _cat_store(token, cats)
        else:
            _cat_store(token, None)
    except Exception:
        _cat_store(token, None)


def _fetch_catalog(ent):
    """拉上游 model_catalog。返回 (models_list, ok)。ok=True 表示这次是**真实目录**
    （可能为空列表），ok=False 表示无 token 或拉取失败——用于区分「目录里确实没有某档」
    与「目录暂时拿不到」，避免把不存在的模型名硬塞进通道（上游会静默回落默认模型）。"""
    token = str((ent or {}).get("token") or "")
    if not token:
        return [], False
    cats = _catalog_categories(ent)
    if cats is None:
        return [], False
    out, seen = [], set()
    for cat in cats:
        for entry in (cat.get("models") if isinstance(cat, dict) else []) or []:
            if not isinstance(entry, dict):
                continue
            mid = str(entry.get("name") or entry.get("model_name") or "").strip()
            if not mid or mid in seen:
                continue
            seen.add(mid)
            rate = entry.get("billing_effective_multiplier")
            out.append({"id": mid,
                        "name": str(entry.get("display_name") or entry.get("description") or mid)[:64],
                        "free": (rate == 0)})
    return out, True


def list_models(ent=None):
    """GET model_catalog → [{id,name,free}]；失败回落静态清单。"""
    out, ok = _fetch_catalog(ent)
    if ok and out:
        return out
    return [{"id": m, "name": m, "free": "flash" in m} for m in _FALLBACK_MODELS]


def _thinking_levels(ent, model):
    """取该模型支持的思考档位（用于把 reasoning_effort 映射为 raccoon_thinking_level）。"""
    cats = _catalog_categories(ent)
    if cats is None:
        return None
    for cat in cats:
        for entry in (cat.get("models") if isinstance(cat, dict) else []) or []:
            if not isinstance(entry, dict):
                continue
            if str(entry.get("name") or "").strip() != model:
                continue
            th = (entry.get("params") or {}).get("raccoon_thinking")
            if isinstance(th, dict) and th.get("supported"):
                return th
    return None


def _apply_thinking(body, levels):
    if not levels:
        return
    lv = (levels.get("display_levels") or [])
    vals = [str((x or {}).get("value") or "") for x in lv if isinstance(x, dict)]
    effort = str(body.get("reasoning_effort") or "").strip().lower()
    mp = {"minimal": "level_1", "low": "level_2", "medium": "level_3",
          "high": "level_4", "max": "level_5", "xhigh": "level_5"}
    target = mp.get(effort)
    if effort in ("off", "none"):
        body.pop("raccoon_thinking_level", None)
    elif target and (not vals or target in vals):
        body["raccoon_thinking_level"] = target
    if "reasoning_effort" in body:
        body.pop("reasoning_effort", None)


def _session_of(body):
    """会话亲和：从首条 user 文本派生稳定 session id（上游据此判上下文）。"""
    msgs = body.get("messages") if isinstance(body.get("messages"), list) else []
    first = ""
    for m in msgs:
        if isinstance(m, dict) and m.get("role") == "user":
            c = m.get("content")
            if isinstance(c, str):
                first = c
            elif isinstance(c, list):
                first = "".join(p.get("text", "") for p in c if isinstance(p, dict))
            break
    seed = "raccoon-session|%s" % (first[:200] if first else uuid.uuid4().hex)
    h = hashlib.sha256(seed.encode("utf-8")).hexdigest()
    return "rcn-%s" % h[:32]


def chat_stream(ent, openai_body, name=""):
    """调小浣熊推理网关，返回 SSE 行迭代器（标准 OpenAI chat.completion.chunk）。
    生成器内部恒以流式打开；非流式聚合由 openai_proxy 统一处理。"""
    ok, err = ensure_token(ent, name=name)
    token = str(ent.get("token") or "").strip()
    if not token:
        raise RuntimeError("小浣熊未配置 token（请先用手机号+密码登录）")

    body = dict(openai_body)
    model = str(body.get("model") or "").strip() or "raccoon-chat-ml-5-5"
    # 哨兵 @deepseek（来自 ds-flash 统一池或显式 RX-ds4.1flash 别名）：按该号目录
    # 解析成真实 DeepSeek 行名（带快照日期后缀）。解析不到就退回默认对话模型，
    # 绝不把不存在的名字硬发上去（上游会静默回落，等于悄悄换了模型）。
    strict = False      # 仅在「显式指定具体上游模型」时校验回显；默认/合成名不校验
    if model == "@deepseek":
        model = resolve_deepseek_model(ent) or "raccoon-chat-ml-5-5"
    elif model and model not in ("raccoon-chat-ml-5-5", "auto", "default"):
        strict = True
    body["model"] = model
    body["stream"] = True
    body.pop("stream_options", None)
    try:
        _apply_thinking(body, _thinking_levels(ent, model))
    except Exception:
        body.pop("reasoning_effort", None)

    uid = _ent_uid(ent)
    device_id = _derive_device_id(uid)
    session = _session_of(body)
    users = [m for m in (body.get("messages") or []) if isinstance(m, dict) and m.get("role") == "user"]
    headers = {
        "Authorization": "Bearer " + token,
        "Content-Type": "application/json",
        "Accept": "*/*",
        "User-Agent": _LLM_UA,
        "Accept-Language": "zh-CN,zh;q=0.9",
        "x-client-device-id": device_id,
        "x-client-platform": "web",
        "x-client-version": "156.0.0.0",
        "x-raccoon-language": "zh",
        "Origin": BASE,
        "Referer": BASE + "/work/home?lang=zh",
        "X-RACCOON-Call-Kind": "session_turn",
        "X-RACCOON-Session-ID": session,
        "X-RACCOON-Turn-ID": "%s-turn-%d" % (session, len(users) or 1),
    }
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(BASE + EP_CHAT, data=data, headers=headers, method="POST")
    # ⚠ 2026-12-21 修复：urllib.request.urlopen 的 timeout 只接受**数值**，传 (connect, read)
    #   元组会抛 TypeError「'tuple' object cannot be interpreted as an integer」——导致小浣熊通道
    #   每次请求必挂（日志里每 60s 一条「tuple object cannot be interpreted as an integer」，
    #   该通道从未真正出过内容）。改为单一读超时 600s（流式对话可能很长）。
    try:
        resp = urllib.request.urlopen(req, timeout=600)
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        st = e.code
        if st == 401 and relogin(ent, name=name):
            headers["Authorization"] = "Bearer " + ent.get("token", "")
            req = urllib.request.Request(BASE + EP_CHAT, data=data, headers=headers, method="POST")
            try:
                resp = urllib.request.urlopen(req, timeout=600)
            except urllib.error.HTTPError as e2:
                raise RuntimeError("小浣熊 HTTP %s：%s" % (e2.code, e2.read().decode("utf-8", "replace")[:200]))
        elif st == 429 or "200109" in raw:
            raise RuntimeError("小浣熊临时限制该账号（200109），约 3 小时后恢复：%s" % raw[:160])
        else:
            raise RuntimeError("小浣熊 HTTP %s：%s" % (st, raw[:200]))
    except Exception as e:
        raise RuntimeError("小浣熊连接失败：%s" % str(e)[:160])

    yield from _iter_sse(resp, model, strict=strict)


def _iter_sse(resp, model, strict=False):
    import codecs
    dec = codecs.getincrementaldecoder("utf-8")("replace")
    buf = ""
    meaningful = False
    checked = False     # 是否已做过首帧回显校验
    try:
        while True:
            chunk = resp.read(4096)
            if not chunk:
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
                if payload == "[DONE]":
                    if not meaningful:
                        raise RuntimeError("小浣熊没有返回模型内容")
                    yield "data: [DONE]"
                    return
                try:
                    j = json.loads(payload)
                except Exception:
                    continue
                if isinstance(j, dict) and isinstance(j.get("error"), dict):
                    raise RuntimeError("小浣熊返回错误：%s"
                                       % str(j["error"].get("message") or j["error"])[:200])
                if isinstance(j, dict):
                    # 首帧回显校验（必须在 yield 任何内容之前）：上游对未知模型
                    # 「静默回落默认模型」且不报错，回显会与请求名不同。strict 模式下
                    # 立即抛错，让上层（统一池）在首帧前换通道，绝不把错误模型内容
                    # 吐给客户端、也不白花积分。strict=False（默认/合成名）不校验。
                    up = j.get("model")
                    if strict and not checked and isinstance(up, str) and up.strip():
                        checked = True
                        if up.strip() != model:
                            raise RuntimeError(
                                "小浣熊未支持模型 %s（上游静默回落到 %s），请改用目录内的模型名"
                                % (model, up.strip()))
                    if "model" in j:
                        j["model"] = model
                    if isinstance(j.get("choices"), list) or j.get("usage"):
                        meaningful = True
                yield "data: %s" % json.dumps(j, ensure_ascii=False)
        if buf.strip().startswith("data:"):
            p = buf.strip()[5:].strip()
            if p and p != "[DONE]":
                try:
                    j = json.loads(p)
                    if isinstance(j, dict) and "model" in j:
                        j["model"] = model
                    yield "data: %s" % json.dumps(j, ensure_ascii=False)
                except Exception:
                    pass
        if not meaningful:
            raise RuntimeError("小浣熊没有返回模型内容")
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
        print("[%s] ok=%s signed=%s 余额=%s err=%s"
              % (nm, r["ok"], r["signed_today"], r["credits"]["remain"], r["error"]))
    print("模型:", [m["id"] for m in list_models()])
