# -*- coding: utf-8 -*-
"""
百度搭子 DuMate · 看板平台适配器
═════════════════════════════════════════════════════════════════════════
移植自开源方案 wearetheone777/dumate2api 的 src/dumate-web.js
（该仓库完整逆向了 DuMate 网页端「签到/抽奖/任务/积分」接口，端点逐条实测）。

端点（base = https://console.bce.baidu.com，前缀 /api/dumate/——2026-12-04 实测：
      www.dumate.cn 的 POST 与 growth-plan 命名空间被 BFE 网关直接 403，见下方 CONSOLE 注释）：
    签到        POST /api/dumate/points/loginBonus
    签到信息    GET  /api/dumate/points/loginBonusInfo
    抽奖状态    GET  /api/dumate/activity/growth-plan/draw/status
    抽奖        POST /api/dumate/activity/growth-plan/draw
    领奖        POST /api/dumate/activity/growth-plan/prize/claim
    任务列表    GET  /api/dumate/activity/growth-plan/tasks
    完成任务    POST /api/dumate/activity/growth-plan/task/complete
    积分明细    GET  /api/dumate/points/quota_overview
    PC端签到    POST /api/dumate/points/activity/status → /activity/grant（双端 +300）

鉴权：浏览器同源 cookie（BDUSS 等）。桌面端把请求交给 Go 后端的 cookie-proxy 转发，
      我们这里直接带 cookie 请求云端，并带 X-Dumate-Client-Type: web 头。

凭据获取：点看板「📱 从本地客户端导入」解密本机已登录的 DuMate 桌面端 Cookie（含 BDUSS），
          或手动粘贴 Cookie 字符串，存入凭据文件 dumate_accounts.json。
          （DuMate 无网页版，浏览器登录入口已移除——dumate.cn 仅是下载页，拿不到登录态。）
"""
import os, sys, time, uuid, json, hashlib, re, urllib.parse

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

BASE = os.environ.get("DUMATE_WEB_BASE", "https://www.dumate.cn").rstrip("/")
# ⚠ 2026-12-04 实测（www.dumate.cn 上的 POST 全部失败的真因）：
#   www.dumate.cn 的 POST（签到 / 抽奖 / 任务）与整个 growth-plan 命名空间被 BFE 网关
#   直接挡下 —— 响应 `Server: bfe`、`{"error":"forbidden"}`、**无 X-Bce-Request-Id**，
#   即请求根本没到应用层；同一份 Cookie 换 console.bce.baidu.com 并带 csrftoken 头
#   后，签到 POST 返回 {"code":0,"success":true}，抽奖状态返回 200（remaining_draws 正常）。
#   故所有 API 一律走 console；www 仅保留作页面语义（Referer/Origin 用 console 侧路径）。
#   同时补 csrftoken 头（值取自 bce-user-info Cookie，社区实测缺它必被拒）。
CONSOLE = os.environ.get("DUMATE_API_BASE", "https://console.bce.baidu.com").rstrip("/")
TIMEOUT = int(os.environ.get("DUMATE_WEB_TIMEOUT", "20000"))
# PC 端双端奖励的活动 ID（来自桌面端 v1.0.88 包内常量；可用环境变量覆盖以便活动重开时切换）
PC_ACTIVITY_IDS = [x.strip() for x in
                   (os.environ.get("DUMATE_ACTIVITY_IDS") or "old_n4k7p2,new_r8m3x9").split(",")
                   if x.strip()]
# 桌面端版本号（2026-12-21 实测：签到 POST 被「您当前版本无法参加此活动，请更新成最新版本」拦住。
# 桌面端 1.0.88 → 1.0.103（12-18 发布）后同 Cookie 同接口返回 code=0 签到成功。
# 网关按 dumate-version 头 + 桌面端请求头组校验，故默认发桌面端版本并自动从更新 feed 取最新。）
DUMATE_VERSION_FALLBACK = "1.0.103"
DUMATE_UPDATE_FEED = os.environ.get(
    "DUMATE_UPDATE_FEED",
    "https://dumate-app-public.cdn.bcebos.com/release-info/artifacts-update/latest.yml")
DUMATE_CHANNEL = os.environ.get("DUMATE_CHANNEL", "1064598n")
_VER_TTL = 6 * 3600
_ver_cache = {"ts": 0.0, "ver": ""}


def _client_version(force=False):
    """当前应声明的桌面端版本：优先 env 固定值，其次更新 feed 缓存（6h），失败回落常量。"""
    fixed = (os.environ.get("DUMATE_VERSION") or "").strip()
    if fixed:
        return fixed
    now = time.time()
    if not force and _ver_cache["ver"] and now - _ver_cache["ts"] < _VER_TTL:
        return _ver_cache["ver"]
    ver = ""
    try:
        r = requests.get(DUMATE_UPDATE_FEED, timeout=(3, 5))
        if r.status_code == 200:
            m = re.search(r"^\s*version:\s*([0-9][0-9A-Za-z.\-]*)", r.text, re.M)
            if m:
                ver = m.group(1).strip()
    except Exception:
        ver = ""
    if not ver:
        ver = DUMATE_VERSION_FALLBACK
    _ver_cache["ts"], _ver_cache["ver"] = now, ver
    return ver


def _device_id(cookie):
    """X-Dumate-Device-Id：'1|windows.<uuid>'，由 bce-sessionid 派生（客户端同算法）。"""
    sid = ""
    for part in (cookie or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            if k.strip().lower() == "bce-sessionid":
                sid = v.strip()
    aid = "dumate_" + hashlib.sha256(sid.encode()).hexdigest()[:16]
    d = bytearray(hashlib.sha256(("magpie-dumate:device:" + aid).encode()).digest()[:16])
    d[6] = (d[6] & 0x0F) | 0x40
    d[8] = (d[8] & 0x3F) | 0x80
    return "1|windows." + bytes(d).hex()


PC_ACTIVITY_VERSION = int(os.environ.get("DUMATE_ACTIVITY_VERSION", "2"))

PLATFORM = "baidu_dumate"
LABEL = "百度搭子 DuMate"
TASKS = [
    {"key": "checkin", "label": "每日签到", "daily": True},
    {"key": "draw", "label": "每日抽奖", "daily": True},
]

# 本会话内抽到的中奖记录（API 的 my_prizes 之外，抽奖后立即可见）
_WIN_LOG = {}

# 「账号级禁止访问」错误文案前缀：read_account 用它短路后续请求
# （403 时后面两个接口必然同样 403，且 dumate 有同 Cookie 并发风控，少打两个更安全）
_FORBIDDEN_PREFIX = "DuMate 禁止访问该账号"


# ───────────────────────── 请求封装 ─────────────────────────
def _csrf_of(cookie):
    """csrftoken = `bce-user-info` Cookie 的值（URL 解码后去掉两侧引号）。
    社区口径：缺这个头时 POST 一律被拒（旧版回「登录凭证已过期」误导文案，现由 BFE 直接 403）。"""
    for part in (cookie or "").split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        if k.strip().lower() == "bce-user-info":
            return urllib.parse.unquote(v.strip()).strip('"')
    return ""


def _request(cookie, method, url_path, body=None, version=None):
    url = url_path if url_path.startswith("http") else CONSOLE + url_path
    payload = None if body is None else json.dumps(body, ensure_ascii=False)
    ver = version or _client_version()
    # 2026-12-21：必须按桌面端身份发请求（dumate-version / device-id / desktop 类型），
    # 否则签到等积分活动返回「您当前版本无法参加此活动，请更新成最新版本」。
    headers = {
        "Cookie": cookie,
        "Accept": "application/json, text/plain, */*",
        "Accept-Language": "zh-CN,zh;q=0.9",
        "Content-Type": "application/json",
        "X-Requested-With": "XMLHttpRequest",
        "dumate-version": ver,
        "X-Dumate-Client-Type": "desktop",
        "X-Dumate-Device-Id": _device_id(cookie),
        "X-Dumate-Channel": DUMATE_CHANNEL,
        "Referer": CONSOLE + "/dumate/app",
        "Origin": CONSOLE,
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                      "(KHTML, like Gecko) DuMate/%s Chrome/130.0.0.0 "
                      "Electron/33.0.0 Safari/537.36" % ver,
    }
    _csrf = _csrf_of(cookie)
    if _csrf:
        headers["csrftoken"] = _csrf
    if payload:
        headers["Content-Type"] = "application/json"
    try:
        r = requests.request(method, url, headers=headers, data=payload,
                              timeout=TIMEOUT / 1000.0, verify=False)
        try:
            parsed = r.json()
        except Exception:
            parsed = None
        # 网关层拦截（2026-12-04 实测口径）：Server: bfe 且无 X-Bce-Request-Id —— 请求未到应用层。
        # 这种 403 与账号无关，不能报成「账号被风控/封禁」。
        gateway = (str(r.headers.get("Server", "")).lower() == "bfe") and \
                  not r.headers.get("X-Bce-Request-Id")
        # ⚠ 10001 与 401/10006 语义不同（2026-10-26 实测）：
        #   10001「禁止访问」是 DuMate 侧**账号级拒绝**——换新 cookie 重登照样 403，
        #   归为 expired 会让看板提示「登录态已失效，请重新登录」，用户续期后仍然失效，
        #   形成无效循环（实测：新登 BDUSS 仍 403，同 IP 同时刻
        #   另外 3 个账号 200）。故拆成两个独立标志，文案分开。
        _code = parsed.get("code") if isinstance(parsed, dict) else None
        forbidden = (r.status_code == 403) or (_code == 10001)
        expired = (not forbidden) and ((r.status_code == 401) or (_code == 10006))
        # ⚠ 旧判定恒真：{"code":500} 的 success 缺省不是 False → ok；200+HTML（parsed=None）
        #   → not parsed → ok。业务失败/错误页会被当成功报「签到成功」。
        #   改为：2xx + 必须解析出 JSON + code/success 无失败语义。
        ok = (200 <= r.status_code < 300) and parsed is not None and \
            (parsed.get("code") in (0, None) and parsed.get("success") is not False)
        return {"ok": ok, "status": r.status_code, "expired": bool(expired),
                "forbidden": bool(forbidden), "gateway": bool(gateway),
                "data": parsed, "raw": (None if parsed is not None else r.text[:300])}
    except Exception as e:
        return {"ok": False, "error": str(e)}


def _pick(res):
    if not res.get("ok"):
        return None
    d = res.get("data")
    if not isinstance(d, dict):
        return d
    if "result" in d:
        return d["result"]
    if "data" in d:
        return d["data"]
    return d


def _err_of(res):
    if res.get("error"):
        return res["error"]
    if res.get("forbidden"):
        if res.get("gateway"):
            # 网关层 403：与账号无关（2026-12-04 实测 www.dumate.cn 全部 POST 如此）
            return ("上游网关拒绝了该请求（HTTP %s · Server: bfe，未到达应用层）："
                    "这是域名/风控策略层面的拦截，不是账号问题，Cookie 无需重登；"
                    "若持续出现，检查 DUMATE_API_BASE（当前应为 console.bce.baidu.com）"
                    % res.get("status"))
        d = res.get("data") or {}
        return (_FORBIDDEN_PREFIX + "（HTTP %s · code 10001「禁止访问」）："
                "服务端拒绝当前登录态，且换新 Cookie 重新登录同样被拒，"
                "属账号级限制（风控/封禁或会话被顶号）。"
                "建议改用「📱 从本地客户端导入」（DuMate 桌面端登录该号后导入，"
                "该路径的登录态由客户端维护），或到 dumate.cn 网页端确认账号状态"
                % res.get("status"))
    if res.get("expired"):
        return "登录态已失效，请重新登录 dumate.cn 并更新 Cookie"
    d = res.get("data") or {}
    return d.get("message") or d.get("msg") or d.get("error_message") or ("HTTP %s" % res.get("status"))


def _prize_name(d):
    """从抽奖结果字典里尽量取出奖品名（接口字段名不固定，逐键兜底）。"""
    if not isinstance(d, dict):
        return None
    for k in ("prizeName", "prize_name", "name", "title", "prize", "prizeName_text"):
        v = d.get(k)
        if v:
            return str(v)
    return None


# ───────────────────────── 凭据 ─────────────────────────
def load_accounts():
    """凭据来源（优先级从高到低）：
       1) 环境变量 DUMATE_COOKIE（单账号）
       2) 凭据文件 ROOT/dumate_accounts.json 或 HERE/dumate_accounts.json
          dict: {"搭子A": {"cookie": "BDUSS=...; ..."}}
          list: [{"name": "搭子A", "cookie": "..."}]
    """
    accs = {}
    ck = (os.environ.get("DUMATE_COOKIE", "") or "").strip()
    if ck:
        accs["DuMate"] = {"cookie": ck}
    for path in _acc_paths("dumate_accounts.json"):
        if not os.path.exists(path):
            continue
        try:
            data = dec_cred(json.load(open(path, encoding="utf-8")))
        except Exception:
            continue
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, dict) and v.get("cookie"):
                    ent = dict(v)                      # 透传 phone/user_id/source 等字段（续期预填要用）
                    ent["cookie"] = v["cookie"].strip()
                    ent.setdefault("_key", str(k))
                    accs[str(k)] = ent
        elif isinstance(data, list):
            for i, it in enumerate(data):
                if isinstance(it, dict) and it.get("cookie"):
                    nm = str(it.get("name") or "DuMate%d" % (i + 1))
                    ent = dict(it)
                    ent["cookie"] = it["cookie"].strip()
                    ent.setdefault("_key", nm)
                    accs[nm] = ent
    return accs


# ───────────────────────── 业务接口 ─────────────────────────
def _login_bonus_info(cookie):
    res = _request(cookie, "GET", "/api/dumate/points/loginBonusInfo")
    if not res.get("ok"):
        return None, _err_of(res)
    r = _pick(res) or {}
    return {"has_issued": bool(r.get("hasIssued") or r.get("has_issued")),
            "sign_in_days": r.get("signInDays") or r.get("sign_in_days") or [],
            "total_times": int(r.get("totalTimes") or r.get("total_times") or 0),
            "total_points": Number(r.get("totalPoints") or r.get("total_points") or 0)}, None


def _signed_msg(info, prefix="今日已签到"):
    info = info or {}
    return "%s（连签 %d 天，累计 %d 积分）" % (prefix, info.get("total_times") or 0,
                                          info.get("total_points") or 0)


def _pc_bonus_grant(cookie):
    """PC 端双端奖励（网页 200 + PC 300）：activity/status 找 available → activity/grant。

    2026-12-04 实测：桌面端 v1.0.88 包内写死的 old_n4k7p2 / new_r8m3x9 已被上游退役，
    status 一律返 code 410101「活动不存在」，featureControl 也不下发活动 ID。
    故此处常态返回 (None, 说明) 且**不计为失败**；活动重开或拿到新 ID 时，
    用环境变量 DUMATE_ACTIVITY_IDS 覆盖即可自动生效，无需改代码。
    """
    res = _request(cookie, "POST", "/api/dumate/points/activity/status",
                   {"activityIds": PC_ACTIVITY_IDS, "activity_version": PC_ACTIVITY_VERSION})
    if not res.get("ok"):
        d = res.get("data") or {}
        return None, (d.get("message") or _err_of(res))
    items = _pick(res) or []
    if isinstance(items, dict):
        items = items.get("activities") or []
    if not isinstance(items, list):
        items = []
    avail = [x for x in items if isinstance(x, dict) and x.get("activityStatus") == "available"]
    if not avail:
        return None, "PC 端无待领活动"
    got = 0
    for x in avail:
        r2 = _request(cookie, "POST", "/api/dumate/points/activity/grant",
                      {"activityId": x.get("activityId")})
        if r2.get("ok"):
            got += 1
        time.sleep(0.5)
    return (got or None), ("PC 端已领取 %d 个活动奖励" % got if got else "PC 端活动领取失败")


def _claim_login_bonus(cookie):
    """签到（幂等）。

    ⚠ 2026-12-04 修正：旧实现不看状态直接 POST，服务端对「已领过」的回
    `403 {"error":"forbidden"}`，被 _err_of 翻译成「账号级封禁」——于是每天第二次执行
    都会报一次假封号（实测 4 个号其实都已签、连签 4 天）。现改为：
      ① 先读 loginBonusInfo；hasIssued=true → 直接成功返回，不发 POST；
      ② 未签才 POST，成功后复查状态，并尝试 PC 端额外奖励；
      ③ POST 失败时再复查一次状态（网关抖动/幂等场景），已领则按成功处理。
    """
    info, err = _login_bonus_info(cookie)
    if info is None:
        return False, err or "签到状态查询失败"
    if info.get("has_issued"):
        return True, _signed_msg(info)

    res = _request(cookie, "POST", "/api/dumate/points/loginBonus", {})
    if not res.get("ok"):
        _m = str(_err_of(res) or "")
        # 版本门（「您当前版本无法参加此活动，请更新成最新版本」）：强制刷新最新版本号后重试一次
        if ("版本" in _m) or ("更新" in _m):
            res = _request(cookie, "POST", "/api/dumate/points/loginBonus", {},
                           version=_client_version(force=True))
    if not res.get("ok"):
        info2, _ = _login_bonus_info(cookie)
        if info2 and info2.get("has_issued"):
            return True, _signed_msg(info2)
        return False, _err_of(res)

    info2, _ = _login_bonus_info(cookie)
    msg = _signed_msg(info2, "签到成功") if info2 else "签到成功"
    got, pcmsg = _pc_bonus_grant(cookie)
    if got:
        msg += "；" + pcmsg
    return True, msg


def _quota_overview(cookie):
    res = _request(cookie, "GET", "/api/dumate/points/quota_overview?clientType=desktop&timezone=Asia%2FShanghai")
    if not res.get("ok"):
        return None, _err_of(res)
    r = _pick(res) or {}
    total = Number(r.get("totalPoints") or 0)
    used = Number(r.get("usedPoints") or 0)
    subscribed = bool(r.get("isSubscribed"))
    packages = []
    for p in (list(r.get("subscription") or []) + list(r.get("incremental") or [])):
        exp = p.get("expireDate")
        expire = None
        if isinstance(exp, (int, float)) and exp:
            # expireDate 可能是秒或毫秒时间戳，统一折算成秒再格式化；
            # 超范围/非法值不让它把整个查询带崩（Windows 上 localtime 会抛 OSError 22）
            sec = exp / 1000.0 if exp > 1e12 else float(exp)
            try:
                expire = time.strftime("%Y-%m-%d %H:%M", time.localtime(sec))
            except (OSError, ValueError, OverflowError):
                expire = None
        packages.append({
            "name": p.get("packageType") or "积分包",
            "amount": Number(p.get("totalPoints") or 0),
            "remain": Number(p.get("totalPoints") or 0) - Number(p.get("usedPoints") or 0),
            "used": Number(p.get("usedPoints") or 0),
            "expire": expire,
            "source": "measured",
            "perpetual": False,
        })
    return {"total": total, "used": used, "left": max(0, total - used),
            "subscribed": subscribed, "packages": packages}, None


def _draw_status(cookie):
    res = _request(cookie, "GET", "/api/dumate/activity/growth-plan/draw/status")
    if not res.get("ok"):
        return None, _err_of(res)
    r = _pick(res) or {}
    return {"remaining_draws": r.get("remaining_draws") or r.get("remainingDraws") or 0,
            "prizes": r.get("prizes") or [],
            "my_prizes": r.get("my_prizes") or []}, None


def _draw(cookie):
    """抽奖需要幂等键 request_id：每次生成新的，防服务端重复扣次数。"""
    res = _request(cookie, "POST", "/api/dumate/activity/growth-plan/draw",
                   {"request_id": uuid.uuid4().hex})
    if not res.get("ok"):
        return None, _err_of(res)
    r = _pick(res) or {}
    return {"remaining_draws": r.get("remaining_draws") or r.get("remainingDraws"),
            "result": r, "prize_name": _prize_name(r)}, None


# ───────────────────────── 统一接口 ─────────────────────────
def _build_win_records(name, ds):
    """合并「官方中奖记录(my_prizes)」与「本会话抽到(_WIN_LOG)」。"""
    recs = []
    api = (ds or {}).get("my_prizes") or []
    if isinstance(api, list):
        for p in api:
            if isinstance(p, dict):
                recs.append({"name": _prize_name(p) or "奖励",
                             "at": p.get("createTime") or p.get("create_time") or "",
                             "source": "官方"})
    for w in (_WIN_LOG.get(name) or []):
        recs.append({"name": w.get("prize") or "奖励",
                     "at": w.get("at") or "",
                     "source": "本会话"})
    return recs


def read_account(name, ent):
    # 续期按钮预填用：ent.phone 优先，键名是 11 位手机号时兑底
    _phone = str(ent.get("phone") or (name if name.isdigit() and len(name) == 11 else "") or "")
    cookie = (ent.get("cookie") or "").strip()
    if not cookie:
        return {"name": name, "ok": False, "error": "未配置 DuMate Cookie",
                "level": "?", "signed_today": False,
                "credits": {"remain": 0, "total": 0, "used": 0}, "packages": [],
                "extra": {"phone": _phone, "remaining_draws": 0, "win_records": []}}
    # ⚠ dumate.cn 有同 Cookie 并发风控（实测：3 请求并发 → 5s 塔跳延时 → Cookie 401 作废），
    #   必须保持串行；优化空间只在连接复用，勿并行。
    bi, bi_err = _login_bonus_info(cookie)
    signed = bool(bi and bi.get("has_issued"))
    # 账号级 403：后续接口必然同样被拒，直接返回准确原因（少打两个请求）
    if bi_err and bi_err.startswith(_FORBIDDEN_PREFIX):
        return {"name": name, "ok": False, "error": bi_err,
                "level": "?", "signed_today": signed,
                "credits": {"remain": 0, "total": 0, "used": 0}, "packages": [],
                "extra": {"phone": _phone, "remaining_draws": 0, "win_records": []}}
    # 积分
    q, q_err = _quota_overview(cookie)
    if q is None:
        return {"name": name, "ok": False,
                "error": q_err or "积分查询失败",
                "level": "?", "signed_today": signed,
                "credits": {"remain": 0, "total": 0, "used": 0}, "packages": [],
                "extra": {"phone": _phone, "remaining_draws": 0, "win_records": []}}
    # 抽奖状态（失败不致命：可能只是活动接口未开放，账号本身正常）
    ds, ds_err = _draw_status(cookie)
    remaining = (ds or {}).get("remaining_draws", 0)
    win_records = _build_win_records(name, ds)
    last_draw = (_WIN_LOG.get(name) or [])
    last_draw = (last_draw[-1].get("prize") if last_draw else None)
    return {
        "name": name, "ok": True, "error": None,
        "level": ("Pro" if q.get("subscribed") else "免费版"),
        "signed_today": signed,
        "credits": {"remain": q["left"], "total": q["total"], "used": q["used"]},
        "packages": q["packages"],
        "extra": {"phone": _phone,
                  "remaining_draws": remaining,
                  "draw_state": ("closed" if (ds is None and ds_err) else "ok"),
                  "draw_error": (ds_err or ""),
                  "sign_in_days": (bi or {}).get("sign_in_days", []),
                  "win_records": win_records,
                  "last_draw": last_draw},
    }


def run_task(name, ent, task_key):
    cookie = (ent.get("cookie") or "").strip()
    if not cookie:
        return {"ok": False, "msg": "未配置 DuMate Cookie"}
    if task_key == "checkin":
        ok, msg = _claim_login_bonus(cookie)
        return {"ok": ok, "msg": msg}
    if task_key == "draw":
        ds, err = _draw_status(cookie)
        if ds is None:
            # 抽奖命名空间不可用（活动关闭/网关拒绝）——明确说是接口问题，不诱导重登
            return {"ok": False, "msg": "抽奖接口当前不可用：%s" % (err or "上游未开放")}
        if (ds.get("remaining_draws") or 0) <= 0:
            return {"ok": False, "msg": "今日抽奖次数已用完（剩余 %s 次）" % (ds.get("remaining_draws"))}
        r, err = _draw(cookie)
        if r is None:
            return {"ok": False, "msg": err or "抽奖失败"}
        rem = r.get("remaining_draws")
        if rem is None:
            # 抽奖响应体不带次数字段（2026-12-04 实测），回读一次状态取准数
            ds2, _ = _draw_status(cookie)
            rem = (ds2 or {}).get("remaining_draws")
        prize = r.get("prize_name")
        if prize:
            _WIN_LOG.setdefault(name, [])
            _WIN_LOG[name].append({"prize": prize,
                                   "at": time.strftime("%Y-%m-%d %H:%M:%S")})
            return {"ok": True, "msg": "抽到：%s（剩余 %s 次）" % (prize, rem)}
        return {"ok": True, "msg": "抽奖完成（剩余 %s 次）" % rem}
    return {"ok": False, "msg": "未知任务"}


def Number(v):
    try:
        return float(v)
    except Exception:
        return 0.0
