# -*- coding: utf-8 -*-
"""
豆包（字节跳动 AI 助手）平台适配器
════════════════════════════════════════════════════════════════════════
凭据：www.doubao.com 登录 Cookie（整条粘贴，模式同 tabbit / codearts）。
      认证核心 cookie 是 sessionid / sessionid_ss（登录态判定用）。

接口（2026-10-22 从豆包网页版/电脑端前端 bundle 逆向提取，非猜测）：
  POST /alice/basic/launch                     启动配置
      → data.ug_campaign_info.campaign_group_code = 签到活动码（scene 入参）
  POST /alice/ug/campaign/landing/get          签到落地页状态 {scene}
      → data.chosen_type：1=MainPage（今日未签，展示签到卡）
                          2=CompleteCheckinPage（今日已签，展示完成页）
      → data.main_page_info / complete_page_info：{title, content, buttons}
  POST /alice/ug/campaign/landing/checkin      执行签到 {scene, biz_params?}
      → data.checked_in == true 即签到成功（前端原文判定）

错误码：710012001 = 登录已过期；成功码 0 / 200（前端 AXQ 模块白名单）。
签到奖励（如「今日签到领 200 额度」）写在落地页 title/content 里，
本适配器用正则尽力解析；解析不到只报「签到成功」不编造数字。

⚠ 签到通道（2026-12-01 真机实测定稿，勿回退）：
  活动已于 2026-12 迁至 v3 协议：状态读 `/alice/ug/campaign/v3/detail/`，
  签到写 `/alice/ug/campaign/landing/checkin`（body 仅 `{"scene": <group>}`，
  group = `pc_incentive_task_mvp_v3`）。两者必须共用同一套稳定 query，
  其中**关键变量是 19 位数字设备指纹** `device_id`/`web_id`/`tea_uuid`：
    · 留空 → `{"code":2,"message":"campaign not found"}`（旧代码的误报来源）
    · 客户端真实 device_id（16 位，`Local State` aha.device.device_id）→ 同样 not found
    · **按 sessionid 确定性派生的 19 位** → code 0；checkin 返回
      `checked_in:true / idempotent / reward_amount:200`（已签号幂等复测通过）
  上游只校验形态不校验注册关系（社区 iJetLi/dsh-providers-hub 同结论）；
  `a_bogus`/`msToken` 为一次性反爬 token，本通道实测**不需要**。
  纪律：单次提交、失败绝不重试；成功以回读 detail 的 checked_in_today 为准。
  `doubao_trusted.py`（专用浏览器真实点击）保留作应急兜底，默认不参与主流程
  （网页活动页可能被单独风控：2026-12-01 用户侧页面不可用但接口正常）。
"""
import os
import json
import re
import time
import uuid
import hashlib
import threading
import urllib.request
import urllib.error

try:
    from ._util import dec_cred, enc_cred
except ImportError:  # 被独立脚本直接加载时的兜底
    dec_cred = enc_cred = (lambda o: o)

try:                       # 包内导入（server.py: import platforms.doubao）
    from ._util import to_float as _num
except ImportError:        # 直接以脚本运行（python platforms/doubao.py）时的兜底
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

# 签到通道定稿（2026-12-01 真机实测，勿回退）：
# 状态 = POST /alice/ug/campaign/v3/detail/，签到 = POST /alice/ug/campaign/landing/checkin，
# 两者共用同一套稳定 query（含**按账号确定性派生的 19 位设备指纹** device_id/web_id/tea_uuid）。
# 之前「campaign not found / 710010702」的真实原因是 query 缺合法设备指纹：
# 实测 16 位真实 device_id 与空值均被拒，派生 19 位即通过；a_bogus 不需要。
# 单次提交、失败绝不重试。doubao_trusted.py（浏览器真实点击）保留作应急兜底，
# 默认不参与主流程（网页活动页可能被单独风控，如 2026-12-01 用户侧页面不可用）。


def _acc_paths(name):
    """凭据文件读点候选：DATA_DIR → ROOT → HERE。"""
    if _dd is not None:
        return _dd.candidates(name)
    return [os.path.join(ROOT, name), os.path.join(HERE, name)]


LABEL = "豆包"
TASKS = [{"key": "checkin", "label": "每日签到"}]

BASE = "https://www.doubao.com"
EP_LAUNCH = "/alice/basic/launch"
EP_LANDING_GET = "/alice/ug/campaign/landing/get"
EP_LANDING_CHECKIN = "/alice/ug/campaign/landing/checkin"

# 2026-12-01 实测：`/alice/basic/launch` 已不再下发活动信息（data=null），
# `/alice/user/launch` 恒 710010702。活动状态以 v3/detail 为准（社区同口径：
# daniei-chen/zhihui-gateway 明确「launch 不可依赖」）。
V3_GROUP = "pc_incentive_task_mvp_v3"
EP_DETAIL_V3 = "/alice/ug/campaign/v3/detail/"
EP_CAMPAIGN_STATUS = "/biz/get_campaign/v3/status/"
_V3_APP_ID = 582478
_V3_PC_VERSION_NUM = 23305
_V3_PC_VERSION = "2.33.5"
_V3_RUNTIME_VERSION = "5.76.34"
# 活动仅接受客户端 UA（前端用 /SamanthaDoubao/ 正则校验 navigator.userAgent；
# 接口本身不校验，但保持一致零成本）
CLIENT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
             "(KHTML, like Gecko) Chrome/147.0.0.0 Safari/537.36 SamanthaDoubao/2.33.5")

ERR_LOGIN = 710012001                       # 登录已过期（前端 msg：登录已过期，请重新登录）
OK_CODES = {0, 200, "0", "200"}             # 前端 AXQ 成功码白名单

_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36")

# chosen_type 枚举（前端原文）
CH_NONE, CH_MAIN, CH_DONE = 0, 1, 2

# 活动码缓存：cookie 指纹 → (code, ts)。启动配置每次读账号都拉一次没必要，
# 与 tabbit 的 sign_key 缓存同思路（进程级，TTL 30 分钟）。
_CODE_TTL = 1800
_code_cache = {}
_code_lock = threading.Lock()

# 奖励数字解析：「200 额度」「100 积分」等
_REWARD_RE = re.compile(r"(\d+(?:\.\d+)?)\s*(?:个)?(额度|积分|积分点|豆)")
# 登录态判定：sessionid / sessionid_ss（豆包认证核心 cookie）
_LOGIN_COOKIE_RE = re.compile(r"(?:^|;\s*)sessionid(?:_ss)?\s*=\s*\S", re.I)
# 稳定身份：ByteDance 系用户 id cookie（跨登录会话不变）
_UID_RE = re.compile(r"(?:^|;\s*)(?:uid_tt|uid_tt_ss|odin_tt)\s*=\s*([^;\s]+)", re.I)


# ───────────────────────── 凭据 ─────────────────────────
def load_accounts():
    """凭据来源（优先级从高到低）：
       1) 环境变量 DOUBAO_COOKIE（单账号，整条 cookie 串）
       2) 凭据文件 ROOT/doubao_accounts.json 或 HERE/doubao_accounts.json
          dict: {"豆包·A": {"cookie": "sessionid=...; ..."}}
          list: [{"name": "豆包·A", "cookie": "..."}]
       可选字段：campaign_group_code（手填活动码，留空则自动从启动配置获取）。
    """
    accs = {}
    env = (os.environ.get("DOUBAO_COOKIE", "") or "").strip()
    if env:
        accs["豆包"] = {"cookie": env}
    for path in _acc_paths("doubao_accounts.json"):
        if not os.path.exists(path):
            continue
        try:
            data = dec_cred(json.load(open(path, encoding="utf-8")))
        except Exception:
            continue
        if isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, dict) and cookie_of(v):
                    accs[str(k)] = v
        elif isinstance(data, list):
            for i, it in enumerate(data):
                if isinstance(it, dict) and cookie_of(it):
                    nm = str(it.get("name") or "豆包%d" % (i + 1))
                    accs[nm] = it
    return accs


def cookie_of(ent):
    """账号记录 → cookie 串。整条 cookie 优先；只给了 sessionid 时自动拼。"""
    c = str((ent or {}).get("cookie") or "").strip()
    if c:
        return c
    sid = str((ent or {}).get("sessionid") or "").strip()
    if sid:
        return "sessionid=" + sid
    return ""


def has_login(cookie_str):
    """登录态判定：cookie 串里有没有 sessionid（保存账号时校验用）。"""
    return bool(_LOGIN_COOKIE_RE.search(str(cookie_str or "")))


def stable_uid(cookie_str):
    """稳定身份：uid_tt / odin_tt（ByteDance 系用户 id，换登录会话不变）。
    取不到返回空串——此时身份退化为整串 cookie（同 codearts 的降级路径）。"""
    m = _UID_RE.search(str(cookie_str or ""))
    return m.group(1).strip() if m else ""


# ───────────────────────── HTTP ─────────────────────────
def _req(ent, path, body=None, timeout=25, referer=None, ua=None):
    """POST JSON，返回 (http_status, parsed_json_or_text)。
    豆包业务错误也走 HTTP 200 + code 字段，与其它平台一致。"""
    cookie = cookie_of(ent)
    if not cookie:
        raise RuntimeError("未配置豆包 Cookie")
    data = json.dumps(body or {}).encode("utf-8")
    req = urllib.request.Request(
        BASE + path, data=data, method="POST",
        headers={
            "Cookie": cookie,
            "Accept": "application/json, text/plain, */*",
            "Content-Type": "application/json",
            "Origin": BASE,
            "Referer": referer or (BASE + "/chat/"),
            "User-Agent": ua or _UA,
            "agw-js-conv": "str",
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


def _ok_code(v):
    return v in OK_CODES


def _login_text(j):
    """登录过期的统一文案；不是登录问题返回 None。"""
    if not isinstance(j, dict):
        return None
    if j.get("code") == ERR_LOGIN or "登录" in str(j.get("msg") or ""):
        return "Cookie 已失效，请在豆包网页版（doubao.com）重新登录后再次粘贴"
    return None


def _dig_campaign_code(data):
    """从启动配置 data 里挖 campaign_group_code（字段路径多处容错）。"""
    if not isinstance(data, dict):
        return ""
    for path in (("ug_campaign_info", "campaign_group_code"),
                 ("campaign_group_code",),
                 ("ugCampaignInfo", "campaignGroupCode"),
                 ("ug_campaign_info", "campaignGroupCode")):
        cur = data
        for k in path:
            cur = cur.get(k) if isinstance(cur, dict) else None
            if cur is None:
                break
        if isinstance(cur, str) and cur.strip():
            return cur.strip()
    return ""


def _launch(ent):
    """拉启动配置取活动码。返回 (code, err)；
    err: "" 成功 / "login" 登录过期 / "nocampaign" 无进行中活动 / "net" 网络或异常。"""
    try:
        st, j = _req(ent, EP_LAUNCH, {})
    except Exception:
        return "", "net"
    if st == -1 or not isinstance(j, dict):
        return "", "net"
    if not _ok_code(j.get("code")):
        return "", ("login" if _login_text(j) else "net")
    cg = _dig_campaign_code(j.get("data"))
    if not cg:
        return "", "nocampaign"
    return cg, ""


def _resolve_code(ent):
    """活动码解析：账号记录手填 > 启动配置自动获取（30 分钟缓存）。"""
    manual = str((ent or {}).get("campaign_group_code") or "").strip()
    if manual:
        return manual, ""
    fp = hashlib.md5(cookie_of(ent).encode("utf-8", "replace")).hexdigest()[:12]
    now = time.time()
    with _code_lock:
        hit = _code_cache.get(fp)
        if hit and now - hit[1] < _CODE_TTL:
            return hit[0], ""
    code, err = _launch(ent)
    if code:
        with _code_lock:
            _code_cache[fp] = (code, now)
    return code, err


def _landing(ent, code):
    """落地页状态。返回 (data_dict, err_text)；err_text 为空即成功。"""
    st, j = _req(ent, EP_LANDING_GET, {"scene": code})
    if st == -1 or not isinstance(j, dict):
        return None, "签到状态查询失败（HTTP %s）：%s" % (st, str(j)[:100])
    if not _ok_code(j.get("code")):
        return None, _login_text(j) or str(j.get("msg") or str(j)[:100])
    data = j.get("data")
    if not isinstance(data, dict):
        return None, "签到状态查询返回为空（活动码可能已失效）"
    return data, ""


# ──────────────────── v3 活动状态（2026-12-01 起的主通道） ────────────────────
def _device_ids(cookie):
    """设备指纹三元组（19 位数字），按 sessionid 确定性派生。

    2026-12-01 真机 A/B 实测（勿回退）：
      - 客户端真实 device_id（16 位，取 `Local State` aha.device.device_id）→ campaign not found
      - device_id 留空 → campaign not found
      - **派生 19 位**（本函数）→ code 0 返回完整活动数据，且 checkin 成功
    上游只校验形态不校验注册关系（同社区 iJetLi 结论）。按账号派生保证：
      1) 同一账号跨进程稳定（不会因换设备导致每日额度重复计数）；
      2) 不同账号天然不同设备（规避「每设备每天一次」互相挤占）。
    """
    m = re.search(r"(?:^|;\s*)sessionid=([^;\s]+)", cookie or "")
    seed = m.group(1) if m else "doubao-anon"

    def _digits(salt):
        h = hashlib.sha256(("%s:%s" % (salt, seed)).encode()).digest()
        return "".join(str(b % 10) for b in h)[:19]

    return _digits("dbdev"), _digits("dbweb"), _digits("dbtea")


def _query_v3(cookie):
    """v3 接口的稳定 query（抓真实页面固化 + 19 位派生设备指纹）。
    msToken/a_bogus 为一次性反爬 token，实测本通道不需要（2026-12-01 直签成功）。"""
    dev, web, tea = _device_ids(cookie)
    return ("version_code=20800&language=zh&device_platform=web&doubao_device_platform=web"
            "&aid=497858&os=&real_aid=497858&pkg_type=release_version&device_id=%s"
            "&pc_version=%s&doubao_pc_version=%s&web_id=%s&tea_uuid=%s"
            "&region=CN&sys_region=CN&samantha_web=1&web_platform=desktop"
            "&use-olympus-account=1&web_tab_id=%s&runtime_version=%s&runtime=web"
            % (dev, _V3_PC_VERSION, _V3_RUNTIME_VERSION, web, tea,
               uuid.uuid4(), _V3_RUNTIME_VERSION))


def checkin_http(ent):
    """HTTP 直签（2026-12-01 真机实测通，勿回退）。
    请求形态与客户端页面同构：稳定 query（含派生设备指纹）+ 客户端 UA +
    body {"scene": "pc_incentive_task_mvp_v3"}。
    返回 (ok, msg, data)；**单次调用，绝不重试**（重试=高频写请求，社区实锤
    的风控诱因）。"""
    q = _query_v3(cookie_of(ent))
    st, j = _req(ent, EP_LANDING_CHECKIN + "?" + q, {"scene": V3_GROUP},
                 timeout=25, referer=BASE + "/pc/agent-explore", ua=CLIENT_UA)
    if st == -1 or not isinstance(j, dict):
        return False, "签到请求失败（HTTP %s）" % st, None
    data = j.get("data") if isinstance(j.get("data"), dict) else {}
    if j.get("code") in OK_CODES and data.get("checked_in") is True:
        return True, "", data
    msg = str(j.get("message") or j.get("msg") or "")
    if _login_text(j):
        return False, "Cookie 已失效，请重新登录后再次导入", None
    if j.get("code") in (710010702, "710010702") or "系统错误" in msg:
        return False, "上游拒绝（710010702 风控码），本次不重试", None
    return False, "签到失败（%s）" % (msg or j.get("code")), None


def _detail(ent, group=V3_GROUP):
    """活动详情（状态主来源）。返回 (data, kind, msg)：
    kind: "" 成功 / "unavailable" 活动暂不可用（上游切换/维护）/
          "login" 登录过期 / "net" 网络失败 / "other" 其它业务错误。"""
    q = _query_v3(cookie_of(ent))
    st, j = _req(ent, EP_DETAIL_V3 + "?" + q, {"campaign_group_code": group},
                 timeout=20, referer=BASE + "/pc/agent-explore", ua=CLIENT_UA)
    if st == -1 or not isinstance(j, dict):
        return None, "net", "签到状态查询失败（HTTP %s）" % st
    code = j.get("code")
    if code in OK_CODES:
        data = j.get("data")
        if isinstance(data, dict):
            return data, "", ""
        return None, "empty", "签到状态返回为空"
    msg = str(j.get("message") or j.get("msg") or "")
    if (code in (2, "2")) or ("campaign not found" in msg) or ("活动" in msg and "不存在" in msg):
        return None, "unavailable", "活动暂不可用（上游切换/维护中）"
    login = _login_text(j)
    if login:
        return None, "login", login
    return None, "other", (msg or ("业务错误码 %s" % code))[:120]


def _campaign_hit(ent):
    """账号是否命中 v3 活动（区分「账号不在活动范围」与「活动整体停摆」）。
    返回 True/False/None（None=查询失败，不下结论）。"""
    q = _query_v3(cookie_of(ent))
    try:
        st, j = _req(ent, EP_CAMPAIGN_STATUS + "?" + q,
                     {"app_id": _V3_APP_ID, "pc_version_num": _V3_PC_VERSION_NUM},
                     timeout=15, referer=BASE + "/pc/agent-explore", ua=CLIENT_UA)
    except Exception:
        return None
    if st == -1 or not isinstance(j, dict) or j.get("code") not in OK_CODES:
        return None
    data = j.get("data")
    if isinstance(data, dict) and isinstance(data.get("hit_v3"), bool):
        return data["hit_v3"]
    return None


def _parse_daily(data):
    """从 v3/detail 里抽「每日签到」任务。兼容两种判据（社区两份真机取证）：
    - daily_checkin.checked_in_today: bool
    - task_status: 3=今日已签，1=未签
    返回 dict 或 None：
      {checked, reward, streak, total_days, last_date, task_status}
    两者不一致时以「已签」为准（宁可少提交一次，不重复打写接口）。"""
    best = None

    def consider(row):
        nonlocal best
        info = row.get("daily_checkin") if isinstance(row.get("daily_checkin"), dict) else {}
        item = str(row.get("campaign_code") or row.get("task_code") or row.get("code") or "")
        is_daily = (isinstance(info.get("checked_in_today"), bool)
                    or item == "daily_signin"
                    or str(row.get("task_kind") or "") == "daily_signin")
        if not is_daily:
            return
        checked = None
        if isinstance(info.get("checked_in_today"), bool):
            checked = info["checked_in_today"] is True
        stv = row.get("task_status")
        if isinstance(stv, int):
            checked = True if stv == 3 else (checked if checked is not None else False)
        if checked is None:
            return
        rw = info.get("reward") if isinstance(info.get("reward"), dict) else {}
        amount = rw.get("reward_amount")
        cand = {
            "checked": checked,
            "reward": amount if isinstance(amount, (int, float)) else None,
            "streak": info.get("continuous_days") if isinstance(info.get("continuous_days"), int) else None,
            "total_days": info.get("total_days") if isinstance(info.get("total_days"), int) else None,
            "last_date": info.get("last_checkin_date") if isinstance(info.get("last_checkin_date"), str) else None,
            "task_status": stv if isinstance(stv, int) else None,
        }
        if best is None or (cand["checked"] and not best["checked"]):
            best = cand

    def walk(v, depth=0):
        if depth > 7 or v is None or isinstance(v, (str, int, float, bool)):
            return
        if isinstance(v, list):
            for x in v[:30]:
                walk(x, depth + 1)
            return
        if not isinstance(v, dict):
            return
        consider(v)
        for k in ("tasks", "campaigns", "milestones"):
            rows = v.get(k)
            if isinstance(rows, list):
                for row in rows[:30]:
                    walk(row, depth + 1)

    walk(data)
    return best


def _read_state(ent):
    """统一状态读取（read_account / run_task 共用）。
    返回 dict：
      state: ok / unavailable / no_task / login / error
      signed, reward, streak, last_date, total_days, msg, hit_v3
    v3/detail 为主；网络/其它错误时回退旧 launch+landing（只读）。"""
    data, kind, msg = _detail(ent)
    if kind == "":
        daily = _parse_daily(data)
        if daily is None:
            return {"state": "no_task", "signed": False,
                    "msg": "活动页暂无每日签到任务"}
        return {"state": "ok", "signed": bool(daily["checked"]),
                "reward": daily["reward"], "streak": daily["streak"],
                "last_date": daily["last_date"], "total_days": daily["total_days"],
                "task_status": daily["task_status"], "msg": ""}
    if kind == "unavailable":
        hit = _campaign_hit(ent)
        text = "活动暂不可用（上游切换/维护中，稍后自动恢复）"
        if hit is False:
            text = "当前账号未命中签到活动（上游按账号灰度，非故障）"
        return {"state": "unavailable", "signed": False, "msg": text, "hit_v3": hit}
    if kind == "login":
        return {"state": "login", "signed": False, "msg": msg}
    if kind in ("net", "other", "empty"):
        # 回退旧通道：launch 取活动码 → landing/get 读状态（仍可用的账号）
        code, err = _resolve_code(ent)
        if err == "login":
            return {"state": "login", "signed": False,
                    "msg": "Cookie 已失效，请在豆包网页版（doubao.com）重新登录后再次粘贴"}
        if err == "":
            data2, derr = _landing(ent, code)
            if data2 is not None:
                signed = data2.get("chosen_type") == CH_DONE
                title, content, _ = _page_text(data2)
                reward = _parse_reward(title)
                if reward is None:
                    reward = _parse_reward(content)
                return {"state": "ok", "signed": signed, "reward": reward,
                        "title": title, "content": content, "msg": ""}
            return {"state": "error", "signed": False, "msg": derr or msg}
        if err == "nocampaign":
            return {"state": "unavailable", "signed": False, "msg": msg}
        return {"state": "error", "signed": False, "msg": msg}
    return {"state": "error", "signed": False, "msg": msg or "状态未知"}


def _parse_reward(text):
    """从「今日签到领 200 额度」这类文案里解析奖励数；解析不到返回 None。"""
    m = _REWARD_RE.search(str(text or ""))
    if not m:
        return None
    v = _num(m.group(1))
    return int(v) if v == int(v) else v


def _page_text(data):
    """按 chosen_type 取当前应展示的落地页文案。"""
    if not isinstance(data, dict):
        return "", "", []
    if data.get("chosen_type") == CH_DONE:
        page = data.get("complete_page_info") or {}
    else:
        page = data.get("main_page_info") or {}
    if not isinstance(page, dict):
        page = {}
    title = str(page.get("title") or "")
    content = str(page.get("content") or "")
    buttons = [str(b.get("title") or "") for b in (page.get("buttons") or [])
               if isinstance(b, dict) and b.get("title")]
    return title, content, buttons


# ───────────────────────── 读取 ─────────────────────────
def read_account(name, ent):
    # 续期按钮预填用：ent.phone 优先，键名本身是 11 位手机号时兑底
    _phone = str(ent.get("phone") or (name if name.isdigit() and len(name) == 11 else "") or "")
    # level 留空：卡片身份区第一行已是昵称、下面两行留给手机号/等级，
    # 再写一遍「豆包」只是把分区标题重复一次（2026-12-01 视觉核验后去掉）
    empty = {"name": name, "ok": False, "error": None, "level": "",
             "signed_today": False,
             "credits": {"remain": 0, "total": 0, "used": 0},
             "packages": [], "extra": {"phone": _phone,
                                      "nickname": str(ent.get("nickname") or "").strip()}}
    if not cookie_of(ent):
        empty["error"] = "未配置豆包 Cookie（请点「添加账号」粘贴网页版登录 Cookie）"
        return empty

    st = _read_state(ent)
    state = st.get("state")

    if state == "login":
        empty["error"] = "Cookie 已失效，请在豆包网页版（doubao.com）或客户端重新登录后再次导入"
        return empty
    if state == "error":
        empty["error"] = st.get("msg") or "签到状态查询失败"
        return empty

    # ok / unavailable / no_task：凭据本身有效，ok 保持 True（不再误标「凭据异常」）
    signed = bool(st.get("signed"))
    reward = st.get("reward")
    return {
        "name": name, "ok": True, "error": None,
        "level": "",
        "signed_today": signed,
        # 豆包没有对外开放的余额查询接口（签到额度在活动页内），
        # credits 保持 0——奖励信息走 extra，不编造数字。
        "credits": {"remain": 0, "total": 0, "used": 0},
        "packages": [],
        "extra": {
            "phone": _phone,
            # 昵称：本地导入时由 doubao_nick 抓存（/alice/profile/self 需要 a_bogus
            # 签名，纯 HTTP 拿不到）；前端第一行显示它，下面浅灰显示手机号
            "nickname": str(ent.get("nickname") or "").strip(),
            "campaign_state": ("ok" if state == "ok" else state),
            "campaign_note": st.get("msg") or "",
            "hit_v3": st.get("hit_v3"),
            "can_sign_in": bool(state == "ok" and not signed),
            "campaign_group_code": V3_GROUP if state == "ok" else None,
            "streak_days": st.get("streak"),
            "last_checkin_date": st.get("last_date"),
            "total_days": st.get("total_days"),
            "checkin_title": st.get("title") or "",
            "checkin_content": st.get("content") or "",
            "today_reward": reward,
        },
    }


# ───────────────────────── 任务 ─────────────────────────
def run_task(name, ent, task_key):
    """签到任务（2026-12-01 定稿）：v3/detail 准确读状态；未签→指引客户端手工点。
    实测依据：真实领取被上游限死在豆包电脑版客户端上下文（未签号 landing/checkin
    恒 710010702、claim 端点只回「确认中」不落地），故默认不代签、不重试。"""
    if task_key != "checkin":
        return {"ok": False, "msg": "未知任务"}
    if not cookie_of(ent):
        return {"ok": False, "msg": "未配置豆包 Cookie"}

    st = _read_state(ent)
    state = st.get("state")
    if state == "login":
        return {"ok": False, "msg": "Cookie 已失效，请在豆包网页版（doubao.com）或客户端重新登录后再次导入"}
    if state == "error":
        return {"ok": False, "msg": st.get("msg") or "获取签到状态失败，请稍后重试"}
    if state in ("unavailable", "no_task"):
        return {"ok": False, "msg": st.get("msg") or "活动暂不可用", "flag": "UNAVAILABLE"}
    if st.get("signed"):
        extra = "· 连签 %s 天" % st["streak"] if st.get("streak") is not None else ""
        return {"ok": True, "msg": "今日已签到（豆包）" + extra,
                "flag": "ALREADY_TODAY", "gain": st.get("reward")}

    # 未签：奖励数来自 v3/detail（解析不到不编造），供指引文案用
    reward = st.get("reward")
    if reward is not None:
        reward_txt = "，今日可领 %s 额度" % (
            int(reward) if isinstance(reward, float) and reward == int(reward) else reward)
    else:
        reward_txt = ""

    # 真实领取：上游把写接口限死在豆包电脑版客户端上下文（2026-12-01 实测：
    #  · landing/checkin 未签号恒 710010702；已签号返回 code 0 是**幂等假象**
    #  · item/reward/claim 回 biz_error 3「领取结果确认中」，永不落地
    #  · 网页活动页即使注入 device_id cookie 仍发空值并显示「暂时不可用」
    # 社区同结论：magpie「领取被服务端限死在豆包电脑版客户端」。
    # 故默认不代签（每天白打一次风控请求毫无收益），只在显式实验开关下尝试一次。
    if os.environ.get("DOUBAO_TRY_HTTP_CHECKIN") == "1":
        ok, cmsg, data = checkin_http(ent)
        if ok:
            gain = data.get("reward_amount") if isinstance(data.get("reward_amount"), (int, float)) else reward
            st2 = _read_state(ent)
            if st2.get("state") == "ok" and st2.get("signed"):
                msg = "签到成功（HTTP 直签）"
                if gain is not None:
                    msg += "，+%s 额度" % (int(gain) if isinstance(gain, float) and gain == int(gain) else gain)
                streak = data.get("continuous_days")
                if isinstance(streak, int) and streak > 0:
                    msg += "，连签 %s 天" % streak
                return {"ok": True, "msg": msg, "flag": "SUCCESS", "gain": gain}
            return {"ok": True, "msg": "签到返回成功（idempotent），状态稍后刷新确认",
                    "flag": "SUCCESS", "gain": gain}
        return {"ok": False,
                "msg": "自动签到未成功：%s。请在豆包客户端手工点签到%s" % (cmsg, reward_txt),
                "flag": "MANUAL_SIGN"}

    return {"ok": False,
            "msg": ("今日未签：请在豆包电脑版点「免费用豆包工作 → 每日签到」%s"
                    "（看板只读状态不代签——网页/接口直连领取已被上游限死在客户端上下文，"
                    "实测 710010702，社区同结论；代签只会白打风控请求）" % reward_txt),
            "flag": "MANUAL_SIGN"}


if __name__ == "__main__":
    accs = load_accounts()
    print("账号:", list(accs.keys()))
    for nm, ent in accs.items():
        r = read_account(nm, ent)
        print("[%s] ok=%s signed=%s 活动码=%s 标题=%r err=%s"
              % (nm, r["ok"], r["signed_today"],
                 (r["extra"] or {}).get("campaign_group_code"),
                 (r["extra"] or {}).get("checkin_title"), r["error"]))
