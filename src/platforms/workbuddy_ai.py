# -*- coding: utf-8 -*-
r"""
WorkBuddy 国际版（workbuddy.ai）· 看板平台适配器
═════════════════════════════════════════════════════════════════════════
协议（2026-10-16 本机实测打通）：

  凭据    %LOCALAPPDATA%\CodeBuddyExtension\Data\Public\auth\workbuddy-desktop-ai.info
          5.6.2+ 的 accessToken/refreshToken 是 {"$wbEncrypted":1,"envelope":...} 信封
          （AES-256-GCM，keyId=9127dea1b44020a7）。密钥不落盘，由客户端运行时持有：
          ELECTRON_RUN_AS_NODE=1 WorkBuddy.exe -e "<loggerGet JS>" 取 atRestSecretKey，
          key = sha256(secret字符串)，keyId = sha256(key)[:16]（与信封自报 keyId 对账），
          AAD = "WB-AAD\\0" | 01 | u32len("WBEV1") | u32len("sym-v1") | u32(suite)
                | u32len(keyId) | 02 | 00 | 00
          （协议还原自 github AstbReal/dailyAutoCheck codes/workbuddy/at_rest.py，
            与 lyston11/Buddy2api wb_at_rest.py 交叉验证一致）
  chat    POST https://www.workbuddy.ai/v2/chat/completions
          恒流式 SSE（非流式 11101）；messages 首条必须是 system（11128 通道校验）；
          头：Authorization Bearer + X-Domain/X-Product:SaaS/X-Env-ID/X-IDE-*(VSCode)
              + X-Conversation-ID/X-Request-ID 等（github wnddd839/buddy-proxy
              internal/provider/client.go BuildProtocolDirectHeaders 还原）
          响应：标准 OpenAI chat.completion.chunk（含 usage.reasoning_content）
  模型    GET /v3/config → data.models[]（id/credits 倍率/maxInputTokens）
  刷新    POST /v2/plugin/auth/token/refresh，头 X-Refresh-Token（国内版同款路径、
          国际域名）。⚠ RT ≈359 天月抛性质、非一次性轮换，但刷新会返回新 RT——
          必须落盘保存，防「他处刷新顶掉」（MiniMax 教训）
  积分    POST /v2/billing/meter/get-user-resource → data.Response.Data.Accounts[]
          每条一个积分包（CapacityRemain/CapacitySize/CycleEndTime）

国内版与 国际版并存：auth 目录下 workbuddy-desktop.info（国内，明文）与
workbuddy-desktop-ai.info（国际，信封）是两套独立账号，本适配器只管国际版。
"""
import base64
import hashlib
import json
import os
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning
requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

try:
    import cred_store
except ImportError:
    cred_store = None

PLATFORM = "workbuddy_ai"
LABEL = "WorkBuddy 国际版"
# 国际版没有国内版那套「派猫/抽奖」任务体系：
#   · checkin —— 每日签到（官方活动接口，活动未开启时正常跳过，不视为失败）
#   · chat    —— 每日活跃（免费模型发一条最小对话；官方「每日活跃奖励 30 积分」
#                认定标准是当天有对话，社区实测靠这条轻量会话到账）
TASKS = [{"key": "checkin", "label": "每日签到", "daily": True},
         {"key": "chat", "label": "每日活跃", "daily": True}]

BASE = "https://www.workbuddy.ai"
EP_CHAT = "/v2/chat/completions"
EP_REFRESH = "/v2/plugin/auth/token/refresh"
EP_RESOURCE = "/v2/billing/meter/get-user-resource"
EP_CONFIG = "/v3/config"
# 每日签到（2026-10-27 从客户端 app.asar 还原，接口名 checkin-activity-status/daily-checkin）：
# 只有「签到活动」开启时才有积分可领；国际版当前常态是 active=false（活动未开启）。
EP_CHECKIN_STATUS = "/v2/billing/meter/checkin-activity-status"
EP_CHECKIN_CLAIM = "/v2/billing/meter/daily-checkin"
# 每日活跃（官方口径：当日由 WorkBuddy/CodeBuddy **客户端**发起有效对话/任务才算活跃，
# 网页端与第三方 API 调用不计入；奖励次日以 30 分 Bonus Pack 自动到账，无手动领取接口）。
# 社区（L0NE-6/WorkBuddy-Daily v3.0.8、workbuddy2api #436）实测到的两条可编程链路：
#   · POST /v2/report                     桌面端 chat_request_send 事件 → 点亮成长中心连登
#   · POST /console/as/conversations/     网页通道建会话 → 上游「当日活跃」计数只认这一发
EP_REPORT = "/v2/report"
EP_STREAK = "/activity/growth/streak"
EP_WEB_CONV = "/console/as/conversations/"
WEB_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36")
# 桌面协议直连版本号（buddy-proxy internal/config 默认值；版本过旧可能被通道校验拦）
IDE_VERSION = "1.119.0"
PRODUCT_VERSION = "4.9.29177644"

AUTH_DIR = os.path.join(os.environ.get("LOCALAPPDATA", ""), "CodeBuddyExtension",
                        "Data", "Public", "auth")
AUTH_FILE_AI = os.path.join(AUTH_DIR, "workbuddy-desktop-ai.info")
# 客户端 exe 候选（取 atRestSecretKey 用；WORKBUDDY_EXE 环境变量可覆盖）
EXE_CANDIDATES = [
    os.environ.get("WORKBUDDY_EXE", ""),
    r"E:\WorkBuddy\WorkBuddy.exe",
    os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "WorkBuddy", "WorkBuddy.exe"),
    os.path.join(os.environ.get("PROGRAMFILES", ""), "WorkBuddy", "WorkBuddy.exe"),
]
LOGGER_GET_JS = (
    "const b=process._linkedBinding('electron_browser_workbuddy_storage');"
    "const p=b.loggerGet();process.stdout.write(typeof p==='string'?p:JSON.stringify(p));"
)

# ── 凭据文件 ──
if cred_store:
    ACCOUNTS_FILE = cred_store.data_dir.path("workbuddy_ai_accounts.json")
else:
    ACCOUNTS_FILE = os.path.join(ROOT, "workbuddy_ai_accounts.json")


def _jwt_payload(tok):
    try:
        seg = (tok or "").split(".")[1]
        return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))
    except Exception:
        return {}


# ══════════════════ 信封解密（$wbEncrypted） ══════════════════
def _b64d(s):
    return base64.b64decode(s + "=" * (-len(s) % 4))


def _build_field_aad(key_id, suite):
    """字段帧 AAD，逐字段复刻官方 buildAuthenticatedContextAad。"""
    def lp(t):
        raw = t.encode("utf-8")
        return struct.pack(">I", len(raw)) + raw
    return b"".join([b"WB-AAD\0", b"\x01", lp("WBEV1"), lp("sym-v1"),
                     struct.pack(">I", int(suite)), lp(key_id), b"\x02\x00\x00"])


def _client_secret_key(exe=None):
    """从运行中的客户端二进制取 atRestSecretKey（密钥不落盘，只能现取）。"""
    cands = [exe] if exe else [e for e in EXE_CANDIDATES if e]
    last_err = "无可执行文件"
    for exe in cands:
        if not exe or not os.path.exists(exe):
            continue
        env = dict(os.environ)
        env["ELECTRON_RUN_AS_NODE"] = "1"
        try:
            r = subprocess.run([exe, "-e", LOGGER_GET_JS], capture_output=True,
                               text=True, encoding="utf-8", errors="replace",
                               env=env, timeout=60)
        except (OSError, subprocess.SubprocessError) as e:
            last_err = str(e)[:90]
            continue
        if r.returncode != 0 or not r.stdout.strip():
            last_err = "exit=%s %s" % (r.returncode, (r.stderr or "").strip()[:80])
            continue
        try:
            payload = json.loads(r.stdout)
        except ValueError:
            last_err = "密钥载荷非 JSON（客户端版本可能变化）"
            continue
        secret = str(payload.get("atRestSecretKey") or "").strip()
        if secret:
            return secret, exe
        last_err = "载荷中无 atRestSecretKey"
    raise RuntimeError("取解密密钥失败（须本机装有并登录 WorkBuddy AI 客户端）：%s" % last_err)


def _derive_key(secret):
    key = hashlib.sha256(secret.encode("utf-8")).digest()
    return key, hashlib.sha256(key).hexdigest()[:16]


def decrypt_field(wrapper, secret_key):
    """解开 {"$wbEncrypted":1,"envelope":...} 字段信封，返回明文。keyId 不符即报错。"""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # 延迟导入
    if not (isinstance(wrapper, dict) and wrapper.get("$wbEncrypted") == 1):
        return str(wrapper or "")
    env = json.loads(_b64d(wrapper["envelope"]))
    key, kid = _derive_key(secret_key)
    declared = env.get("keyId")
    if declared != kid:
        raise ValueError("keyId 不匹配：信封 %s / 本地密钥派生 %s" % (declared, kid))
    plain = AESGCM(key).decrypt(_b64d(env["nonce"]),
                                _b64d(env["ciphertext"]) + _b64d(env["authTag"]),
                                _build_field_aad(declared, env.get("suite") or 1))
    return plain.decode("utf-8")


def import_from_client():
    """扫描 auth 目录里的国际版登录态并解密。
    返回 {显示名: ent}；ent 含 token/refresh_token/user_id/expires_at/domain。"""
    secret, exe = _client_secret_key()
    cands = []
    if os.path.isfile(AUTH_FILE_AI):
        cands.append(AUTH_FILE_AI)
    # 兜底：扫全部 *.info，认 auth.domain=www.workbuddy.ai 的（多账号/异名文件）
    try:
        for fn in sorted(os.listdir(AUTH_DIR)):
            p = os.path.join(AUTH_DIR, fn)
            if fn.endswith(".info") and p not in cands and os.path.isfile(p):
                try:
                    if (json.load(open(p, encoding="utf-8")).get("auth") or {}).get("domain") \
                            == "www.workbuddy.ai":
                        cands.append(p)
                except Exception:
                    continue
    except OSError:
        pass
    if not cands:
        return {}, "未找到国际版登录态文件（%s）" % AUTH_FILE_AI
    out, seen = {}, set()
    for p in cands:
        try:
            d = json.load(open(p, encoding="utf-8"))
        except Exception as e:
            continue
        auth = d.get("auth") or {}
        try:
            tok = decrypt_field(auth.get("accessToken") or {}, secret)
            rt = decrypt_field(auth.get("refreshToken") or {}, secret)
        except Exception as e:
            return {}, "信封解密失败（%s）：%s" % (os.path.basename(p), str(e)[:80])
        if not tok.startswith("ey"):
            continue
        pl = _jwt_payload(tok)
        uid = str(pl.get("sub") or "")
        if uid in seen:
            continue
        seen.add(uid)
        email = str(pl.get("preferred_username") or d.get("account", {}).get("username") or "")
        nm = "WB国际·" + (email.split("@")[0][-8:] or uid[-6:])
        exp = pl.get("exp")
        ent = {"token": tok, "refresh_token": rt, "user_id": uid,
               "domain": "www.workbuddy.ai", "auth_file": os.path.basename(p),
               "imported_from_client": True}
        if exp:
            import datetime
            ent["expires_at"] = datetime.datetime.fromtimestamp(exp).strftime("%Y-%m-%d %H:%M")
        out[nm] = ent
    return out, ("已从客户端解密国际版登录态 %d 个账号（密钥取自 %s）"
                 % (len(out), os.path.basename(exe)))


# ══════════════════ 统一接口（OCP） ══════════════════
def load_accounts():
    """凭据文件条目 {键名: ent}。"""
    d = cred_store.read_json(ACCOUNTS_FILE, {}) if cred_store else {}
    out = {str(k): v for k, v in d.items() if isinstance(v, dict) and v.get("token")}
    # 昵称预热（内存，不落盘）：Keycloak JWT 的 name 声明
    for _nm, _ent in out.items():
        if not _ent.get("nickname"):
            _pl = _jwt_payload(_ent.get("token") or "") or {}
            _n = str(_pl.get("name") or _pl.get("nickname") or "").strip()
            if _n:
                _ent["nickname"] = _n
    return out


def save_accounts(d):
    """原子加密落盘（凭据字段自动 DPAPI 加密）。"""
    if cred_store:
        with cred_store.locked(ACCOUNTS_FILE):
            cred_store.write_json(ACCOUNTS_FILE, d)
    else:
        import tempfile
        with open(ACCOUNTS_FILE, "w", encoding="utf-8") as fh:
            json.dump(d, fh, ensure_ascii=False, indent=1)


def update_entry(name, ent):
    """更新单个账号条目并落盘（刷新 token 后调用，防 RT 轮换断链）。"""
    accs = load_accounts()
    key = None
    for k, v in accs.items():
        if k == name or str(v.get("user_id")) == str(ent.get("user_id")):
            key = k
            break
    if key is None:
        return False
    merged = dict(accs[key])
    merged.update(ent)
    accs[key] = merged
    save_accounts(accs)
    return True


def expired(ent):
    """AT JWT exp 判断：True 过期 / False 有效 / None 无 exp（无法判定）。"""
    exp = _jwt_payload((ent or {}).get("token") or "").get("exp")
    if not exp:
        return None
    return exp < time.time() + 60      # 1 分钟提前量


def refresh(ent):
    """RT 换新 AT。成功返回 (新AT, 新RT)；失败返回 (None, err)。"""
    s = requests.Session()
    s.trust_env = False
    try:
        r = s.post(BASE + EP_REFRESH, json={}, timeout=20, verify=False,
                   headers={"X-Refresh-Token": (ent or {}).get("refresh_token") or "",
                            "X-Auth-Refresh-Source": "plugin",
                            "Content-Type": "application/json"})
        d = r.json()
        inner = d.get("data") or {}
        if r.status_code == 200 and d.get("code") == 0 and inner.get("accessToken"):
            return inner["accessToken"], (inner.get("refreshToken") or ent.get("refresh_token"))
        return None, "HTTP%s %s" % (r.status_code, str(d.get("msg") or r.text)[:80])
    except Exception as e:
        return None, str(e)[:80]
    finally:
        try:
            s.close()
        except Exception:
            pass


def ensure_token(ent, name=""):
    """反代/读状态热路径：AT 有效直接用；过期用 RT 刷新并落盘（防轮换断链）。"""
    tok = (ent or {}).get("token") or ""
    if expired(ent) is False:
        return tok
    if not (ent or {}).get("refresh_token"):
        return tok      # 无 RT 只能硬试
    at, rt2 = refresh(ent)
    if not at:
        return tok      # 刷新失败用旧 AT 硬试（可能仍有效）
    ent["token"] = at
    if rt2 and rt2 != ent.get("refresh_token"):
        ent["refresh_token"] = rt2
    ent["expires_at"] = time.strftime("%Y-%m-%d %H:%M", time.localtime(
        _jwt_payload(at).get("exp") or time.time() + 28 * 86400))
    if name:
        try:
            update_entry(name, dict(ent))
        except Exception:
            pass
    return at


def _uid_of(tok):
    return str(_jwt_payload(tok).get("sub") or "")


def checkin_status(ent, tok=None):
    """每日签到活动状态（官方 POST /v2/billing/meter/checkin-activity-status）。

    返回规范化 dict；网络/鉴权失败返回 None（调用方按「未知」处理，不硬判失败）。
    国际版当前常态 active=False（活动未开启），不是错误。
    """
    tok = tok or ensure_token(ent)
    if not tok:
        return None
    try:
        s = requests.Session(); s.trust_env = False
        try:
            r = s.post(BASE + EP_CHECKIN_STATUS, json={}, headers=_headers(tok),
                       timeout=15, verify=False)
            if r.status_code != 200:
                return None
            d = r.json()
        finally:
            try:
                s.close()
            except Exception:
                pass
        if d.get("code") != 0 or not isinstance(d.get("data"), dict):
            return None
        t = d["data"]
        return {"active": bool(t.get("active")),
                "today_checked_in": bool(t.get("today_checked_in")),
                "streak_days": int(t.get("streak_days") or 0),
                "daily_credit": int(t.get("daily_credit") or 0),
                "today_credit": int(t.get("today_credit") or 0),
                "is_streak_day": bool(t.get("is_streak_day")),
                "next_streak_day": int(t.get("next_streak_day") or 0),
                "streak_bonus_days": int(t.get("streak_bonus_days") or 0),
                "streak_bonus_credit": int(t.get("streak_bonus_credit") or 0),
                "total_credits": int(t.get("total_credits") or 0),
                "start_time": str(t.get("start_time") or ""),
                "end_time": str(t.get("end_time") or ""),
                "activity_name": str(t.get("activity_name") or "")}
    except Exception:
        return None


def claim_checkin(ent, tok=None):
    """领取每日签到积分（官方 POST /v2/billing/meter/daily-checkin，幂等）。

    返回 (ok, msg, credit, streak_days)。
    code 10001 的两种语意：「今天已签到」= 正常幂等；「活动未开启」= 平台没活动。
    """
    tok = tok or ensure_token(ent)
    if not tok:
        return False, "凭据缺失，请从本地客户端导入", 0, 0
    try:
        s = requests.Session(); s.trust_env = False
        try:
            r = s.post(BASE + EP_CHECKIN_CLAIM, json={}, headers=_headers(tok),
                       timeout=20, verify=False)
            try:
                d = r.json()
            except Exception:
                return False, "签到返回非 JSON：%s" % (r.text or "")[:80], 0, 0
        finally:
            try:
                s.close()
            except Exception:
                pass
        if r.status_code == 200 and d.get("code") == 0 and isinstance(d.get("data"), dict):
            t = d["data"]
            return (True, "", int(t.get("credit") or 0), int(t.get("streak_days") or 0))
        msg = str(d.get("msg") or "")[:80]
        if d.get("code") == 10001 and ("已签" in msg or "already" in msg.lower()):
            return False, "今天已签到（无需重复领取）", 0, 0
        if d.get("code") == 10001 and ("未开启" in msg or "过期" in msg):
            return False, "签到活动未开启（%s）" % msg, 0, 0
        return False, "签到失败 code=%s %s" % (d.get("code"), msg), 0, 0
    except Exception as e:
        return False, "签到请求异常：%s" % str(e)[:70], 0, 0


def report_activity(ent, tok=None):
    """上报一条桌面端形状的 chat_request_send 活跃事件，并回读连登天数。

    返回 (ok, note, streak_days)。官方活动页只认「客户端发起」，这条事件是社区
    实测能点亮成长中心连登的可编程近似（workbuddy2api #436）。
    """
    tok = tok or ensure_token(ent)
    uid = _uid_of(tok)
    if not (tok and uid):
        return False, "缺少有效 token/uid，无法上报活跃", 0
    now = int(time.time() * 1000)
    cid = "wbintl-" + uuid.uuid4().hex
    ev = {"eventCode": "chat_request_send", "timestamp": now, "reportDelay": 0,
          "mode": "craft", "conversationId": cid, "requestId": cid, "inputLength": 12,
          "requestModelId": "hy4flash-free", "requestModelName": "Hy4 Flash Free",
          "isPlan": False, "isAutoExecuteTerminal": False, "isAutoModify": False,
          "codebaseEnable": False, "maxToken": 0, "maxSteps": 0, "temperature": 0,
          "maxRetries": 0, "mentionContexts": [], "knowledgeId": [], "knowledgeName": [],
          "codebaseId": "", "mentionContextCount": 0, "command": "", "expertId": "",
          "recommendId": "", "skillId": "", "skillCount": 0, "totalCount": 0,
          "fileUri": "", "presentAt": now, "traceId": "", "rootRequestId": cid,
          "parentConversationId": cid, "agentName": "default",
          "agentType": "conversation", "userId": uid}
    h = _headers(tok)
    h.update({"X-IDE-Type": "WorkBuddy", "X-IDE-Name": "WorkBuddy AI",
              "X-IDE-Version": PRODUCT_VERSION, "X-Product": "WorkBuddy AI"})
    try:
        s = requests.Session(); s.trust_env = False
        try:
            r = s.post(BASE + EP_REPORT, headers=h, json=[ev], timeout=25, verify=False)
            d = r.json()
            if r.status_code != 200 or d.get("code") not in (0, None):
                return False, "上报失败 HTTP%s code=%s" % (r.status_code, d.get("code")), 0
            days = 0
            try:
                r2 = s.get(BASE + EP_STREAK, headers=h, timeout=20, verify=False)
                days = int((((r2.json() or {}).get("data") or {}).get("streak") or {}).get("days") or 0)
            except Exception:
                pass
        finally:
            try:
                s.close()
            except Exception:
                pass
    except Exception as e:
        return False, "上报异常：%s" % str(e)[:70], 0
    if days:
        return True, "活跃已上报（连登 %d 天）" % days, days
    return True, "活跃已上报", 0


def web_conversation(ent, tok=None, models=None):
    """网页通道建一条带 prompt 的会话（上游「当日活跃」计数只认这一发）。

    免费模型链逐个试；返回 (ok, note)。
    """
    tok = tok or ensure_token(ent)
    uid = _uid_of(tok)
    if not (tok and uid):
        return False, "缺少有效 token/uid，无法建网页会话"
    h = {"Content-Type": "application/json",
         "Accept": "application/json, text/plain, */*",
         "User-Agent": WEB_UA, "Origin": BASE, "Referer": BASE + "/app",
         "Authorization": "Bearer " + tok, "X-User-Id": uid}
    last = ""
    for m in (models or WBAI_FREE_ORDER):
        try:
            s = requests.Session(); s.trust_env = False
            try:
                r = s.post(BASE + EP_WEB_CONV, headers=h,
                           json={"prompt": "Hi", "model": m,
                                 "conversationOrigin": "workbuddy-app",
                                 "plugins": [{"name": "weixinpay",
                                              "marketplace": "codebuddy-builtin"}]},
                           timeout=40, verify=False)
                d = r.json()
                data = d.get("data") if isinstance(d.get("data"), dict) else {}
                if r.status_code == 200 and d.get("code") in (0, None) and data.get("id"):
                    return True, "网页会话已建（%s）" % m
                last = "HTTP%s code=%s" % (r.status_code, d.get("code"))
            finally:
                try:
                    s.close()
                except Exception:
                    pass
        except Exception as e:
            last = str(e)[:70]
    return False, "网页会话建失败：%s" % (last or "模型链全部未成功")


def _headers(tok, stream=False):
    """桌面协议直连头（buddy-proxy BuildProtocolDirectHeaders 还原）。"""
    h = {"Authorization": "Bearer " + tok,
        "Content-Type": "application/json",
        "Accept": "text/event-stream" if stream else "application/json, text/plain, */*",
        "X-Requested-With": "XMLHttpRequest",
        "X-Agent-Intent": "craft",
        "X-IDE-Type": "VSCode", "X-IDE-Name": "VSCode", "X-IDE-Version": IDE_VERSION,
        "X-Domain": BASE, "X-Product": "SaaS", "X-Product-Version": PRODUCT_VERSION,
        "X-Env-ID": "production", "X-User-Id": _uid_of(tok),
        "User-Agent": "VSCode/%s WorkBuddy/%s" % (IDE_VERSION, PRODUCT_VERSION),
    }
    return h


# ══════════════════ 模型目录 ══════════════════
CATALOG_TTL = 900
_cat_lock = threading.Lock()
_catalog = {"ts": 0.0, "models": [], "promos": [], "trial": None}
# 模型目录按账号分键：/v3/config 的 models 是「这个号能看见的行」，
# 试用号与正式号不一样（2026-10-20 实测：lpc1013 的目录 28 行、没有 hy4-preview-f，
# 15149378 是 31 行有它）。全局单份会被后刷新的号覆盖 ⇒ 前一个号的免费行整条消失，
# /v1/models 也就跟着少一个接口。promos/trial 仍是平台级（所有号同一张活动表）。
_catalog_by_acct = {}     # uid -> {"ts": epoch, "models": [...]}
# promos: [{model, until(epoch s), days_left, note}] —— modelPromotions 里「限免中」的活动（过滤未开始/已结束）
# trial:  ModelTrialBanner 首条 {model, target, days} —— 14 天限免特殊模型
# trial_starts: 每账号的首次使用时间（epoch s，/v2/user-asset/portrait；与官方客户端同源）。
#   必须按账号缓存：全局单份会被后刷新的账号覆盖，两个号就会显示同一天数（2026-10-20 修）。
_trial_starts = {}      # uid -> {"ts": 拉取时刻, "val": epoch 或 None}


def _parse_iso_ts(s):
    """ISO8601（含 +08:00 时区）→ epoch 秒；失败 None。"""
    if not s:
        return None
    try:
        import datetime
        return datetime.datetime.fromisoformat(s).timestamp()
    except Exception:
        return None


def gw_models(ent, force=False):
    """/v3/config 模型列表 + 限免活动 + 试用横幅（TTL 缓存）。模型返回 [{id, credit, ctx}, ...]；失败回退缓存。

    models 按账号缓存（目录里能看见哪些行是账号属性），promos/trial 仍平台级共享。
    """
    now = time.time()
    uid = _acct_key(ent)
    if uid:
        with _cat_lock:
            c = _catalog_by_acct.get(uid)
            if not force and c and c["models"] and now - c["ts"] < CATALOG_TTL:
                return c["models"]
    with _cat_lock:
        if not force and _catalog["models"] and now - _catalog["ts"] < CATALOG_TTL \
                and not uid:
            return _catalog["models"]
    models, promos, trial = [], [], None
    try:
        s = requests.Session(); s.trust_env = False
        try:
            r = s.get(BASE + EP_CONFIG, headers=_headers(ent.get("token") or ""),
                      timeout=25, verify=False)
            data = (r.json().get("data") or {}) if r.status_code == 200 else None
        finally:
            try:
                s.close()
            except Exception:
                pass
        if data is not None:
            for m in (data.get("models") or []):
                mid = str(m.get("modelId") or m.get("id") or "").strip()
                if not mid:
                    continue
                models.append({"id": mid,
                               "credit": str(m.get("credits") or "").strip(),
                               "ctx": int(m.get("maxInputTokens") or m.get("maxAllowedSize") or 0)})
            # 限免活动：enabled 且 当前时间落在 [validFrom, validUntil) 内才算「限免中」
            for p in (data.get("modelPromotions") or []):
                if not p.get("enabled"):
                    continue
                sch = p.get("schedule") or {}
                vf = _parse_iso_ts(sch.get("validFrom"))
                vu = _parse_iso_ts(sch.get("validUntil"))
                if vu is None or now >= vu or (vf is not None and now < vf):
                    continue
                note = str((p.get("hover") or {}).get("textZh") or "").strip()
                for mid in (p.get("modelIds") or []):
                    promos.append({"model": str(mid),
                                   "until": vu,
                                   "days_left": max(0, int((vu - now) // 86400)),
                                   "note": note[:70]})
            promos.sort(key=lambda x: (x["days_left"], x["model"]))
            # 试用横幅：14 天限免特殊模型（起点=服务端首次使用时间，官方客户端同源接口）
            banners = (((data.get("productFeaturesConfig") or {}).get("ModelTrialBanner")) or {}).get("banners") or []
            if banners:
                b = banners[0]
                try:
                    trial = {"model": str(b.get("modelId") or ""),
                             "target": str(b.get("targetModelId") or ""),
                             "days": int(b.get("trialDays") or 14),
                             "key": str(b.get("firstUseTimeKey") or "")}
                except (TypeError, ValueError):
                    trial = None
            # 试用起点按账号拉取（_trial_start_of），不在这里做：目录是平台级缓存，
            # 起点是账号级数据，混在一起必然串号。
    except Exception:
        pass
    with _cat_lock:
        if models:
            _catalog.update(ts=now, models=models)
            if uid:
                _catalog_by_acct[uid] = {"ts": now, "models": models}
        if promos or trial:
            old = _catalog.get("trial") or {}
            _catalog.update(promos=promos, trial=trial)
            # 试用活动换了（换模型/换 firstUseTimeKey）→ 旧的账号起点作废
            if (old.get("key"), old.get("model")) != \
                    ((trial or {}).get("key"), (trial or {}).get("model")):
                _trial_starts.clear()
        if uid and _catalog_by_acct.get(uid):
            return _catalog_by_acct[uid]["models"]
        return _catalog["models"]


def gw_models_all(force=False):
    """池内所有账号能看见的模型行的并集（按 id 去重，保留首个倍率）。

    /v1/models 与面板下拉用它：单看一个号的目录会少掉别的号才有的免费行
    （lpc1013 看不见 hy4-preview-f，用它当全集就少一个接口）。
    """
    out, seen = [], set()
    for _nm, ent in load_accounts().items():
        try:
            for m in gw_models(ent, force=force) or []:
                mid = str((m or {}).get("id") or "")
                if mid and mid not in seen:
                    seen.add(mid)
                    out.append(m)
        except Exception:
            continue
    return out


def _acct_key(ent):
    """账号稳定标识：user_id 优先，其次 JWT sub，最后 token 指纹。"""
    key = str((ent or {}).get("user_id") or "").strip() \
        or _uid_of((ent or {}).get("token") or "")
    if not key:
        key = hashlib.sha1(str((ent or {}).get("token") or "").encode()).hexdigest()[:16]
    return key


def _fetch_trial_start(ent, trial):
    """GET /v2/user-asset/portrait?keys=<firstUseTimeKey> → epoch 秒；失败 None。"""
    key = str((trial or {}).get("key") or "")
    if not key:
        return None
    try:
        s = requests.Session(); s.trust_env = False
        try:
            rp = s.get(BASE + "/v2/user-asset/portrait",
                       headers=_headers(ent.get("token") or ""),
                       params={"keys": key}, timeout=15, verify=False)
            pj = rp.json() if rp.status_code == 200 else {}
        finally:
            try:
                s.close()
            except Exception:
                pass
        items = ((pj.get("data") or {}).get("items") or {})
        raw = items.get(key)
        return float(raw) if raw else None
    except Exception:
        return None


def _trial_start_of(ent, force=False):
    """该账号的试用起点（epoch s；未开始/取不到 None）。按账号 TTL 缓存。

    成功值缓存 CATALOG_TTL；失败/未开始只缓存 60s，网络恢复后能尽快纠正。
    """
    with _cat_lock:
        trial = dict(_catalog["trial"]) if _catalog["trial"] else None
    if not trial:
        return None
    key = _acct_key(ent)
    now = time.time()
    with _cat_lock:
        c = _trial_starts.get(key)
        if c and not force:
            ttl = CATALOG_TTL if c["val"] is not None else 60
            if now - c["ts"] < ttl:
                return c["val"]
    val = _fetch_trial_start(ent, trial)
    with _cat_lock:
        _trial_starts[key] = {"ts": time.time(), "val": val}
    return val


def promo_state(ent):
    """返回 (promos, trial, trial_start)。触发目录刷新（有 TTL 缓存，不额外打请求）。
    promos 是平台级活动（所有账号同一到期日，天数相同是正常的）；
    trial_start 是账号级数据，按 user_id 分开缓存。"""
    try:
        gw_models(ent)
    except Exception:
        pass
    with _cat_lock:
        promos = list(_catalog["promos"])
        trial = (_catalog["trial"] and dict(_catalog["trial"]))
    return promos, trial, _trial_start_of(ent)


def _model_ids(ent):
    return [m["id"] for m in gw_models(ent)]


# 低价行的展示顺序＝auto 链的顺序（与 openai_proxy.WBAI_AUTO_CHAIN 同义，
# 这里独立写死：平台模块不该反向依赖反代模块）。
# 2026-11-18：旧四个免费行限免到期下线，换成当前实测低价行。
WBAI_FREE_ORDER = ["hy4flash-free", "hy4flash", "gpt-6-luna",
                   "glm-5.3-flash", "minimax-m3.1-flash"]


def is_free_credit(m):
    """目录行 credits 形如 'x0.00' / 'x0.29' / 'x0.34 credits'；只有明确 0 才算免费。
    空串/'-' 是未知倍率（Auto 档），不当免费模型用。"""
    c = str((m or {}).get("credit") or "").strip().lower().lstrip("x")
    if not c or c == "-":
        return False
    try:
        return float(c.split()[0]) == 0.0
    except (ValueError, IndexError):
        return False


def note_trial_use(name, ent, model):
    """试用模型（ModelTrialBanner.modelId）首次使用时在凭据条目落盘 trial_start。
    官方把起点存在客户端内部（firstUseTimeKey），服务端不可读——看板以自己观测到的
    首次使用为准（经反代或看板任务）。重复调用幂等；失败静默（不影响对话主链路）。"""
    try:
        if not name or not model or ent.get("trial_start"):
            return
        try:
            gw_models(ent)
        except Exception:
            pass
        with _cat_lock:
            trial = (_catalog["trial"] and dict(_catalog["trial"]))
        tm = ((trial or {}).get("model") or "").strip()
        hit = (tm and str(model).strip() == tm) or \
              (not tm and str(model).strip().startswith("hy4-preview"))  # config 拉取失败时按当前已知试用模型兜底
        if hit:
            ent["trial_start"] = time.strftime("%Y-%m-%d %H:%M", time.localtime())
            update_entry(name, dict(ent))
    except Exception:
        pass


# ══════════════════ 反代 chat（SSE 透传） ══════════════════
CHAT_TIMEOUT = (15, 600)


def chat_stream(ent, openai_body, name=None):
    """调国际版 /v2/chat/completions，返回 SSE 行迭代器。
    上游约束：恒流式（11101）；messages 首条必须 system（11128）。
    OpenAI body 里的非流式参数上游不支持的字段剥掉防 400。
    name 传入时：试用模型首次使用会落盘 trial_start（14 天限免倒计时起点）。"""
    tok = ensure_token(ent)
    b = dict(openai_body)
    note_trial_use(name, ent, str(b.get("model") or ""))
    for k in ("stream_options", "user", "logit_bias", "logprobs", "top_logprobs",
              "n", "presence_penalty", "frequency_penalty", "seed",
              "response_format", "stop"):
        b.pop(k, None)
    b["stream"] = True
    b["stream_options"] = {"include_usage": True}
    # 11128 通道校验：首条必须 system。客户端没发 system 就补一条极简的。
    msgs = b.get("messages") or []
    if not msgs or str(msgs[0].get("role") or "").lower() != "system":
        b["messages"] = [{"role": "system", "content": "You are a helpful assistant."}] + msgs
    conv_id, msg_id = uuid.uuid4().hex, uuid.uuid4().hex
    hdr = _headers(tok, stream=True)
    hdr.update({"X-Conversation-ID": conv_id, "X-Conversation-Request-ID": msg_id,
                "X-Conversation-Message-ID": msg_id, "X-Request-ID": msg_id})
    url = BASE + EP_CHAT
    r = requests.post(url, headers=hdr, data=json.dumps(b, ensure_ascii=False).encode("utf-8"),
                      timeout=CHAT_TIMEOUT, verify=True, stream=True,
                      proxies={"http": None, "https": None})
    if r.status_code >= 400:
        # stream=True 已建立连接：错误体读完后必须 close，否则响应对象无引用者、
        # 连接只能等 GC 回收（2026-12-22 补，同 lingxi/workbuddy 的写法）。
        try:
            txt = r.text[:300]
        except Exception:
            txt = ""
        try:
            r.close()
        except Exception:
            pass
        raise UpstreamErr(r.status_code, txt)
    r.encoding = "utf-8"     # 上游 SSE 无 charset，防中文乱码（workbuddy.py 同款坑）
    it = r.iter_lines(decode_unicode=True)

    def _closing():
        # 包一层：流耗尽/被 close 时立即关闭 Response（CodeArts / officeace 同款坑，
        # 2026-12-22 补）：裸 iter_lines 无引用者 close → 只能等 GC 回收。
        try:
            for ln in it:
                yield ln
        finally:
            try:
                it.close()
            except Exception:
                pass
            try:
                r.close()
            except Exception:
                pass
    return _closing()


class UpstreamErr(Exception):
    """(status, message) 形状的上游错误，proxy.relay 里转 OpenAI 错误 JSON。"""

    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


# ══════════════════ 看板读状态 ══════════════════
def _parse_resource(d):
    """data.Response.Data.Accounts[] → packages。国际版每条 Account 即一个积分包。"""
    accs = (((d or {}).get("Response") or {}).get("Data") or {}).get("Accounts") or []
    pkgs, total, remain = [], 0, 0
    for a in accs:
        try:
            amt = float(a.get("CapacitySize") or 0)
            rem = float(a.get("CapacityRemain") or 0)
        except (TypeError, ValueError):
            continue
        if amt <= 0:
            continue
        total += amt
        remain += rem
        pkgs.append({"name": str(a.get("PackageName") or "积分包")[:24],
                     "amount": amt, "remain": rem,
                     "used": max(0.0, amt - rem),
                     "end": str(a.get("CycleEndTime") or a.get("ExpiredTime") or "")[:19]})
    return pkgs, remain, total


def _acct_usage_today(name):
    """反代自记账（proxy_usage.json 的 __acct 嵌套）里本账号今天的各模型用量。
    结构：__acct -> "wbai/<号名>" -> {日期: {model: {calls, pt, ct}}}。
    失败返回 {}（用量展示是尽力而为，不影响账号卡片）。"""
    try:
        try:
            from .. import data_dir as _dd
        except ImportError:
            import data_dir as _dd
        for p in _dd.candidates("proxy_usage.json"):
            if not os.path.exists(p):
                continue
            d = json.load(open(p, encoding="utf-8"))
            inner = (d.get("__acct") or {}).get("wbai/%s" % name) or {}
            today = inner.get(time.strftime("%Y-%m-%d")) or {}
            # 反代记账用的是客户端原始模型名（带 wb: 前缀），卡片按裸模型名查；
            # 不归一化会导致「今日调用次数」恒为 0（2026-10-20 修）。
            out = {}
            for k, v in today.items():
                if not isinstance(v, dict):
                    continue
                kk = str(k)
                low = kk.lower()
                for pre in ("wb:", "tb:", "codearts:", "teleagent:", "officeace:", "oa:"):
                    if low.startswith(pre):
                        kk = kk[len(pre):]
                        break
                out[kk] = v
            return out
    except Exception:
        pass
    return {}


def read_account(name, ent):
    """看板卡片数据：积分包 + 到期日。"""
    try:
        tok = ensure_token(ent, name=name)
    except Exception as e:
        tok = (ent or {}).get("token") or ""
    if not tok:
        return {"name": name, "ok": False, "error": "凭据缺失，请从本地客户端导入",
                "level": "?", "energy": None, "streak_days": None,
                "signed_today": False, "credits": {"remain": 0, "total": 0, "used": 0},
                "packages": [], "buddy": {"state": "unknown"}}
    s = requests.Session(); s.trust_env = False
    s.headers.update(_headers(tok))
    try:
        r = s.post(BASE + EP_RESOURCE, json={}, timeout=25, verify=False)
        d = r.json()
        if r.status_code == 200 and d.get("code") == 0:
            pkgs, remain, total = _parse_resource(d.get("data"))
            # 即将到期提醒：30 天内到期的积分包数量
            expiring = sum(1 for p in pkgs if p["end"] and p["end"] < time.strftime(
                "%Y-%m-%d", time.localtime(time.time() + 30 * 86400)) and p["remain"] > 0)
            # 限免活动倒计时（服务端权威日期）+ 14 天试用剩余（起点=服务端首次使用，客户端同源）
            now = time.time()
            _pl = _jwt_payload(tok) or {}
            ex = {"email": (_pl.get("preferred_username") or ""),
                  # 昵称（Keycloak 的 name 声明，实测「鹏程 李」）：卡片第一行用它
                  "nickname": str(_pl.get("name") or _pl.get("nickname") or "").strip(),
                  "expiring_in_30d": expiring}
            # 每日签到状态（活动未开启/接口异常 → 不写，卡片按「无签到活动」展示）
            ck = checkin_status(ent, tok)
            signed_today = False
            if ck is not None:
                signed_today = ck["today_checked_in"]
                ex["checkin"] = {"active": ck["active"],
                                 "today_checked_in": ck["today_checked_in"],
                                 "streak_days": ck["streak_days"],
                                 "daily_credit": ck["daily_credit"],
                                 "today_credit": ck["today_credit"],
                                 "end_time": ck["end_time"],
                                 "activity_name": ck["activity_name"]}
            pm, trial, tstart = promo_state(ent)
            if pm:
                ex["promos"] = [{"model": p["model"],
                                 "until": time.strftime("%Y-%m-%d", time.localtime(p["until"])),
                                 "days_left": p["days_left"]} for p in pm]
            if trial:
                t = {"model": trial["model"], "target": trial["target"], "days": trial["days"]}
                st = tstart
                src = "server"
                if st is None and ent.get("trial_start"):
                    src = "local"
                    try:
                        import datetime
                        st = datetime.datetime.strptime(
                            str(ent["trial_start"])[:16], "%Y-%m-%d %H:%M").timestamp()
                    except Exception:
                        st = None
                if st:
                    # 与客户端口径一致：最后免费日=首用日+trialDays-1（整天），到期=其后一天 00:00；
                    # 剩余天数向上取整（不足一天按一天计）。
                    import datetime
                    d0 = datetime.datetime.fromtimestamp(st).date()
                    end = datetime.datetime.combine(
                        d0 + datetime.timedelta(days=trial["days"] + 1),
                        datetime.time.min).timestamp()
                    left = max(0, int((end - now + 86399) // 86400))
                    t.update(started=True, days_left=min(left, trial["days"]),
                             start=time.strftime("%Y-%m-%d", time.localtime(st)),
                             until=time.strftime("%Y-%m-%d", time.localtime(end)),
                             src=src)
                else:
                    t.update(started=False)
                ex["trial"] = t
            # 免费模型维度（2026-10-20 改版）：面板要的是「四个免费行 × 每号各自的
            # 窗口用量」。之前只铺限免活动名单，活动一结束那一行就整条消失
            # （hy4-preview-f 10-10 到期后面板上再也看不到它，而它仍是 x0.00 行）。
            # 现在按目录倍率取 0 的行做底，活动/试用只补 days_left/until。
            usage = _acct_usage_today(name)
            pm_by_model = {p["model"]: p for p in (ex.get("promos") or [])}
            order = list(WBAI_FREE_ORDER)
            seen = set(order)
            for p in (ex.get("promos") or []):
                if p["model"] not in seen:
                    order.append(p["model"])
                    seen.add(p["model"])
            fm = []
            for mid in order:
                p = pm_by_model.get(mid) or {}
                u = usage.get(str(mid)) or {}
                fm.append({"model": str(mid),
                           "days_left": p.get("days_left"),
                           "until": p.get("until") or "",
                           "note": ("限免中" if p else ""),
                           "calls": int(u.get("calls") or 0),
                           "prompt_tokens": int(u.get("prompt_tokens") or 0),
                           "completion_tokens": int(u.get("completion_tokens") or 0)})
            tr = ex.get("trial") or {}
            if tr.get("model") and tr.get("started") and \
                    not any(x["model"] == tr["model"] for x in fm):
                u = usage.get(str(tr["model"])) or {}
                fm.append({"model": str(tr["model"]),
                           "days_left": tr.get("days_left"),
                           "until": tr.get("until") or "",
                           "note": "14 天试用",
                           "calls": int(u.get("calls") or 0),
                           "prompt_tokens": int(u.get("prompt_tokens") or 0),
                           "completion_tokens": int(u.get("completion_tokens") or 0)})
            return {"name": name, "ok": True,
                    "level": "intl",
                    "energy": None, "streak_days": None, "signed_today": signed_today,
                    "credits": {"remain": remain, "total": total,
                                "used": max(0.0, total - remain)},
                    "packages": pkgs,
                    "free_models": fm,
                    "extra": ex,
                    "buddy": {"state": "none"}}
        msg = str(d.get("msg") or r.text)[:80]
        return {"name": name, "ok": False, "error": "读积分失败：%s" % msg,
                "level": "?", "energy": None, "streak_days": None,
                "signed_today": False, "credits": {"remain": 0, "total": 0, "used": 0},
                "packages": [], "buddy": {"state": "unknown"}}
    except Exception as e:
        return {"name": name, "ok": False, "error": "网络异常：%s" % str(e)[:60],
                "level": "?", "energy": None, "streak_days": None,
                "signed_today": False, "credits": {"remain": 0, "total": 0, "used": 0},
                "packages": [], "buddy": {"state": "unknown"}}
    finally:
        try:
            s.close()
        except Exception:
            pass


def _selfcheck_models():
    """自检用的模型链：与反代 auto 链同序（免费行在前），不含付费行。

    ⚠ 2026-10-21 根因：旧实现写死 `fast-model`——那是**付费行**，两号积分包
    用完后恒回 14018「Credits exhausted」，于是看板日志把「两号都正常、
    deepseek-v4.1-flash 免费可用」误报成「对话失败/额度耗尽」。
    自检必须打反代实际会用的模型，否则结论与真实可用性无关。
    """
    try:                                   # 单一来源：反代 auto 链
        from openai_proxy import WBAI_AUTO_CHAIN as chain
        return list(chain)
    except Exception:
        return ["hy4flash-free", "hy4flash", "gpt-6-luna",
                "glm-5.3-flash", "minimax-m3.1-flash"]


def _chat_selfcheck(name, ent):
    """免费模型链发一条最小对话：既做账号可用性自检，也维持「账号有调用」。"""
    errs = []
    for model in _selfcheck_models():
        try:
            lines = chat_stream(ent, {"model": model,
                                      "messages": [{"role": "user", "content": "你好"}]},
                                name=name)
            txt = ""
            for line in lines:
                if not line.startswith("data:") or "[DONE]" in line:
                    continue
                try:
                    j = json.loads(line[5:])
                    for c in j.get("choices", []):
                        txt += (c.get("delta") or {}).get("content") or ""
                except Exception:
                    pass
                if len(txt) > 20:
                    break
            if txt.strip():
                return True, "已对话（%s 回复：%s…）" % (model, txt.strip()[:20])
            errs.append("%s：无回复内容" % model)
        except UpstreamErr as e:
            msg = str(e.message or "")[:60]
            if e.status in (401, 403):          # 账号级失效：换模型无意义，直接报
                return False, "账号鉴权失效 HTTP%s：%s" % (e.status, msg)
            errs.append("%s：HTTP%s %s" % (model, e.status, msg))
        except Exception as e:
            errs.append("%s：%s" % (model, str(e)[:50]))
    return False, ("免费模型链全部失败（%s）——多为当日免费额度耗尽，积分/付费行另计"
                   % "；".join(errs[:3]))


def run_task(name, ent, task_key):
    if task_key == "checkin":
        st = checkin_status(ent)
        if st is None:
            return {"ok": False, "msg": "签到状态查询失败（网络或接口异常）"}
        if not st["active"]:
            # 活动未开启属平台常态（社区同款结论），不算失败也不发无谓请求
            return {"ok": True, "msg": "当前没有开启的签到活动（active=false），无需签到"}
        if st["today_checked_in"]:
            return {"ok": True, "msg": "今日已签到（连续 %d 天）" % st["streak_days"]}
        ok, msg, credit, streak = claim_checkin(ent)
        if ok:
            return {"ok": True, "msg": "已签到 +%d 积分（连续 %d 天）" % (credit, streak)}
        return {"ok": False, "msg": msg}
    if task_key != "chat":
        return {"ok": False, "msg": "未知任务"}
    # 每日活跃：官方只认「客户端发起」，30 分 Bonus Pack 次日自动到账（无领取接口）。
    # 这里按社区实测跑满三条：活跃上报 → 网页会话（上游计数只认它）→ 免费模型保活。
    parts, ok_any = [], False
    ok1, n1, _days = report_activity(ent)
    ok_any = ok_any or ok1
    parts.append(("✓ " if ok1 else "✗ ") + n1)
    ok2, n2 = web_conversation(ent)
    ok_any = ok_any or ok2
    parts.append(("✓ " if ok2 else "✗ ") + n2)
    ok3, n3 = _chat_selfcheck(name, ent)
    ok_any = ok_any or ok3
    parts.append(("✓ " if ok3 else "✗ ") + n3)
    return {"ok": ok_any, "msg": "；".join(parts)}
