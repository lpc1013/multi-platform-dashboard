# -*- coding: utf-8 -*-
"""
cred_store.py —— 凭据存储层（2026-10-13 从 server.py 抽出）
═════════════════════════════════════════════════════════════════════════
职责：凭据 JSON 文件的「读 / 原子写 / 加锁 / 身份指纹 / 键名分配 / 去重落盘」。

为什么单独成模块（对应外部评审 P0-1 / P1-4）：
  server.py 原有 _write_json 是「直接 open 覆盖写」——
  ① 非原子：进程在写一半时崩溃/被杀，凭据文件变成半截 JSON，下次 read_json
     静默吞异常返回空 dict，所有账号"消失"；
  ② 无锁：server 是 ThreadingTCPServer，多线程同时 _cred_store_set 走
     读-改-写循环时，后写的整份覆盖先写的（丢账号）；
     且 allow_reuse_address=True 使 Windows 上多实例可同时 bind 8799，
     跨进程同样存在写竞争。
本模块统一加固：
  - write_json：临时文件 + fsync + os.replace（同卷原子替换，读侧永远看到完整 JSON）
  - locked()：进程内 RLock 互斥 + 跨进程文件锁（Windows msvcrt / POSIX fcntl），
    覆盖整个「读-改-写」周期；同线程可重入（OS 锁只在最外层获取，
    避免 Windows 上同进程第二个句柄锁同一文件自锁死）。
  - read_json：损坏 JSON 不再静默吞——隔离为 *.corrupt-<时间戳> 并写 stderr 留痕。
  - save_cred：键名分配 → 去重 → 写入 整周期持锁，多账号互不覆盖语义不变。

兼容约定（薄壳模式，同 oauth 一期）：
  server.py 以 `from cred_store import ... as _read_json` 保持原符号可达，
  tests/test_core.py 与 openai_proxy.py（srv.CRED_FILES / srv._read_json）零改动。
"""
import os
import sys
import json
import time
import hashlib
import threading
import contextlib

# data_dir 平铺导入（src/ 下无父包，`from .. import` 必然 ImportError；同 platforms 约定）
try:
    import data_dir
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import data_dir

# 敏感字段静态加密（DPAPI）：read/write_json 透明加解密，详见 secret_box.py
try:
    import secret_box
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import secret_box

# 统一异常体系（锁超时等存取层错误 → StorageError）
try:
    from errors import StorageError
except ImportError:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from errors import StorageError

__all__ = [
    "CRED_FILES", "IDENT_FIELDS", "DEFAULT_LABEL",
    "read_json", "write_json", "locked",
    "cred_store_set", "cred_store_remove",
    "ident_of", "wb_match", "dedupe_store", "name_tail",
    "alloc_account_name", "save_cred",
    "dumate_stable_uid", "lingxi_stable_uid",
    "doubao_stable_uid",
    "officeace_stable_uid", "ensure_identity",
]
# ════════════════════════════════════════════════════════════════════
# 路径与平台元信息
# ════════════════════════════════════════════════════════════════════

WB_LOGIN_FILE           = data_dir.path("wb_login_result.json")
MINIMAX_ACCOUNTS_FILE   = data_dir.path("minimax_accounts.json")
DUMATE_ACCOUNTS_FILE    = data_dir.path("dumate_accounts.json")
LINGXI_ACCOUNTS_FILE    = data_dir.path("lingxi_accounts.json")
TRAE_ACCOUNTS_FILE      = data_dir.path("trae_accounts.json")
QODER_ACCOUNTS_FILE     = data_dir.path("qoder_accounts.json")
ZCODE_ACCOUNTS_FILE     = data_dir.path("zcode_accounts.json")
OFFICEACE_ACCOUNTS_FILE = data_dir.path("officeace_accounts.json")
CODEARTS_ACCOUNTS_FILE  = data_dir.path("codearts_accounts.json")
TELEAGENT_ACCOUNTS_FILE = data_dir.path("teleagent_accounts.json")
WORKBUDDY_AI_ACCOUNTS_FILE = data_dir.path("workbuddy_ai_accounts.json")
TABBIT_ACCOUNTS_FILE = data_dir.path("tabbit_accounts.json")
DOUBAO_ACCOUNTS_FILE = data_dir.path("doubao_accounts.json")
QWENWORK_ACCOUNTS_FILE = data_dir.path("qwenwork_accounts.json")
RACCOON_ACCOUNTS_FILE = data_dir.path("raccoon_accounts.json")

# 各平台的凭据文件（供「添加 / 删除 / 本地导入」统一寻址）
CRED_FILES = {
    "minimax": MINIMAX_ACCOUNTS_FILE,
    "baidu_dumate": DUMATE_ACCOUNTS_FILE,
    "lingxi": LINGXI_ACCOUNTS_FILE,
    "trae": TRAE_ACCOUNTS_FILE,
    "qoder": QODER_ACCOUNTS_FILE,
    "zcode": ZCODE_ACCOUNTS_FILE,
    "officeace": OFFICEACE_ACCOUNTS_FILE,
    "codearts": CODEARTS_ACCOUNTS_FILE,
    "workbuddy_ai": WORKBUDDY_AI_ACCOUNTS_FILE,
    "doubao": DOUBAO_ACCOUNTS_FILE,
    "qwenwork": QWENWORK_ACCOUNTS_FILE,
    "tabbit": TABBIT_ACCOUNTS_FILE,
    "raccoon": RACCOON_ACCOUNTS_FILE,
}

# 各平台「身份指纹」字段（按优先级）：同一个指纹 = 同一个账号，只是显示名/令牌可能变了
# ⚠ minimax 刻意把 user_id(realUserID) 放在 access_token 之前：客户端会轮换 accessToken
#   （v2 store 的 refreshToken 每刷新一次 generation+1，令牌随之变化），
#   若拿令牌当指纹，同一个人换个令牌就会被当成新账号，多出一张卡片。
IDENT_FIELDS = {
    "minimax": ("user_id", "phone", "access_token"),
    # ⚠ user_id 优先（2026-10-13 修复）：原先 ("cookie",) 把整串 cookie 当身份，
    #   而 BAIDUID/STOKEN/pplogid/时间戳每次登录都变 → 每次网页登录都被判成
    #   新身份追加重复卡（实测 3 账号变 6 卡）。user_id 落盘时从 cookie 提取
    #   bce-login-accountid（本地导入与网页登录两条路的 cookie 都带，
    #   跨登录会话稳定，实测同一账号 10-07 与 10-13 两次登录完全一致）。
    "baidu_dumate": ("user_id", "phone", "cookie"),
    # ⚠ user_id 优先（2026-10-13 修复）：wps_sid 每次登录都换新 → 原先
    #   ("wps_sid",) 每次网页登录都生成新卡（3 账号变 6 卡）。user_id 落盘时取
    #   wps_sid 尾 10 位（同一用户换 sid 后尾部不变，实测 3 组两两一致），
    #   phone 兜底（网页登录记录有；本地导入以手机号命名的键由回填脚本补齐）。
    "lingxi": ("phone", "user_id", "wps_sid"),
    "trae": ("user_id", "token"),
    "qoder": ("user_id", "token"),
    "zcode": ("user_id", "token"),
    # ⚠ user_id 优先（2026-10-12 修复）：原来 ak 排最前，而 STS 每次续期/重新导入都换新
    #   AK → 同一账号每次导入都被判成新身份，追加 ·1d5e#2 这类重复卡
    #   （实测：同一 user_id 01a080ec...165be 一次导入一张 ·1d5e、再导入一张 ·1d5e#2）。
    #   user_id 是 IAM 身份主键，稳定不变；phone 是短信登录落盘的稳定字段。
    "officeace": ("user_id", "phone", "ak"),
    "codearts": ("user_id", "phone", "ak"),   # user_id=华为云 domain_id（续期换 AK 后身份不变）
    # ⚠ user_id=accountId（天翼账号数字主键，稳定）；token 月抛轮换不能当指纹
    "teleagent": ("user_id", "token"),
    # 国际版：user_id=Keycloak sub（UUID 主键稳定）；token 会经 refresh 轮换
    "workbuddy_ai": ("user_id", "token"),
    #   每次登录都变，绝不能当指纹（重蹈 dumate/lingxi 覆辙）
    "tabbit": ("user_id", "phone", "cookie"),
    # 豆包：user_id=uid_tt/odin_tt（ByteDance 系用户 id，跨登录会话稳定）；
    #   取不到才退化为整串 cookie（同 codearts 降级路径）
    "doubao": ("user_id", "phone", "cookie"),
    # 千问办公：user_id=JWT 的 user_id/sub（UUID 主键稳定）；access 会经 deviceToken
    #   refresh 轮换（RT 一次性），绝不能当指纹
    "qwenwork": ("user_id", "email", "token"),
    # 商汤小浣熊：user_id=JWT 的 sub（账号主键稳定）；网页会话 token 会经 refresh/重登轮换，
    #   不能当指纹，phone 是稳定兜底
    "raccoon": ("user_id", "phone", "token"),
}

# 「粘贴添加」时若用户没填备注名，用这个前缀 + 手机号/ID 尾号 自动起名，
# 避免多个账号全落进同一个键（"MiniMax"）而互相覆盖。
DEFAULT_LABEL = {
    "minimax": "MiniMax", "baidu_dumate": "DuMate", "lingxi": "灵犀",
    "trae": "Trae", "qoder": "Qoder", "zcode": "ZCode",
    "officeace": "OfficeACE", "codearts": "CodeArts",
    "workbuddy_ai": "WB国际版", "doubao": "豆包",
    "qwenwork": "千问办公",
    "tabbit": "Tabbit",
    "raccoon": "小浣熊",
}


# ════════════════════════════════════════════════════════════════════
# 加锁基建
# ════════════════════════════════════════════════════════════════════

_OP_LOCK = threading.RLock()      # 进程内互斥（可重入），覆盖整个读-改-写周期
_tls = threading.local()          # 每线程锁深度：OS 锁只在最外层拿/放

_LOCK_TIMEOUT = 30.0              # 跨进程锁最长等待（秒）


def _os_lock(lock_path):
    """跨进程独占锁：Windows msvcrt / POSIX fcntl。返回锁文件句柄（不可用时返回 None）。"""
    os.makedirs(os.path.dirname(lock_path) or ".", exist_ok=True)
    deadline = time.time() + _LOCK_TIMEOUT
    while True:
        try:
            f = open(lock_path, "a+b")
            break
        except PermissionError:
            # 实测（2026-10-13）：锁文件刚创建时可被杀软/索引器瞬时占用 → Errno 13。
            # 重试窗口内等它放开；彻底失败则降级为进程内锁（写盘照常，留痕可查）。
            if time.time() > deadline:
                sys.stderr.write("[cred_store] ⚠ 锁文件打开失败（杀软/索引器占用？），"
                                 "本次降级为进程内锁：%s\n" % lock_path)
                return None
            time.sleep(0.05)
    if os.name == "nt":
        import msvcrt
        deadline = time.time() + _LOCK_TIMEOUT
        while True:
            try:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                return f
            except OSError:
                if time.time() > deadline:
                    f.close()
                    raise StorageError("cred_store 跨进程锁等待超时（可能有其它实例长时间占用）：%s"
                                       % lock_path)
                time.sleep(0.05)
    else:
        import fcntl
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        return f


def _os_unlock_close(f):
    try:
        if f is not None and os.name == "nt":
            import msvcrt
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
    except OSError:
        pass  # 释放失败只能放弃——文件关闭后锁随句柄消失（Windows）
    finally:
        try:
            if f is not None:
                f.close()
        except OSError:
            pass


@contextlib.contextmanager
def locked(path):
    """凭据文件「读-改-写」周期的统一锁。

    - 进程内：_OP_LOCK 串行化所有线程；
    - 跨进程：path+".lock" 文件锁（只在本线程最外层获取，可重入不冲突）。
    锁序：先 _OP_LOCK 再 OS 锁——同进程第二个线程若先拿 OS 锁，
    Windows 对同文件新句柄的同区域加锁会立刻 LOCK_VIOLATION（即便同进程），
    重试循环会空转到超时；先排队进程内互斥即可避免。
    用法：
        with locked(path):
            data = read_json(path, {})
            data[...] = ...
            write_json(path, data)
    """
    lp = os.path.abspath(path) + ".lock"
    depth = getattr(_tls, "d", 0)
    outer = (depth == 0)
    with _OP_LOCK:
        f = _os_lock(lp) if outer else None
        _tls.d = depth + 1
        try:
            yield
        finally:
            _tls.d = depth
            if outer:
                _os_unlock_close(f)


# ════════════════════════════════════════════════════════════════════
# 原子读写
# ════════════════════════════════════════════════════════════════════

def read_json(path, default):
    """读 JSON 并解密敏感字段；文件不存在/不可读返回 default。

    - 排障铁律：损坏的 JSON 不再静默吞——隔离备份为 *.corrupt-<时间戳> 并写 stderr，
      避免「写一半被杀 → 下次读成空 dict → 所有账号从看板消失」且无任何痕迹。
    - 返回前经 secret_box.decrypt_obj：dpapi: 密文字段透明还原为明文，
      调用方（server / 适配器 / openai_proxy）拿到的永远是可用明文。
    """
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as fh:
            obj = json.load(fh)
    except json.JSONDecodeError as e:
        bak = "%s.corrupt-%s" % (path, time.strftime("%Y%m%d-%H%M%S"))
        try:
            os.replace(path, bak)
            sys.stderr.write("[cred_store] 凭据文件损坏已隔离: %s -> %s (%s)\n"
                             % (path, bak, e))
        except OSError:
            sys.stderr.write("[cred_store] 凭据文件损坏且隔离失败: %s (%s)\n"
                             % (path, e))
        return default
    except OSError:
        return default
    return secret_box.decrypt_obj(obj)


def write_json(path, data):
    """原子写：临时文件 + fsync + os.replace（同卷原子替换）。

    落盘前经 secret_box.encrypt_obj：SECRET_FIELDS（token/refresh_token/sk/
    sts_token/cookie/wps_sid/dpop 私钥…）自动加密为 dpapi: 密文，
    user_id / phone / ak 等身份与展示字段保持明文（排障/身份判定不受影响）。
    读侧要么看到旧完整内容、要么看到新完整内容，绝无半截 JSON。
    调用方如处于读-改-写周期，应先 `with locked(path):`。
    """
    d = os.path.dirname(path) or "."
    os.makedirs(d, exist_ok=True)
    data = secret_box.encrypt_obj(data)
    tmp = "%s.%d.tmp" % (path, threading.get_ident())
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
            fh.flush()
            os.fsync(fh.fileno())
        # ⚠ Windows：并发读者（read_json / 各适配器 load_accounts）持有目标句柄时，
        #   os.replace 会抛 PermissionError（CPython 的 open 句柄不带 FILE_SHARE_DELETE）。
        #   占用是瞬态的（读完即释放），短重试穿过即可；不重试的话本次写入整体丢失。
        for attempt in range(6):
            try:
                os.replace(tmp, path)
                break
            except PermissionError:
                if attempt == 5:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass


# 兼容别名（历史上 server.py 的下划线私有名，tests / openai_proxy 仍在用）
_read_json = read_json
_write_json = write_json


# ════════════════════════════════════════════════════════════════════
# 键名分配 / 去重 / 落盘（多账号互不覆盖的核心语义）
# ════════════════════════════════════════════════════════════════════

def cred_store_set(path, name, fields):
    """写入/更新一个键。整体持锁，多线程/多进程不互踩。"""
    with locked(path):
        data = read_json(path, {})
        if not isinstance(data, dict):
            data = {}
        data[name] = fields
        write_json(path, data)
    return data


def cred_store_remove(path, name):
    """删除一个键；键不存在返回 False。整体持锁。"""
    with locked(path):
        data = read_json(path, {})
        if not isinstance(data, dict) or name not in data:
            return False
        data.pop(name, None)
        write_json(path, data)
    return True


def _ident_value(pid, field, value):
    """身份字段的归一值：officeace 的 user_id 可能是 `domain:user`，也可能是裸 user。"""
    s = str(value or "").strip()
    if pid == "officeace" and field == "user_id":
        return officeace_stable_uid(s)
    return s


def ident_of(pid, rec):
    for f in IDENT_FIELDS.get(pid, ()):
        v = _ident_value(pid, f, (rec or {}).get(f))
        if v:
            return f, v
    return None


# ── 稳定身份提取（2026-10-13）─────────────────────────────────────────
# 教训（ZCode / dumate / lingxi 三连同源事故）：IDENT_FIELDS 首位绝不能是
# 轮换令牌。baidu_dumate 原以整串 cookie、lingxi 原以 wps_sid 当身份，
# 两者每次登录必换 → 每次网页登录/导入都生成重复卡（实测 3 账号变 6 卡）。
# 修复：落盘时把稳定指纹提取进 user_id 字段，IDENT_FIELDS 改 user_id 优先。
# 提取函数与 IDENT_FIELDS 同放本模块：身份语义一处收敛，且便于单测
# （account_service 牵起 registry/tasks 导入链，测试不便触达）。

def dumate_stable_uid(cookie_str):
    """从百度 cookie 提取 bce-login-accountid（本地导入与网页登录都带，跨登录稳定）。"""
    import re
    m = re.search(r"bce-login-accountid=([0-9a-fA-F]+)", str(cookie_str or ""))
    return m.group(1) if m else ""


def lingxi_stable_uid(wps_sid):
    """wps_sid 尾 10 位 = 用户指纹（实测同一用户换 sid 后尾 10 位不变）。"""
    s = str(wps_sid or "").strip()
    return s[-10:] if len(s) >= 16 else ""


def officeace_stable_uid(uid):
    """华为云 IAM user_id 归一：`domain:user` 与裸 `user` 是同一个账号，取末段。

    2026-10-20 事故：网页登录落盘的是 `domain:user`，本地导入落盘的是裸 user
    → ident_of 字符串不等，同一账号显示成两张卡（其中一张没有 AK/SK，恒报异常）。
    """
    s = str(uid or "").strip()
    return s.split(":")[-1] if s else ""



def doubao_stable_uid(cookie_str):
    """豆包身份 = cookie 里的 uid_tt / odin_tt（字节用户主键，换登录不变）。

    与 platforms/doubao.py::stable_uid 同算法；此处独立实现避免
    cred_store → platforms 的循环依赖。
    """
    import re as _re
    m = _re.search(r"(?:^|;\s*)(?:uid_tt|uid_tt_ss|odin_tt)\s*=\s*([^;\s]+)",
                   str(cookie_str or ""))
    return m.group(1).strip() if m else ""


def tabbit_stable_uid(cookie_str):
    """Tabbit 身份 = Cookie 里那个登录 JWT 的 sub（UUID 主键，换 cookie 不变）。

    与 platforms/tabbit.py::stable_uid 同口径；这里独立实现避免
    cred_store → platforms 的循环依赖。cookie 串整体绝不能当指纹 ——
    Tabbit 每次登录都会换一批 cookie，用它做 ident 会每次导入都多一张卡。
    """
    import base64 as _b64
    import json as _json
    import re as _re
    for m in _re.finditer(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}",
                          str(cookie_str or "")):
        tok = m.group(0)
        try:
            seg = tok.split(".")[1]
            seg += "=" * (-len(seg) % 4)
            pay = _json.loads(_b64.urlsafe_b64decode(seg.encode("ascii")).decode("utf-8"))
            uid = str((pay or {}).get("sub") or "").strip()
            if uid:
                return uid
        except Exception:
            continue
    return ""


def ensure_identity(pid, rec):
    """把稳定身份回填进 rec（幂等，就地修改并返回）。

    本地导入路径（webapi /api/account/import_local）拿到的记录只有
    cookie/wps_sid，没有 user_id —— 不回填的话 ident 退化为轮换令牌，
    同一账号第二次导入/登录就会另开新卡。所有写 baidu_dumate / lingxi
    凭据的路径都必须先过这里。
    """
    if not isinstance(rec, dict):
        return rec
    if pid == "baidu_dumate":
        if not str(rec.get("user_id") or "").strip():
            uid = dumate_stable_uid(rec.get("cookie"))
            if uid:
                rec["user_id"] = uid
    elif pid == "lingxi":
        if not str(rec.get("user_id") or "").strip():
            uid = lingxi_stable_uid(rec.get("wps_sid"))
            if uid:
                rec["user_id"] = uid

    elif pid == "doubao":
        if not str(rec.get("user_id") or "").strip():
            uid = doubao_stable_uid(rec.get("cookie"))
            if uid:
                rec["user_id"] = uid
    elif pid == "officeace":
        if str(rec.get("user_id") or "").strip():
            rec["user_id"] = officeace_stable_uid(rec.get("user_id"))
    elif pid == "tabbit":
        if not str(rec.get("user_id") or "").strip():
            uid = tabbit_stable_uid(rec.get("cookie"))
            if uid:
                rec["user_id"] = uid
    return rec


def wb_match(it, name):
    """WorkBuddy 的条目以手机号为身份，允许用户另设备注名（alias）。"""
    return isinstance(it, dict) and (str(it.get("phone") or "") == name
                                     or str(it.get("alias") or "") == name)


def dedupe_store(path, pid, keep_name, rec):
    """写入前清掉「同一身份、换了显示名」的旧条目。
    场景：桌面端把显示名从「一只总柴0623」改成「用户68388451332」，
    再点一次导入，若不去重就会多出一张同名不同键的卡片，账号数被虚增。"""
    with locked(path):
        data = read_json(path, {})
        if not isinstance(data, dict):
            return []
        ident = ident_of(pid, rec)
        if not ident:
            return []
        f, v = ident
        dropped = []
        for nm, old in list(data.items()):
            if nm == keep_name or not isinstance(old, dict):
                continue
            if _ident_value(pid, f, old.get(f)) == v:
                data.pop(nm, None)
                dropped.append(nm)
        if dropped:
            write_json(path, data)
    return dropped


def name_tail(rec):
    """取一段能区分账号的短尾号，用于同重名时消歧。
    手机号 / 用户 ID 这类可读标识取末 4 位；cookie、token 这类不透明串取 sha1 前 4 位
    （直接截末 4 位会得到 `EN=2` 这种看不懂的碎片）。"""
    rec = rec or {}
    for f in ("phone", "user_id"):
        v = str(rec.get(f) or "").strip()
        if v:
            return v[-4:]
    for f in ("wps_sid", "cookie", "token", "access_token", "sts_token", "secret",
              "refresh_token", "ak"):
        v = str(rec.get(f) or "").strip()
        if v:
            return hashlib.sha1(v.encode("utf-8")).hexdigest()[:4]
    return ""


def alloc_account_name(path, pid, ideal, rec):
    """为一条凭据挑一个「不会覆盖其他账号」的键名。

    为什么必须做这件事：MiniMax 客户端只有 user / sharedUser 两个登录槽位，
    登录第 3 个号时客户端会把先前槽位顶掉；而两个不同账号的显示名可能完全相同
    （都叫「一只总柴」之类）。此时若直接按名字写入字典，后写的就把前面的**覆盖**掉了
    —— 这正是「登了三个号，后面两个号总是互相覆盖」的根因。

    规则：
      ① 同身份（user_id / phone / token …）已存在 → 沿用旧键名（顺便保住用户改过的备注名）
      ② ideal 未被占用 → 直接用
      ③ ideal 被别的身份占用 → 追加尾号，仍冲突则 #2 #3 …
    """
    with locked(path):
        data = read_json(path, {})
        if not isinstance(data, dict):
            data = {}
        ident = ident_of(pid, rec)

        def _same(nm):
            if not ident:
                return False
            old = data.get(nm)
            return (isinstance(old, dict)
                    and _ident_value(pid, ident[0], old.get(ident[0])) == ident[1])

        ideal = (ideal or "").strip()
        if not ideal:
            tail = name_tail(rec)
            ideal = DEFAULT_LABEL.get(pid, pid) + (("·" + tail) if tail else "")

        if ident:
            for nm in data:
                if nm != ideal and _same(nm):
                    return nm          # ① 同一账号已存在 → 沿用旧名，绝不新建
        if ideal not in data or _same(ideal):
            return ideal               # ② 名字空着，或就是同一个账号 → 直接用

        tail = name_tail(rec)
        base = ("%s·%s" % (ideal, tail)) if tail else ideal
        if base not in data or _same(base):
            return base
        i = 2
        while True:
            nm = "%s#%d" % (base, i)
            if nm not in data or _same(nm):
                return nm
            i += 1


def save_cred(pid, fields, ideal="", cred_files=None):
    """按「不覆盖其他账号」的规则落盘一条凭据，返回最终键名。

    键名分配 → 去重 → 写入 整个周期在锁内完成：
    并发导入两个账号时，alloc 与 set 之间不会插入他人的写入。
    """
    cf = cred_files if cred_files is not None else CRED_FILES
    path = cf[pid]
    with locked(path):
        use = alloc_account_name(path, pid, ideal, fields)
        dedupe_store(path, pid, use, fields)
        data = read_json(path, {})
        if not isinstance(data, dict):
            data = {}
        data[use] = fields
        write_json(path, data)
    return use


# 兼容别名（server.py 原私有名）
_cred_store_set = cred_store_set
_cred_store_remove = cred_store_remove
_ident_of = ident_of
_wb_match = wb_match
_dedupe_store = dedupe_store
_name_tail = name_tail
_alloc_account_name = alloc_account_name
_save_cred = save_cred
