# -*- coding: utf-8 -*-
"""
tasks.py —— 状态汇总与任务调度（2026-10-13 从 server.py 抽出）
collect_state（并发读所有平台账号 + 60s 缓存 + 单平台 scope 刷新）、
run_tasks / JOBS 异步任务、BLOGINS 浏览器辅助登录任务。
"""
import os
import sys
import re
import json
import time
import itertools
import threading
import importlib
import importlib.util
import concurrent.futures as cf
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import data_dir
import cred_store
from cred_store import save_cred as _save_cred
from logstore import log, LOG
from registry import PLATFORMS
from errors import sanitize_client_message

CACHE_TTL = 60
_state_cache = {"at": 0, "data": None}
_lock = threading.Lock()
_refreshing = threading.Event()      # 后台刷新去重（stale-while-revalidate）
_state_gen = 0                       # 凭据变更版本号：采集结束提交前核对，
                                     # 防止变更前开始的采集把旧快照盖回缓存（增删账号 60s 不可见）


def _invalidate_state():
    """凭据变更后把缓存标脏并递增版本号，立刻返回。
    前端在拿到响应后会自己再发一次 /api/state，无需在这里同步重读全部平台——
    否则「添加账号 / 从本地客户端导入」按钮要等十几秒才有反应（看起来像点了没反应）。
    ⚠ 必须持 _lock：check-then-use 竞态会让 collect_state 返回 None / 半份快照。"""
    global _state_gen
    with _lock:
        _state_gen += 1
        _state_cache.update(at=0, data=None)


# ────────────────────────── 状态读取 ──────────────────────────
def _blank_acct(name, err):
    """读取失败时的占位账号，保证前端卡片结构完整（不会因为一条网络异常整片空白）。"""
    return {"name": name, "ok": False, "error": err,
            "credits": {"remain": 0}, "packages": [], "signed_today": False}


def _decorate_identity(v, name, ent):
    """统一身份字段（2026-12-01 全局改版，勿回退）。

    卡片显示规则：第一行昵称、第二行浅灰手机号、第三行等级/版本，总共不超过三行。
    昵称来源优先级：适配器 extra.nickname（接口实时读到）> 凭据里的 nickname
    （本地导入时抓存）> 前端回退到备注名。凭据键名 name 仍是唯一身份，绝不改。
    """
    if not isinstance(v, dict):
        return v
    ex = v.get("extra") if isinstance(v.get("extra"), dict) else {}
    nick = str(ex.get("nickname") or "").strip() or \
        str((ent or {}).get("nickname") or "").strip()
    ph = str(ex.get("phone") or "").strip() or str((ent or {}).get("phone") or "").strip()
    # 备注名本身就是 11 位手机号时（WorkBuddy 批量登录按号命名）也能当第二行用
    if not ph and isinstance(name, str) and name.isdigit() and len(name) == 11:
        ph = name
    # 算不出来时保留已在快照里的值（单账号软超时会复用上轮 payload，
    # 那里可能已经有 nickname；覆盖成空会让卡片第一行莫名回退成备注名）
    if nick:
        v["nickname"] = nick[:40]
    else:
        v["nickname"] = str(v.get("nickname") or "")[:40]
    v["phone"] = ph[:20]
    return v


_NICK_SUFFIX_RE = re.compile(r"·\d{1,2}$")


def _dedupe_nicknames(accounts):
    """同平台昵称重复 → 第二个起加 ·2/·3（幂等，重复调用不会累加）。

    典型场景：豆包一个人的两个号昵称都叫「恬静」，且豆包没有手机号可区分；
    不处理的话两张卡第一行一模一样，用户还是分不出谁是谁。
    """
    seen = {}
    for a in accounts or []:
        if not isinstance(a, dict):
            continue
        n = str(a.get("nickname") or "").strip()
        if not n:
            continue
        base = _NICK_SUFFIX_RE.sub("", n) or n
        seen[base] = seen.get(base, 0) + 1
        a["nickname"] = base if seen[base] == 1 else "%s·%d" % (base, seen[base])


def _safe_read(mod, name, ent):
    try:
        return mod.read_account(name, ent)
    except Exception as e:
        return _blank_acct(name, str(e)[:80])


_SNAPSHOT_FILE = "state_snapshot.json"   # data_dir 下的磁盘快照（重启后仍有得显示）


def _load_disk_snapshot():
    try:
        d = json.load(open(data_dir.path(_SNAPSHOT_FILE), encoding="utf-8"))
        if isinstance(d, dict) and d.get("platforms"):
            return d
    except Exception:
        pass
    return None


def _save_disk_snapshot(out):
    try:
        with open(data_dir.path(_SNAPSHOT_FILE), "w", encoding="utf-8") as f:
            json.dump(out, f, ensure_ascii=False)
    except Exception:
        pass


_SOFT_TIMEOUT = float(os.environ.get("DASHBOARD_READ_TIMEOUT", "8"))


def _prev_accounts():
    """上一轮快照里的账号（内存优先，其次磁盘），用于「单账号读超时」兜底。
    返回 {(pid, name): account}，副本语义由调用方负责。"""
    d = None
    with _lock:
        d = _state_cache["data"]
    if not d:
        d = _load_disk_snapshot() or {}
    out = {}
    for pid, p in (d.get("platforms") or {}).items():
        for a in (p.get("accounts") or []):
            if isinstance(a, dict) and a.get("name"):
                out[(pid, a["name"])] = a
    return out


def _collect_pids(pids):
    """真正执行一轮「读凭据 + 并发读账号」的完整采集，返回 pinfos。

    ⚠ 单账号软超时（2026-10-27，勿回退）：某个号卡在上游（改版/重试/网络抖动）
    时，旧逻辑让整次刷新一起等（实测单号 20-75s，OfficeACE 起客户端甚至 80s）。
    现在到 `DASHBOARD_READ_TIMEOUT`（默认 8s）就收工：已回来的用新值，没回来的
    沿用上一轮快照并标 stale_read，后台线程自行超时——用户看到的刷新时间因此有上界。
    """
    # 2026-12-22 统一通道标记：平台声明 browser_claim → pinfo 带 browser_claim=True，
    # 前端「每日签到」按钮据此走异步作业 + 浏览器自动滑块（小浣熊）。
    pinfos, loaded = {}, []
    for pid in pids:
        mod = PLATFORMS[pid]
        try:
            accs = mod.load_accounts()
        except Exception as e:
            accs = {}
            log("%s 凭据加载失败：%s" % (pid, e))
        has = bool(accs)
        pinfos[pid] = {"id": pid, "label": getattr(mod, "LABEL", pid),
                       "tasks": getattr(mod, "TASKS", []),
                       "has_credentials": has, "accounts": []}
        # 平台声明了 browser_claim（小浣熊）→ 前端「签到」走异步作业 + 浏览器自动滑块；
        # 未声明的平台继续同步 HTTP 签到。2026-12-22 统一通道标记。
        if callable(getattr(mod, "browser_claim", None)):
            pinfos[pid]["browser_claim"] = True
        for nm, ent in accs.items():
            loaded.append((pid, nm, mod, ent))

    got = {}
    if loaded:
        # 纯 I/O 等待型读取，线程开销可忽略：池上限拉到账号数级，
        # 避免「慢账号波次叠队」（25 账号 12 工人时最坏 3 波串行）。
        # 2026-12-21：上限从 24 提到 64（实测 37 账号全并发 wall 10.6s、最慢 8.1s；
        # 卡 24 时最慢 9.1s，超过 8s 软超时 → 日志里一批「超过 8.0s 未返回」）。
        workers = max(4, min(64, len(loaded)))
        ex = cf.ThreadPoolExecutor(max_workers=workers)
        # 不用 with：退出时会 shutdown(wait=True)，把挂住的账号又等回来
        futs = {ex.submit(_safe_read, mod, nm, ent): (pid, nm)
                for pid, nm, mod, ent in loaded}
        try:
            for fu in cf.as_completed(futs, timeout=_SOFT_TIMEOUT):
                got[futs[fu]] = fu.result()
        except cf.TimeoutError:
            pass
        ex.shutdown(wait=False)
        slow = [nm for (pid, nm) in futs.values() if (pid, nm) not in got]
        if slow:
            log("状态采集：%d 个账号超过 %.1fs 未返回，先用上轮快照（%s）"
                % (len(slow), _SOFT_TIMEOUT, "、".join(slow[:4]) + ("…" if len(slow) > 4 else "")))

    prev = _prev_accounts() if len(got) < len(loaded) else {}
    for pid, nm, mod, ent in loaded:
        # 保持凭据文件中的顺序，卡片不会每次刷新乱跳
        v = got.get((pid, nm))
        if v is None:
            old = prev.get((pid, nm))
            if isinstance(old, dict):
                v = json.loads(json.dumps(old))     # 深拷贝：不能改到缓存里的那份
                v["stale_read"] = True
                if isinstance(v.get("extra"), dict):
                    v["extra"]["stale_read"] = True
            else:
                v = _blank_acct(nm, "读取超时（%.0fs），下一轮自动重试" % _SOFT_TIMEOUT)
        _decorate_identity(v, nm, ent)
        pinfos[pid]["accounts"].append(v)
    for p in pinfos.values():
        _dedupe_nicknames(p.get("accounts"))
    return pinfos


def _finalize(out, pinfos, scope, stamp):
    # 调用方已持 _lock；底稿先取进局部变量，避免「先判后用」间被并发失效打断
    base = _state_cache["data"]
    if scope and base:
        out = json.loads(json.dumps(base))   # 深拷贝，避免污染旧快照
        out["platforms"].update(pinfos)
        out["generated_at"] = stamp
        out["log"] = LOG[-40:]
    else:
        out = {"generated_at": stamp, "platforms": pinfos, "log": LOG[-40:]}
    any_cred = any(p.get("has_credentials") for p in out["platforms"].values())
    out["demo"] = not any_cred
    out["backend"] = True   # 本条响应来自真实后端；与「有无凭据」相互独立
    out["data_dir"] = data_dir.DATA_DIR   # 凭据/数据存放目录（外移后可见可核对）
    if any_cred:
        out.pop("hint", None)
    else:
        out["hint"] = ("未检测到任何平台凭据。最省事的办法：点右上角「添加账号」→"
                       "「从本地客户端导入」，会自动读取你已登录的桌面端登录态"
                       "（WorkBuddy / MiniMax / DuMate / WPS 灵犀 / Trae / Qoder / ZCode / OfficeACE / CodeArts）。")
    return out


_full_lock = threading.Lock()        # 全量采集单飞：force 与后台 SWR 共用（2026-10-27）
_full_done = {"at": 0.0}             # 最近一次全量采集「写进缓存」的时刻


def _collect_all():
    """跑一次全量采集并写缓存 + 磁盘快照。调用方必须持有 _full_lock。
    采集期间凭据被增删（_state_gen 变化）时不写缓存/磁盘，只把结果返回给本次调用方
    （与旧 force 语义一致：本次响应照常，只是不带缓存语义；下次请求经 SWR 重采）。"""
    with _lock:
        gen0 = _state_gen
    pinfos = _collect_pids(list(PLATFORMS.keys()))
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    out = _finalize(None, pinfos, None, stamp)
    with _lock:
        stale = _state_gen != gen0
        if not stale:
            _state_cache.update(at=time.time(), data=out)
    if not stale:
        _save_disk_snapshot(out)
        _full_done["at"] = time.time()
    return out


def _bg_refresh():
    """后台全量刷新（stale-while-revalidate 的 revalidate 半边）。
    完成后更新内存缓存 + 磁盘快照；期间新来的普通请求继续拿旧快照。
    ⚠ 提交前核对 _state_gen：采集期间若发生凭据增删（_invalidate_state），
    这份变更前开始的采集结果必须整体丢弃，否则旧数据会顶着新时间戳
    盖回缓存和磁盘快照（删除的号还在、新加的号不见，且 60s 内不自愈）。"""
    try:
        with _full_lock:                     # 与手动刷新互斥：绝不允许两份全量采集并行
            _collect_all()
    except Exception as e:
        log("后台刷新状态失败：%s" % str(e)[:120])
    finally:
        _refreshing.clear()


def collect_state(force=False, scope=None):
    """汇总所有平台状态（stale-while-revalidate，2026-10-14）。

    三种路径：
      scope=<pid>  只重读该平台并合并快照（添加/删除/导入账号后用，秒级、必须新值）
      force=True   同步全量重读（手动刷新按钮 / 任务结束后用，行为不变）
      普通请求     缓存命中直接回；缓存过期/为空时——
                   ① 有旧快照（内存过期版或磁盘快照）→ **立即返回旧快照**
                      （打 stale 标记），同时后台线程重读，前端 30s 轮询自动换新；
                   ② 连旧快照都没有（首次启动且从未采集过）→ 同步全量读（仅一次）。

    背景：原先普通请求过期后同步等全平台网络读（最长 25s 超时 × 账号数），
    前端刷新/重启后白屏几秒到十几秒。改为旧值先回、新值后台补，白屏消除。
    """
    now = time.time()
    # 普通请求走缓存；带 scope 的请求本来就是为了拿最新值，直接重读
    if not force and not scope:
        with _lock:   # 判定与取值同锁：invalidate 插进来会 return None（_r_api_state 直接 500）
            d, at = _state_cache["data"], _state_cache["at"]
        if d and now - at < CACHE_TTL:
            return d
    with _lock:
        base = _state_cache["data"]      # scope 合并语义在采集前取定
        gen0 = _state_gen
    if scope and not base:
        scope = None   # 还没有底稿可合并，退回全量首读

    with _lock:
        # ── stale-while-revalidate：普通请求 + 有旧快照可回 → 先回旧值，后台补新
        if not force and not scope:
            stale = _state_cache["data"] or _load_disk_snapshot()
            if stale is not None:
                if not _refreshing.is_set():
                    _refreshing.set()
                    threading.Thread(target=_bg_refresh, daemon=True,
                                     name="state-swr").start()
                if _state_cache["data"]:
                    out = dict(_state_cache["data"])
                else:
                    out = dict(stale)
                out["stale"] = True          # 前端提示「显示的是上次快照，后台刷新中」
                return out

    # ── 同步路径：force / scope / 磁盘快照也没有的首次启动。
    #    采集放在锁外（与 _bg_refresh 同款做法）：单平台读也可能含慢续期
    #    （过期凭证起客户端服务/拉浏览器，最长 ~1 分钟），抓着锁做会让
    #    并发的 /api/state 全部卡在锁上，看板整体跟着卡。
    if not scope:
        # 全量：与后台 SWR 共用 _full_lock（2026-10-27）。旧逻辑 force 完全不看
        # _refreshing，页面一打开后台就在采集、用户再点刷新就是两份全量并行——
        # 实测「一键执行」的启动阶段因此从 6.0s 涨到 14.1s。
        t0 = time.time()
        with _full_lock:
            if _full_done["at"] > t0:      # 等锁期间已有一次「本次请求之后完成」的采集 → 复用
                with _lock:
                    d = _state_cache["data"]
                if d:
                    return d
            return _collect_all()
    pids = [scope] if (scope in PLATFORMS) else list(PLATFORMS.keys())
    pinfos = _collect_pids(pids)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _lock:
        if _state_gen != gen0:
            # 采集期间凭据被增删：这份快照可能混着变更前后的数据，
            # 不回写缓存/磁盘（缓存已标脏，下一次请求经 SWR 重新全量采集）；
            # 本次响应仍返回采集结果，只是不带缓存语义
            return _finalize(None, pinfos, None, stamp)
        out = _finalize(None, pinfos, scope, stamp)
        _state_cache.update(at=time.time(), data=out)
    return out


# ────────────────────────── 任务执行 ──────────────────────────
def run_tasks(platform, names=None, tasks=("checkin",), chat_text=None, job=None):
    mod = PLATFORMS.get(platform)
    if not mod:
        return {"ok": False, "error": "未知平台 %s" % platform, "results": []}

    accs = mod.load_accounts()
    if not accs:
        return {"ok": False, "error": "未找到 %s 凭据" % platform, "results": []}

    targets = [n for n in (names or []) if n in accs] if names else list(accs.keys())
    if not targets:
        return {"ok": False, "error": "无可执行账号", "results": []}

    job_lock = threading.Lock()   # 多账号并发时保护 job["steps"]/["done"] 的读改写
    browser_fn = getattr(mod, "browser_claim", None)

    def _browser_cb(acct_name):
        """浏览器签到（Playwright）的进度 → 任务 job（progress bar 用）。"""
        def cb(status, text):
            if job is not None:
                job["current_name"] = acct_name
                job["current_task"] = "签到（浏览器自动滑块）"
                job["status_text"] = str(text or "")
        return cb
    def run_one(name):
        ent = accs[name]
        item = {"name": name, "ok": True, "steps": []}
        for tk in tasks:
            if job is not None:
                job["current_name"] = name
                job["current_task"] = tk
            try:
                if callable(browser_fn):
                    # 平台声明了 browser_claim（如小浣熊必须浏览器过滑块）→ 统一走它，
                    # 不重复跑一遍 app 层的 run_task
                    ok_, msg_ = browser_fn(name, ent, progress=_browser_cb(name))
                    r = {"ok": bool(ok_), "msg": msg_}
                else:
                    r = mod.run_task(name, ent, tk)
            except Exception as e:
                r = {"ok": False, "msg": sanitize_client_message(503, str(e))[:120]}
            st = {"task": tk, "ok": bool(r.get("ok")),
                  "msg": r.get("msg") or ("完成" if r.get("ok") else "失败")}
            item["steps"].append(st)
            log("%s[%s] %s → %s" % (platform, name, tk, st["msg"]))
            if job is not None:
                with job_lock:
                    job["steps"].append(dict(st, name=name))
                    job["done"] = job.get("done", 0) + 1
            time.sleep(0.4)   # 同账号相邻任务的节流；跨账号并发后被整体摊薄
        item["ok"] = all(st.get("ok") for st in item["steps"]) if item["steps"] else False
        return item

    # 账号级并发：签到各账号 token/会话互不相干，纯 I/O 等待，线程池把
    # 「串行 × 账号数」压成「最慢一个账号」，也顺带摊薄 0.4s 节流 sleep。
    # 单账号直接内联调用（runOne 路径零额外开销）。
    if len(targets) == 1:
        results = [run_one(targets[0])]
    else:
        workers = max(2, min(6, len(targets)))
        with cf.ThreadPoolExecutor(max_workers=workers) as ex:
            futs = {ex.submit(run_one, nm): nm for nm in targets}
            got = {nm: None for nm in targets}
            for fu in cf.as_completed(futs):
                got[futs[fu]] = fu.result()
        results = [got[nm] for nm in targets]   # 保持凭据文件顺序，前端步骤条不乱跳

    if job is not None:
        # 异步任务（一键执行）：步骤跑完立即标记完成、进度条立刻收尾；
        # 状态重读只刷本平台并丢到后台——不再让进度条干等全平台网络读（原先是
        # collect_state(force=True) 同步全量，慢账号能把收尾拖住 30s+）。
        threading.Thread(target=collect_state, kwargs={"force": True, "scope": platform},
                         daemon=True, name="state-posttask").start()
        return {"ok": True, "results": results, "state": None}
    # 同步任务（单账号按钮）：只重读本平台（秒级），替代原先的全平台重读。
    # 单测/回放时可置 DASHBOARD_SKIP_POST_REFRESH=1 跳过这一步（否则会等一轮真实
    # 网络采集 + 8s 软超时，一个纯逻辑测试要跑 15s）。
    if not os.environ.get("DASHBOARD_SKIP_POST_REFRESH"):
        collect_state(force=True, scope=platform)
        return {"ok": True, "results": results, "state": collect_state(force=False)}
    return {"ok": True, "results": results, "state": None}


JOBS = {}
_job_seq = itertools.count(1)
_job_lock = threading.Lock()


def _new_job(total, platform, targets):
    with _job_lock:
        jid = str(next(_job_seq))
        JOBS[jid] = {"total": total, "done": 0, "platform": platform, "targets": targets,
                     "current_name": targets[0] if targets else "", "current_task": "准备中",
                     "steps": [], "results": [], "finished": False, "error": None, "started": time.time()}
        return jid


def run_job(jid, platform, names, tasks, chat_text):
    job = JOBS.get(jid)
    if not job:
        return
    try:
        res = run_tasks(platform, names, tasks, chat_text, job=job)
        job["results"] = res.get("results", [])
        job["state"] = res.get("state")
        job["error"] = res.get("error")
    except Exception as e:
        job["error"] = sanitize_client_message(500, str(e))[:200]
        log("任务异常：%s" % str(e)[:120])
    finally:
        job["finished"] = True
        job["current_task"] = "已完成"
        with _job_lock:
            for k in [k for k, v in JOBS.items()
                      if v.get("finished") and time.time() - v.get("started", 0) > 180]:
                JOBS.pop(k, None)


def start_job(platform, names, tasks, chat_text):
    mod = PLATFORMS.get(platform)
    if not mod:
        return None, 0, 0
    accs = mod.load_accounts()
    if not accs:
        return None, 0, 0
    targets = [n for n in (names or []) if n in accs] if names else list(accs.keys())
    if not targets:
        return None, 0, 0
    valid_tasks = [t["key"] for t in mod.TASKS]
    tasks = [t for t in (tasks or []) if t in valid_tasks]
    if not tasks:
        return None, 0, 0
    jid = _new_job(len(targets) * len(tasks), platform, targets)
    threading.Thread(target=run_job, args=(jid, platform, names, tasks, chat_text), daemon=True).start()
    return jid, len(targets), len(targets) * len(tasks)


# ────────────────────────── 浏览器辅助登录（DuMate / MiniMax） ──────────────────────────
BLOGINS = {}
_blogin_seq = itertools.count(1)
_blogin_lock = threading.Lock()


def _new_blogin(platform, name):
    with _blogin_lock:
        jid = "bl" + str(next(_blogin_seq))
        BLOGINS[jid] = {"platform": platform, "name": name, "status": "starting",
                        "text": "准备中…", "ok": None, "result": None,
                        "finished": False, "started": time.time()}
        return jid


# 2026-12-21 小浣熊「一键签到」作业（手动签到页 + 自动拖滑块）：与 BLOGINS 同构，
# 但独立命名空间（claim1/claim2…），避免前端按 /api/.../browser_login_status 轮询时串台。
# 2026-12-22 用户定案：小浣熊不再有独立的一键签到通道 → 全部并入 /api/run 的
# browser_claim 统一通道；CLAIM_JOBS / _run_claim_job 保留为兼容层（无调用方），
# 避免外部脚本引用旧符号时炸掉；新代码不要再用它们。
CLAIM_JOBS = {}
_claim_seq = itertools.count(1)
_claim_lock = threading.Lock()


def _new_claim_job(platform, name):
    with _claim_lock:
        jid = "claim" + str(next(_claim_seq))
        CLAIM_JOBS[jid] = {"platform": platform, "name": name, "status": "starting",
                           "text": "准备中…", "ok": None, "result": None,
                           "finished": False, "started": time.time()}
        return jid


def _claim_progress(jid, status, text):
    job = CLAIM_JOBS.get(jid)
    if job:
        job["status"] = status
        job["text"] = text


def _run_claim_job(jid, platform, name, tokens):
    """后台线程：打开手动领取页 + auto_slider=True 自动拖阿里云滑块。

    结束（成功/失败/异常）后**立即刷新该平台缓存**（_invalidate_state），
    这样签到成功后看板「每日签到」状态立刻变成已签（否则要等下一轮 SWR 才更新）。
    """
    import browser_login as blmod
    job = CLAIM_JOBS.get(jid)
    if not job:
        return
    cb = lambda s, t: _claim_progress(jid, s, t)
    try:
        ok, msg, url = blmod.manual_browser_claim(platform, tokens, cb, auto_slider=True)
        job["ok"], job["result"] = bool(ok), msg
    except Exception as e:
        job["ok"], job["result"] = False, "异常：" + str(e)[:160]
    finally:
        job["finished"] = True
        # 立即失效本平台缓存（下轮 SWR/用户刷新马上拿到「已签到」）；失败也做，
        # 因为失败消息同样值得状态快照保持一致。
        try:
            _invalidate_state()
        except Exception:
            pass
        with _claim_lock:
            for k, v in list(CLAIM_JOBS.items()):
                if v.get("finished") and time.time() - v.get("started", 0) > 600:
                    CLAIM_JOBS.pop(k, None)


def _blogin_progress(jid, status, text):
    job = BLOGINS.get(jid)
    if job:
        job["status"] = status
        job["text"] = text


def _has_playwright():
    """浏览器登录依赖 playwright 是否可用（仅影响该功能，不影响其余看板功能）。"""
    try:
        return importlib.util.find_spec("playwright") is not None
    except Exception:
        return False


def _run_blogin(jid, platform, name):
    import browser_login as blmod
    job = BLOGINS.get(jid)
    if not job:
        return
    cb = lambda s, t: _blogin_progress(jid, s, t)
    try:
        ok, msg, cred = blmod.browser_login(platform, cb)
        if ok and cred:
            # 浏览器登录：lingxi 抓 wps_sid；workbuddy_ai 回传的是 JSON（token+refresh_token+user_id）
            if platform == "lingxi":
                rec = {"wps_sid": cred, "via_browser": True}
            elif platform == "workbuddy_ai":
                try:
                    rec = json.loads(cred)
                except Exception:
                    rec = {"token": cred, "via_browser": True}
                rec.setdefault("via_browser", True)
            elif platform == "doubao":
                # 网页登录抓到的整条 Cookie 串：与「粘贴 Cookie」同构，
                # 走 ensure_identity 回填稳定身份（uid_tt/odin_tt）避免重复建卡
                rec = {"cookie": cred, "via_browser": True,
                       "source": "网页登录（豆包网页版）"}
                cred_store.ensure_identity("doubao", rec)
            else:
                rec = {"access_token": cred, "via_browser": True}
            use = _save_cred(platform, rec, name)
            job["name"] = use
            _invalidate_state()
            job["ok"], job["result"] = True, "%s（已保存 %s）" % (msg, use)
        else:
            job["ok"], job["result"] = False, msg
    except Exception as e:
        job["ok"], job["result"] = False, "异常：" + str(e)[:160]
    finally:
        job["finished"] = True
        with _blogin_lock:
            for k, v in list(BLOGINS.items()):
                if v.get("finished") and time.time() - v.get("started", 0) > 600:
                    BLOGINS.pop(k, None)
