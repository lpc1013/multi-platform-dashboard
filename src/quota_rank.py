# -*- coding: utf-8 -*-
"""积分到期调度（DS-Flash 统一池「按到期先后、先免费」排序的公共内核）。

用户策略（2026-12-21 定案）：
  1. 先花**免费**的（活动限免 / 试用 / 每日免费额度），再花要积分的；
  2. 同为可花余额时，**先到期的先用**（今天到期 > 明天到期 > 后天 …）；
  3. WB 国际版的限免活动（modelPromotions / ModelTrialBanner）一到期，该通道
     **自动退出**（live 通道每轮按目录重算，活动过期自然掉落，流量自动切到剩下通道）。

本模块只做**纯核算**（不打网络、不读凭据）：
  - `parse_expire`：把各平台真实返回的到期格式统一成 epoch 秒；
  - `urgency(packages, now)`：一个账号的积分包里**最早到期时刻** / 逐包列表；
  - `account_sort_key(provider, name, entry, now)`：DS 池通道排序键
    （free 层 > 付费积分层，同层按到期升序，无到期垫底）。

数据口径来自 `webapi._pool_quota_compute` 实际拿到的 `/api/pool_quota` 结构
（row.packages[] 带 expire/end/expire_time；row.free_models[] 带 days_left/until/calls），
以及各平台适配器 read_account 的原始字段。单测覆盖多种真实格式。
"""
import calendar
import re
import time

# ── 到期时刻解析 ──────────────────────────────────────────────
_DATE_RE = re.compile(r"(\d{4})-(\d{1,2})-(\d{1,2})(?:[ T](\d{1,2}):(\d{2})(?::(\d{2}))?)?")
# 只有日期没有时间 → 按当天 23:59:59（本地时区）处理，保守表示「这天结束前有效」。
_DAY_END = (23, 59, 59)


def _tz_timestamp(y, mo, d, h, mi, s, tz_hours=None):
    """(y,mo,d,h,mi,s) → epoch 秒。tz_hours 为 None＝本机时区；8/0 表示固定时区。"""
    try:
        if tz_hours is None:
            return time.mktime((y, mo, d, h, mi, s, 0, 0, -1))
        if tz_hours == 8:
            return calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0)) - 8 * 3600
        if tz_hours == 0:
            return calendar.timegm((y, mo, d, h, mi, s, 0, 0, 0))
    except Exception:
        return 0.0
    return 0.0


def _fixed_tz(text):
    """从 ISO 尾部取固定时区（+08:00 / Z）。返回小时偏移（int）或 None。"""
    s = str(text or "").strip()
    if s.endswith("Z"):
        return 0
    m = re.search(r"([+-])(\d{2}):?(\d{2})$", s)
    if m:
        sign = -1 if m.group(1) == "-" else 1
        return sign * (int(m.group(2)) + int(m.group(3)) / 60.0)
    return None


def parse_expire(v, now=None):
    """各种真实到期格式 → epoch 秒（解析失败/空 → 0.0，表示「无到期信息」）。

    覆盖（均为实测格式）：
      2026-12-31 23:59:59                （WB国际 积分包 CycleEndTime）
      2026-12-31T23:59:59.000Z           （OfficeACE 套餐 sku expired_time）
      2026-12-22T10:13:37+08:00          （灵犀 bonus expire_time）
      2027-01-01T00:00:00+08:00          （千问办公 wallet valid_to）
      2026-12-22 10:13                   （旧口径 / 小浣熊 fmt）
      int/float（epoch 秒或毫秒）
    """
    now = time.time() if now is None else now
    if v is None:
        return 0.0
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        t = float(v)
        if t <= 0:
            return 0.0
        return t / 1000.0 if t > 1e11 else t
    s = str(v).strip()
    if not s or s.lower() in ("none", "null", "-", "0"):
        return 0.0
    m = _DATE_RE.search(s)
    if not m:
        return 0.0
    y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
    has_time = m.group(4) is not None
    h, mi, sec = ((int(m.group(4)), int(m.group(5)), int(m.group(6) or 0))
                  if has_time else _DAY_END)
    tz = _fixed_tz(s[m.start():]) if has_time else None
    if tz is None:
        return _tz_timestamp(y, mo, d, h, mi, sec, None)      # 本机时区（无时区标记）
    if abs(tz - 8) < 1e-6:
        return _tz_timestamp(y, mo, d, h, mi, sec, 8)
    if abs(tz) < 1e-6:
        return _tz_timestamp(y, mo, d, h, mi, sec, 0)
    # 其他时区（如 -05:00）：先按 UTC 算再减去偏移
    return _tz_timestamp(y, mo, d, h, mi, sec, 0) - tz * 3600


def _days_left(expire_epoch, now):
    """距到期还有几天（向上取整到天；已过期返回 0；无到期 None）。"""
    if not expire_epoch:
        return None
    left = expire_epoch - now
    if left <= 0:
        return 0
    return int(left // 86400) + (1 if left % 86400 else 0)


def urgency(packages, now=None):
    """积分包列表 → 到期调度摘要。

    只看 remain > 0 的包；返回：
      {"earliest": epoch 最早到期的那个（无到期 → 0.0）,
       "days_left": int | None（最早到期还有几天）,
       "items": [{"expire": epoch, "remain": 数值, "name": str}]（按到期升序，无到期垫底）}
    """
    now = time.time() if now is None else now
    items = []
    for p in packages or []:
        if not isinstance(p, dict):
            continue
        try:
            rem = float(p.get("remain") if p.get("remain") is not None
                        else (p.get("balance") if p.get("balance") is not None else 0))
        except (TypeError, ValueError):
            rem = 0.0
        if rem <= 0:
            continue
        exp = parse_expire(p.get("expire") or p.get("end") or p.get("expire_time")
                           or p.get("expired_time") or p.get("until"), now)
        items.append({"expire": exp, "remain": rem,
                      "name": str(p.get("name") or p.get("kind") or "")[:30]})
    items.sort(key=lambda x: (x["expire"] == 0, x["expire"]))
    earliest = items[0]["expire"] if items else 0.0
    return {"earliest": earliest, "days_left": _days_left(earliest, now), "items": items}


def free_models_next_expiry(free_models, now=None):
    """WB 国际版 free_models[] → 限免活动（days_left/until/note=限免中）里
    **尚未过期**的最早到期时刻（epoch 秒；无活动 / 全部已过期 → 0.0）。
    用于「免费层先到期先用 / 到期自动退出」——**已过期的活动绝不能算作免费层**，
    否则过期后仍被排在最前、把流量灌进一个已经变回 x0.11 付费行的通道。"""
    now = time.time() if now is None else now
    best = 0.0
    for f in free_models or []:
        if not isinstance(f, dict):
            continue
        mid = str(f.get("model") or "")
        note = str(f.get("note") or "")
        called_free = bool(f.get("free")) or note in ("限免中", "14 天试用")
        if not mid or not called_free:
            continue
        exp = parse_expire(f.get("until") or f.get("until_ts"), now)
        if exp > now and (best == 0.0 or exp < best):
            best = exp
    return best


def _batches_of(entry):
    """账号的到期批次：优先 packages（各平台统一口径），千问办公的 packages 是
    「一行汇总 + expire=最早 wallet」，额外再读 extra.wallet_batches 展开逐笔 wallet。"""
    e = entry or {}
    pk = []
    for p in (e.get("packages") or []):
        if isinstance(p, dict):
            pk.append(p)
    wb = ((e.get("extra") or {}).get("wallet_batches")
          if isinstance(e.get("extra"), dict) else None)
    prov = str(e.get("prov") or "")
    if prov == "qwenwork" and isinstance(wb, list):
        # packages 那一行是汇总（amount/remain 为总额），会被「最早 wallet」的 expire
        # 误导成「全部余额都这天到期」→ 用逐笔钱包替换掉汇总行参与到期核算。
        pk = [p for p in pk if str(p.get("name") or "") != "办公积分"]
        for w in wb:
            if isinstance(w, dict) and float(w.get("balance") or 0) > 0:
                pk.append({"name": "办公积分·钱包", "remain": float(w.get("balance") or 0),
                           "expire": w.get("valid_to") or ""})
    return pk


def account_sort_key(provider, name, entry, now=None):
    """DS-Flash 池排序键：免费层优先（0）> 付费积分层（1）；
    同层按「最早到期时刻」升序（今天先用），无到期垫底；最后按 (provider, name) 稳定。

    entry 取自 `webapi._pool_quota_compute` 的账号行（含 packages / free_models）或
    `/api/state` 同结构。免费层判定：
      · WB 国际版：限免活动模型行未到期（x0.00 行 / promo days_left>0）→ 免费层；
      · 其余平台：只有每日免费余额（OfficeACE daily_free > 0）才升免费层。
    """
    now = time.time() if now is None else now
    e = entry or {}
    prov = str(provider or "")
    is_free = False
    free_exp = 0.0
    if prov == "wbai":
        # 免费层：存在限免/试用模型行且未到期
        fe = free_models_next_expiry(e.get("free_models"), now)
        if fe:
            is_free, free_exp = True, fe
        for fm in e.get("free_models") or []:
            if not isinstance(fm, dict) or str(fm.get("note") or "") not in ("限免中", "14 天试用"):
                continue
            until_exp = parse_expire(fm.get("until"), now)
            dl = fm.get("days_left")
            # 有 until 的以 until 为准（必须 > now）；没 until 的退回 days_left 判活。
            alive = (until_exp > now) if until_exp else (dl is None or int(dl or 0) > 0)
            if not alive:
                continue
            is_free = True
            if not free_exp:
                free_exp = until_exp or now + 86400
            break
    df = e.get("daily_free") if isinstance(e.get("daily_free"), dict) else None
    if df is not None and float(df.get("remain") or 0) > 0:
        is_free = True
        # OfficeACE 每日签到积分：东八区次日 00:00 过期 → 当日内到期
        if not free_exp:
            day_end = (int((now + 8 * 3600) // 86400) + 1) * 86400 - 8 * 3600
            free_exp = day_end
    tier = 0 if is_free else 1
    urg = urgency(_batches_of(e), now)
    exp = urg["earliest"]
    # 免费层内部的到期排序用 free_exp 覆盖（限免活动/每日免费到期时刻）；
    # 付费层/无免费层用积分包最早到期。
    if is_free and free_exp:
        exp = free_exp
    return (tier, exp == 0.0, exp, str(prov), str(name or ""))


def describe(entry, now=None):
    """给 dsflash_status 暴露的人读摘要：层 / 最早到期 / 剩余天数。"""
    k = account_sort_key((entry or {}).get("prov"), (entry or {}).get("name"),
                         entry or {}, now)
    now = time.time() if now is None else now
    exp = k[2] if k[2] else 0.0
    return {"tier": "free" if k[0] == 0 else "paid",
            "expire_at": int(exp) if exp else 0,
            "days_left": _days_left(exp, now) if exp else None}
