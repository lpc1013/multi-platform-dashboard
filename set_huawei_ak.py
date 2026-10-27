# -*- coding: utf-8 -*-
"""华为云账号「永久访问密钥（IAM AK/SK）」写入工具 —— OfficeACE + CodeArts 同时生效。

为什么用它：
  · OfficeACE（果办）：桌面客户端只给「当前登录号」续 STS，其余号 2 小时必过期
    → 每天要手机号重登；
  · CodeArts（码道）：STS 只有 1 小时，客户端一次性 refresh_token 与看板共用，续期会互相踢；
  · 两者都是同一个华为账号，**同一对永久 AK/SK 两边通用**（2026-10-27 实测：
    OfficeACE /v1/subscription 200、CodeArts /v1/ops/delivery 200，
    caller-identity 的 principal_id 与 OfficeACE 凭据里的 user_id 一致）。

用法（项目根目录执行）：
  python set_huawei_ak.py --csv "D:\\path\\credentials.csv"
  python set_huawei_ak.py --auto                  # 自动在「生日/下载/项目根」找最新的 credentials*.csv
  python set_huawei_ak.py <账号名> <AK> <SK>
  python set_huawei_ak.py --list
  python set_huawei_ak.py --remove <账号名>        # 回退成客户端临时凭证模式
  python set_huawei_ak.py --csv <path> --platform codearts   # 只写其中一个平台
  python set_huawei_ak.py --csv <path> --force     # 跳过写入前的密钥有效性预检

密钥经 DPAPI 字段加密后落在 %LOCALAPPDATA%\\dashboard_analysis\\{officeace,codearts}_accounts.json。
"""
import csv
import io
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "src"))
sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")

import platforms.officeace as po   # noqa: E402
import platforms.codearts as ca    # noqa: E402
import requests                    # noqa: E402

IAM_PROBE = "https://sts.cn-north-4.myhuaweicloud.com/v5/caller-identity"


def _verify(ak, sk):
    """写入前先用 IAM 身份接口验一次：能返回 principal 说明密钥存在且可签名。

    今天踩过一次：密钥在控制台被删之后，OfficeACE 网关还缓存着旧 AK（仍回 200），
    CodeArts 网关已经 not found——把失效密钥写进看板，重启后才暴露。
    """
    h = ca.sign_headers(ak, sk, "", "GET", IAM_PROBE)
    try:
        r = requests.get(IAM_PROBE, headers=h, timeout=20, verify=True)
    except Exception as e:
        return None, "连接异常：%s" % str(e)[:100]
    if r.status_code == 200:
        try:
            j = r.json()
            return True, "principal=%s" % (str(j.get("principal_urn") or "").split(":")[-1])
        except Exception:
            return True, "HTTP 200"
    return False, "HTTP %s %s" % (r.status_code, r.text.replace("\n", " ")[:140])


def _mask(s):
    return "****" + (s or "")[-4:]


# git-bash 传中文路径会丢编码（老坑），所以默认这几个目录里自动找最新 csv
CSV_DIRS = [r"D:\朝花夕拾 闲暇随笔\李沁玲\大二上\生日",
            os.path.expanduser("~\\Downloads"),
            os.path.expanduser("~/Downloads"),
            HERE]


def _find_csv():
    import glob
    best = None
    for d in CSV_DIRS:
        try:
            for p in glob.glob(os.path.join(d, "credentials*.csv")):
                if best is None or os.path.getmtime(p) > os.path.getmtime(best):
                    best = p
        except Exception:
            continue
    return best


def _resolve(path):
    """把「只给文件名」的路径补全到候选目录（中文路径经 git-bash 传参会丢编码）。"""
    if os.path.exists(path):
        return path
    base = os.path.basename(str(path).replace("\\", "/"))
    for d in CSV_DIRS:
        p = os.path.join(d, base)
        if os.path.exists(p):
            return p
    return path


def _read_csv(path):
    raw = open(path, "rb").read()
    text = None
    for enc in ("utf-8-sig", "gbk", "utf-16"):
        try:
            text = raw.decode(enc)
            break
        except Exception:
            continue
    if text is None:
        raise SystemExit("无法解码 csv：%s" % path)
    rows = list(csv.reader(io.StringIO(text)))
    if len(rows) < 2:
        raise SystemExit("csv 行数不足（需要表头 + 一行密钥）")
    hdr = [c.strip().lower() for c in rows[0]]
    body = rows[1]
    idx = {c: i for i, c in enumerate(hdr)}
    return (body[idx["user name"]].strip() if "user name" in idx else "OfficeACE",
            body[idx["access key id"]].strip(),
            body[idx["secret access key"]].strip())


def _show(pid, mod, is_perm):
    print("[%s]" % pid)
    for nm, ent in (mod.load_accounts() or {}).items():
        print("  %-24s %-8s AK=%s  sts=%s" % (
            nm, "永久密钥" if is_perm(ent) else "临时凭证",
            _mask(ent.get("ak")), "有" if ent.get("sts_token") else "无"))


def _remove(mod, name):
    """删掉凭据文件里的条目（不加墓碑），之后可重新「从本地客户端导入」。"""
    files = getattr(mod, "_ACC_FILES", None) or po._acc_paths("officeace_accounts.json")
    for p in files:
        if not os.path.exists(p):
            continue
        try:
            data = mod.dec_cred(json.load(open(p, encoding="utf-8")))
        except Exception:
            continue
        if isinstance(data, dict) and name in data:
            data.pop(name, None)
            tmp = p + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(mod.enc_cred(data), f, ensure_ascii=False, indent=1)
            os.replace(tmp, p)
            return True
    return False


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    plat = None
    if "--platform" in argv:
        i = argv.index("--platform")
        plat = argv[i + 1] if i + 1 < len(argv) else None
        argv = argv[:i] + argv[i + 2:]
    if argv and argv[0] == "--list":
        print("账号名 / 模式 / AK 尾号：\n")
        _show("officeace", po, po._is_permanent)
        _show("codearts", ca, ca._is_permanent)
        return 0
    if argv and argv[0] == "--remove":
        if len(argv) < 2:
            print("用法：--remove <账号名>")
            return 2
        nm = argv[1]
        done = []
        if plat in (None, "officeace") and _remove(po, nm):
            done.append("officeace")
        if plat in (None, "codearts") and _remove(ca, nm):
            done.append("codearts")
        print("已移除：%s（%s）" % (nm, "、".join(done) if done else "未找到"))
        return 0
    if argv and argv[0] == "--csv":
        if len(argv) < 2:
            print('用法：--csv "D:\\path\\credentials.csv"')
            return 2
        try:
            nm, ak, sk = _read_csv(_resolve(argv[1]))
        except FileNotFoundError:
            print("找不到文件：%s" % argv[1])
            print("提示：中文路径经 git-bash 传参会丢编码，可只给文件名（如 credentials_0623.csv），")
            print("      工具会自动到「生日 / 下载 / 项目根」里找。")
            return 2
    elif argv and argv[0] == "--auto":
        p = _find_csv()
        if not p:
            print("没在候选目录找到 credentials*.csv：\n  " + "\n  ".join(CSV_DIRS))
            return 2
        print("自动选用：%s" % p)
        nm, ak, sk = _read_csv(p)
    else:
        if len(argv) < 3:
            print(__doc__)
            return 2
        nm, ak, sk = argv[0], argv[1], argv[2]

    print("目标账号：%s  AK=%s  SK=<%d 位已隐藏>\n" % (nm, _mask(ak), len(sk)))
    force = "--force" in argv or "--force" in sys.argv
    ok_v, why = _verify(ak, sk)
    if ok_v:
        print("✓ 密钥有效性预检通过（%s）" % why)
    else:
        print("✗ 密钥有效性预检失败：%s" % why)
        if not force:
            print("  已中止写入（确认要对失效密钥强写请加 --force）。")
            print("  常见原因：这对访问密钥已在控制台删除/停用，或该 IAM 用户无 sts:caller-identity 权限。")
            return 1
        print("  --force 指定，继续写入。")
    print()
    rc = 0
    if plat in (None, "officeace"):
        ok, msg = po.save_ak_account(nm, ak, sk)
        print(("✓ " if ok else "✗ ") + "officeace：" + msg)
        rc |= 0 if ok else 1
    if plat in (None, "codearts"):
        ok, msg = ca.save_ak_account(nm, ak, sk)
        print(("✓ " if ok else "✗ ") + "codearts：" + msg)
        rc |= 0 if ok else 1
    print("\n提示：需重启看板后端（启动看板.bat）后生效。")
    return rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
