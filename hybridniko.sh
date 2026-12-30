#!/bin/bash
# HybridNiko | Xray · VLESS · XHTTP · REALITY
# 使用 bash hybridniko.sh 啟動。選單 18 僅在確認後下載並執行第三方工具。
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
if [ ! -x /usr/bin/python3 ]; then
    if [ "$EUID" -eq 0 ] && command -v apt-get >/dev/null && [ -t 0 ]; then
        read -r -p '缺少 Python 3，透過 apt 安裝 Python 3 和 CA 憑證？[y/N] ' answer
        case "$answer" in
            y|Y) (umask 022; apt-get update && apt-get install -y python3 ca-certificates) ;;
            *) exit 1 ;;
        esac
    fi
    [ -x /usr/bin/python3 ] || { echo '請先安裝 Python 3 與 CA 憑證' >&2; exit 1; }
fi
exec /usr/bin/python3 -I -X utf8 /dev/fd/3 "$0" "$@" 3<<'HYBRIDNIKO_PY'
import base64
import configparser
import errno
import getpass
import hashlib
import ipaddress as ip
import json
import os
import platform
import re
import secrets
import shutil
import socket
import ssl
import subprocess as sp
import sys
import tempfile
import time
import uuid
import zipfile
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit
from urllib.request import Request, urlopen

VERSION = "1.0"
ENTRY_PORTS = range(20000, 65536)
BASE = Path("/opt/hybridniko")
UNIT = Path("/etc/systemd/system/hybridniko.service")
CMD = Path("/usr/local/bin/hybridniko")
SOURCE = Path(sys.argv[1]).absolute()
SERVICE = "hybridniko.service"
FILES = ("xray", "geoip.dat", "geosite.dat")
STANDARD = ("direct", "ipv4", "ipv6", "block")
MODES = ("auto", "stream-one", "stream-up", "packet-up")
PRIVATE = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
           "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
           "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
           "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"]
ERRORS = (OSError, ValueError, RuntimeError, KeyError, TypeError, IndexError,
          sp.SubprocessError, zipfile.BadZipFile, configparser.Error)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def ask(label, default=""):
    suffix = f" [{default}]" if default != "" else ""
    return input(f"{label}{suffix} › ").strip() or str(default)


def number(text, low=1, high=65535):
    require(str(text).isascii() and str(text).isdigit() and low <= int(text) <= high,
            f"請輸入 {low} 至 {high} 的整數")
    return int(text)


def choose(label, items):
    items = list(items)
    require(items, "目前沒有可選項目")
    for i, item in enumerate(items, 1):
        print(f"  {i:2}. {item}")
    return items[number(ask(label), 1, len(items)) - 1]


def name(text):
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,31}", text),
            "名稱限 1–32 個英數字、底線、連字號，開頭需為英數字")
    return text.lower()


def domain(text):
    value = text.rstrip(".").encode("idna").decode().lower()
    parts = value.split(".")
    require(1 < len(parts) and len(value) <= 253 and not parts[-1].isdigit()
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", p)
                    for p in parts), "請填完整網域，不含協議、路徑或埠號")
    return value


def host(text):
    require("%" not in text, "不支援帶介面名稱的 IP")
    try:
        return str(ip.ip_address(text))
    except ValueError:
        return domain(text)


def bracket(h):
    return "[" + h + "]" if ":" in h else h


def csv(text):
    parts = [p.strip() for p in text.replace("，", ",").split(",")]
    require(all(parts), "清單不可有空值")
    return parts


def pattern(item, kind):
    item = item.lower()
    prefix = "geosite:" if kind == "domain" else "geoip:"
    if item.startswith(prefix):
        require(re.fullmatch(prefix + r"[a-z0-9_-]+(?:@[a-z0-9_-]+)?", item),
                "Geo 分類名稱無效")
        return item
    if kind == "ip":
        return str(ip.ip_network(item, strict=True))
    if item.startswith("full:"):
        return "full:" + domain(item[5:])
    return "domain:" + domain(item[7:] if item.startswith("domain:") else item)


def x_path(value):
    require(re.fullmatch(r"/[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*/?", value)
            and len(value) <= 160, "路徑需以 / 起頭，僅用英數字、/、-、_")
    return value


def new_user():
    return {"id": str(uuid.uuid4()), "sid": secrets.token_hex(8)}


def keypair(output):
    pairs = {}
    for line in output.splitlines():
        k, _, v = line.partition(":")
        k = re.sub(r"[^a-z]", "", k.lower())
        if k in ("privatekey", "password", "publickey", "passwordpublickey"):
            pairs["private" if k == "privatekey" else "public"] = v.strip()
    require(len(pairs) == 2 and all(re.fullmatch(r"[\w-]{43}", v, re.ASCII)
                                    for v in pairs.values()), "無法辨識 Xray 金鑰輸出")
    return pairs


TARGETS = ("addons.mozilla.org", "download-installer.cdn.mozilla.net", "dl.google.com",
           "www.python.org", "www.oracle.com", "www.cisco.com", "www.asus.com",
           "zh-hk.vuejs.org", "www.java.com", "react.dev", "www.amd.com", "www.swift.com")


# System-wide TCP settings live outside the Xray revision tree.
BBR_CONF = Path("/etc/sysctl.d/99-hybridniko-bbr.conf")
BBR_MODULES = Path("/etc/modules-load.d/hybridniko-bbr.conf")
BBR_BACKUP = Path("/var/lib/hybridniko-bbr/original.json")
CC = "net.ipv4.tcp_congestion_control"
DISC = "net.core.default_qdisc"
AVAILABLE = "net.ipv4.tcp_available_congestion_control"
BBR_DEFAULTS = {DISC: "fq", CC: "bbr"}
TCPX_COMMIT = "df15bd83fc75e28e31b194df879c091960053637"
TCPX_HASH = "sha256:3d0754d1f867d4b080a302f33d67d0786c1b7862d4ac44b3dfc68f48e7531f8f"
TCPX_URL = "https://raw.githubusercontent.com/ylx2016/Linux-NetSpeed/" + TCPX_COMMIT + "/tcpx.sh"
TCPX_BIN = Path("/usr/local/bin/tcpx")


def read_net(key):
    require(shutil.which("sysctl"), "請安裝 procps，找不到 sysctl")
    result = sp.run(["sysctl", "-n", key], text=True, capture_output=True, timeout=8)
    require(result.returncode == 0 and result.stdout.strip(),
            f"無法讀取 {key}，請確認 VPS 核心或容器權限")
    return result.stdout.strip()


def write_net(key, value):
    require(key in BBR_DEFAULTS and re.fullmatch(r"[A-Za-z0-9_-]+", value),
            "不支援的網路參數")
    if read_net(key) != value:
        result = sp.run(["sysctl", "-w", key + "=" + value], text=True,
                        capture_output=True, timeout=10)
        require(result.returncode == 0, f"無法寫入 {key}，請確認核心支援與主機權限")
    require(read_net(key) == value, f"{key} 寫入後驗證失敗")


def network_status():
    print(f"Linux 核心 {platform.release()} · {platform.machine()}")
    for key, title in ((CC, "預設 TCP 擁塞控制"), (AVAILABLE, "已註冊算法"), (DISC, "預設佇列")):
        try:
            print(title, read_net(key))
        except ERRORS as exc:
            print(title, str(exc))
    print("HybridNiko 還原紀錄", str(BBR_BACKUP) if BBR_BACKUP.exists() else "無")
    if shutil.which("tc"):
        result = sp.run(["tc", "qdisc", "show"], timeout=8, capture_output=True, text=True)
        if result.returncode == 0:
            print("目前介面佇列（可能與預設值不同）")
            print(result.stdout.strip())


def bbr_files():
    return {BBR_CONF: ("# HybridNiko BBR + FQ\n" +
                       "".join(f"{k} = {v}\n" for k, v in BBR_DEFAULTS.items())).encode(),
            BBR_MODULES: b"# HybridNiko BBR + FQ\ntcp_bbr\nsch_fq\n"}


def bbr_record():
    require(BBR_BACKUP.is_file() and not BBR_BACKUP.is_symlink(), "找不到有效的 HybridNiko 還原紀錄")
    data = json.loads(BBR_BACKUP.read_text(encoding="utf-8"))
    require(isinstance(data, dict) and set(data) == set(BBR_DEFAULTS) and
            all(isinstance(x, str) and re.fullmatch(r"[A-Za-z0-9_-]+", x) for x in data.values()),
            "原始網路參數備份格式錯誤，已停止")
    return data


def check_bbr_files(managed):
    for path, content in bbr_files().items():
        if os.path.lexists(path):
            require(managed and path.is_file() and not path.is_symlink() and path.read_bytes() == content,
                    f"{path} 已存在或被外部修改，未覆寫")


def restore_bbr():
    original = bbr_record()
    check_bbr_files(True)
    for key, value in original.items():
        require(read_net(key) in (value, BBR_DEFAULTS[key]),
                f"{key} 已由其他工具更改，請先核對 {BBR_BACKUP}")
    for key, value in reversed(list(original.items())):
        write_net(key, value)
    for path in bbr_files():
        path.unlink(missing_ok=True)
    BBR_BACKUP.unlink()
    print("已還原兩項網路預設值並移除 HybridNiko 的開機設定。未卸載核心模組。")


def apply_bbr():
    before = {key: read_net(key) for key in BBR_DEFAULTS}
    managed = os.path.lexists(BBR_BACKUP)
    check_bbr_files(managed)
    if managed:
        initial = bbr_record()
        require(all(before[k] in (initial[k], v) for k, v in BBR_DEFAULTS.items()),
                "其他工具已變更參數，請先核對網路設定和備份")
    elif before == BBR_DEFAULTS:
        print("目前預設已為 BBR + FQ，未接管原有設定。")
        return
    if shutil.which("modprobe"):
        for module in ("tcp_bbr", "sch_fq"):
            sp.run(["modprobe", module], timeout=12, capture_output=True, check=False)
    require("bbr" in read_net(AVAILABLE).split(),
            "此核心未提供 BBR，或 VPS 不允許載入模組。未變更 sysctl。")
    for path in (BBR_CONF.parent, BBR_MODULES.parent, BBR_BACKUP.parent):
        if not path.exists():
            path.mkdir(parents=True, mode=0o700)
            path.chmod(0o700 if path == BBR_BACKUP.parent else 0o755)
        require(path.is_dir() and not path.is_symlink(), "不支援的網路設定目錄：" + str(path))
    if not managed:
        write_json(BBR_BACKUP, before)
    created = []
    try:
        for key, value in BBR_DEFAULTS.items():
            write_net(key, value)
        for path, data in bbr_files().items():
            if not os.path.lexists(path):
                created.append(path)
                atomic(path, data, 0o644)
            require(not path.is_symlink() and path.read_bytes() == data, f"{path} 驗證失敗")
    except BaseException:
        try:
            for key, value in reversed(list(before.items())):
                write_net(key, value)
            for path in created:
                if path.is_file() and not path.is_symlink() and path.read_bytes() == bbr_files()[path]:
                    path.unlink()
            if not managed:
                BBR_BACKUP.unlink(missing_ok=True)
        except ERRORS as error:
            raise RuntimeError(f"回復未完成，保留備份 {BBR_BACKUP}，請執行 bbr restore") from error
        raise
    print("已驗證系統預設 BBR + FQ，並寫入開機設定。")
    print("現有連線和網卡佇列不會強制重建。重開機後請再執行 sudo hybridniko bbr status。")


def bbr_menu(command=None):
    if command is None:
        network_status()
        choice = ask("1 啟用 BBR + FQ   2 還原 HybridNiko 設定   0 返回", 0)
        if choice == "0":
            return
        command = {"1": "enable", "2": "restore"}.get(choice)
    if command == "status":
        network_status()
    elif command == "enable":
        print("即將調整全機 TCP 擁塞控制與預設佇列，並寫入開機設定。無需更換核心。")
        if ask("確認啟用 BBR + FQ？y/N", "n").lower() == "y":
            apply_bbr()
    elif command == "restore":
        old = bbr_record()
        print(f"原始預設  TCP {old[CC]} · 佇列 {old[DISC]}")
        if ask("還原這兩項預設值？y/N", "n").lower() == "y":
            restore_bbr()
    else:
        raise ValueError("用法：sudo hybridniko bbr [status|enable|restore]")


def offer_bbr():
    if sys.stdin.isatty():
        try:
            if ask("是否開啟全機 BBR + FQ 設定選單？y/N", "n").lower() == "y":
                bbr_menu()
        except ERRORS as exc:
            print("BBR 操作未完成，Xray 已安裝。", exc)


def netspeed():
    require(sys.stdin.isatty() and sys.stdout.isatty(), "請在互動終端啟動第三方選單")
    print("第三方 Linux-NetSpeed v100.0.6.16 · ylx2016")
    print(TCPX_URL)
    print("會以 root 執行並安裝或更新 /usr/local/bin/tcpx。選單含換核心、修改系統參數與 DD 重裝。")
    print("只進行所需操作。建議先做 VPS 快照。HybridNiko 無法還原第三方變更。")
    print("校驗僅涵蓋入口腳本，不含其自行更新、依賴和後續下載。")
    if BBR_BACKUP.exists():
        print("偵測到 HybridNiko 的 BBR 設定。如要改由第三方管理，請先從第 17 項還原，避免開機衝突。")
    if os.path.lexists(TCPX_BIN):
        require(TCPX_BIN.is_file() and not TCPX_BIN.is_symlink(), "tcpx 路徑異常，停止執行")
        require(TCPX_BIN.stat().st_size < 2 << 20 and
                "sha256:" + hashlib.sha256(TCPX_BIN.read_bytes()).hexdigest() == TCPX_HASH,
                "已存在不同版本的 tcpx，為避免覆寫請直接使用現有 tcpx，或先自行備份並移開它")
    if ask("輸入 TCPX 下載並開啟第三方選單，Enter 返回") != "TCPX":
        return
    with tempfile.TemporaryDirectory(prefix="hybridniko-tcpx-", dir="/var/tmp") as tmp:
        path = Path(tmp) / "tcpx.sh"
        with path.open("xb") as out:
            digest = fetch(TCPX_URL, out, 2 << 20)
        require(digest == TCPX_HASH, "第三方腳本 SHA-256 不符，拒絕執行")
        env = {"HOME": "/root", "USER": "root", "LOGNAME": "root", "LANG": "C.UTF-8",
               "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "TERM": os.environ.get("TERM", "xterm")}
        cmd = ["/bin/bash", "--noprofile", "--norc"]
        sp.run([*cmd, "-n", str(path)], cwd=tmp, env=env, timeout=10, check=True)
        print("入口校驗通過。已進入第三方選單，結束後返回 HybridNiko。", flush=True)
        sp.run([*cmd, str(path)], cwd=tmp, env=env, umask=0o022, check=True)



def preflight():
    print("1/6  檢查系統與工具。XHTTP + REALITY 不需要申請憑證或安裝 Nginx。")
    require(platform.machine().lower() in ("amd64", "x86_64", "aarch64", "arm64"),
            "只支援 x86_64 或 arm64")
    missing = [x for x in ("curl", "qrencode", "openssl") if not shutil.which(x)]
    if not ssl.create_default_context().get_ca_certs():
        missing.append("ca-certificates")
    if missing:
        print("缺少套件：" + " ".join(missing))
        if shutil.which("apt-get") and ask("透過 apt 安裝缺少的工具？y/N", "n").lower() == "y":
            sp.run(["apt-get", "update"], check=True, umask=0o022)
            sp.run(["apt-get", "install", "-y", "--no-install-recommends", *missing],
                   check=True, umask=0o022)
        require(ssl.create_default_context().get_ca_certs(), "需要 ca-certificates 才能驗證 HTTPS")
    if shutil.which("timedatectl"):
        result = sp.run(["timedatectl", "show", "-p", "NTPSynchronized", "--value"],
                        text=True, capture_output=True, timeout=10)
        if result.stdout.strip() == "no":
            print("提醒：系統尚未確認對時。REALITY 允許客戶端和伺服器相差最多 70 秒。")


def public_ip():
    if not shutil.which("curl"):
        return ""
    for family in ("-4", "-6"):
        try:
            result = sp.run(["curl", "-q", "--noproxy", "*", family, "-fsS", "--max-time", "5",
                             "https://www.cloudflare.com/cdn-cgi/trace"], timeout=7,
                            capture_output=True, text=True, check=True)
            match = re.search(r"^ip=([0-9a-fA-F:.]+)\s*$", result.stdout, re.M)
            if match:
                addr = ip.ip_address(match[1])
                if addr.is_global and not addr.is_multicast and addr.version == int(family[1]):
                    return str(addr)
        except (OSError, ValueError, sp.SubprocessError):
            continue
    return ""


def ask_address(s):
    value = ask("VPS 公網 IP 或直連網域（首次留白由 Cloudflare 查詢出口 IP）", s.get("host", ""))
    if not value:
        detected = public_ip()
        value = ask("確認客戶端連線地址，若有 NAT 請填實際入口" if detected else
                    "未能取得公網 IP，請手動輸入", detected)
    s["host"] = host(value)


def install_path(current=""):
    while True:
        value = ask("XHTTP 路徑前綴（例 dncc，首次留白隨機，輸入 * 重抽）", current)
        if current and value == current:
            return current
        if value in ("", "*"):
            value = "".join(secrets.choice("abcdefghijklmnopqrtuxyz") for _ in range(4))
        prefix = value.lstrip("/").removesuffix("xHTTP")
        if not prefix or prefix.endswith("ws") or value.startswith("//"):
            print("請輸入非空前綴，結尾不可為 ws。")
            continue
        try:
            return x_path("/" + prefix + "xHTTP")
        except ValueError as exc:
            print(exc)


def target_string(s):
    return f'{s["sni"]}:{s.get("target_port", 443)}'


def check_target(s):
    target, port = s["sni"], s.get("target_port", 443)
    require(target != s["host"], "REALITY 目標不可指向節點自身")
    own = {s["host"]}
    try:
        own.update(info[4][0] for info in socket.getaddrinfo(s["host"], None, type=socket.SOCK_STREAM))
    except socket.gaierror:
        pass
    for info in socket.getaddrinfo(target, port, type=socket.SOCK_STREAM):
        addr = ip.ip_address(info[4][0])
        require(addr.is_global and not addr.is_multicast and str(addr) not in own,
                "REALITY 目標解析到非公網位址或節點本身")
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols(["h2"])
    with socket.create_connection((target, port), timeout=7) as raw:
        with ctx.wrap_socket(raw, server_hostname=target) as tls:
            require(tls.selected_alpn_protocol() == "h2", "目標不支援 HTTP/2")
    print("目標憑證、TLS 1.3 和 HTTP/2 檢查通過。")


def choose_target(s):
    while True:
        current = target_string(s) if s.get("sni") else ""
        value = ask("REALITY 目標 網域[:埠]（首次留白隨機，輸入 * 重抽）", current)
        choices = (secrets.SystemRandom().sample(TARGETS, 4) if value in ("", "*") else [value])
        for item in choices:
            try:
                h, sep, p = item.partition(":")
                candidate = dict(s, sni=domain(h), target_port=number(p) if sep else 443)
                print("檢查目標 " + target_string(candidate))
                check_target(candidate)
            except (ValueError, OSError) as exc:
                print("無法使用此目標：", exc)
                continue
            s.update(sni=candidate["sni"], target_port=candidate["target_port"])
            return
        print("請換一個目標，或按 Ctrl+C 結束。")


def install_account():
    provided = ask("自訂 UUID（Enter 隨機產生）")
    user = new_user()
    if provided:
        user["id"] = str(uuid.UUID(provided))
    account = name(ask("帳號名稱", user["id"][:8]))
    return {account: user}


def imported_pair():
    # Import an existing key through OpenSSL stdin. Never put the private key on argv.
    if not sys.stdin.isatty() or not shutil.which("openssl"):
        return None
    raw = getpass.getpass("可輸入既有 REALITY 私鑰，直接按 Enter 隨機生成 › ").strip()
    if not raw:
        return None
    require(re.fullmatch(r"[A-Za-z0-9_-]{43}", raw), "REALITY 私鑰格式錯誤")
    key = base64.urlsafe_b64decode(raw + "=")
    require(len(key) == 32 and any(key), "無效私鑰")
    # RFC 8410 PKCS#8 X25519 private key and SubjectPublicKeyInfo prefixes.
    data = bytes.fromhex("302e020100300506032b656e04220420") + key
    der = sp.run(["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
                 input=data, capture_output=True, timeout=10, check=True).stdout
    require(len(der) == 44 and der.startswith(bytes.fromhex("302a300506032b656e032100")),
            "OpenSSL 無法載入 X25519 金鑰")
    return {"private": raw, "public": base64.urlsafe_b64encode(der[-32:]).decode().rstrip("=")}


def pq_capable(report):
    section = report.rsplit("Pinging with SNI", 1)[-1]
    length = re.search(r"Certificate chain's total length:\s*(\d+)", section)
    return bool(length and int(length[1]) > 3500 and "X25519MLKEM768" in section)


def configure_signature(folder, s, rotate=False):
    core = str(folder / "xray")
    try:
        report = sp.check_output([core, "tls", "ping", target_string(s)], cwd=folder,
                                 stderr=sp.STDOUT, timeout=18, text=True)
    except (OSError, sp.SubprocessError, UnicodeError):
        report = ""
        print("Xray 無法完成 TLS 探測。")
    if not pq_capable(report):
        if s.get("signature") and s.get("signed_target") == target_string(s) and not rotate:
            raise ValueError("未能確認原有 ML-DSA-65 目標條件，保留現行服務。請稍後重試。")
        s.pop("signature", None)
        s.pop("signed_target", None)
        print("未確認 ML-KEM 和憑證鏈長度條件，略過選用的 ML-DSA-65 簽章。")
        return
    if rotate or not s.get("signature"):
        output = sp.check_output([core, "mldsa65"], cwd=folder, timeout=15, text=True)
        parts = dict(re.findall(r"^(Seed|Verify):\s*([A-Za-z0-9_-]+)\s*$", output, re.M))
        require(len(parts.get("Seed", "")) == 43 and len(parts.get("Verify", "")) == 2603,
                "無法辨識 Xray 的 ML-DSA-65 金鑰")
        s["signature"] = parts
    s["signed_target"] = target_string(s)
    print("已啟用 ML-DSA-65 簽章。")



def random_entry_port(previous=None):
    # Sample without replacement, skipping the old port even on a stopped service.
    for port in secrets.SystemRandom().sample(ENTRY_PORTS, 128):
        if port == previous:
            continue
        try:
            check_free(port)
        except ValueError:
            continue
        return port
    raise RuntimeError("未找到可用的隨機 TCP 埠，請檢查主機綁定限制後重試")


def select_port(s):
    old = s.get("port")
    selection = "r" if old is None else ask("TCP 埠（Enter 保留、r 重抽、或輸入 20000–65535）", old)
    if selection.lower() == "r":
        s["port"] = random_entry_port(old)
        print(f'已隨機選取 TCP {s["port"]}，請在主機防火牆和雲端安全組放行此埠。')
    elif selection != str(old):
        s["port"] = number(selection, ENTRY_PORTS.start, ENTRY_PORTS.stop - 1)


def endpoint(s):
    ask_address(s)
    select_port(s)
    choose_target(s)
    s["path"] = install_path(s["path"])
    s["mode"] = ask("客戶端模式 auto / stream-one / stream-up / packet-up",
                    s.get("mode", "auto"))
    require(s["mode"] in MODES, "不支援的 XHTTP 模式")


def link(s, user):
    u = s["users"][user]
    params = dict(encryption="none", security="reality", type="xhttp", fp="chrome",
                  host=s["sni"], sni=s["sni"], path=s["path"], mode=s["mode"],
                  pbk=s["public"], sid=u["sid"])
    if s.get("signature"):
        params["pqv"] = s["signature"]["Verify"]
    return (f'vless://{u["id"]}@{bracket(s["host"])}:{s["port"]}?'
            + urlencode(params) + "#" + quote("HybridNiko-" + user))


def show_link(s, user):
    uri = link(s, user)
    print("\n此連結含登入憑證，請勿公開。\n" + uri)
    qr = shutil.which("qrencode")
    if qr and sys.stdout.isatty() and ask("顯示終端機 QR Code？y/N", "n").lower() == "y":
        if sp.run([qr, "-t", "ANSIUTF8"], input=uri, text=True).returncode:
            print("無法產生 QR Code，請複製完整連結或使用 YAML。")


def mihomo_yaml(s, account):
    """One account, no wrapper, no server-only settings. Keep the field order stable."""
    require(account in s["users"], "找不到指定帳號")
    u = s["users"][account]
    sid = u["sid"]
    require(re.fullmatch(r"[a-f0-9]{16}", sid), "帳號 Short ID 格式錯誤")
    require(re.fullmatch(r"[a-zA-Z0-9_-]{43}", s["public"]), "REALITY 公鑰格式錯誤")
    # YAML can parse unquoted numeric and scientific-notation IDs as numbers.
    if re.fullmatch(r"[0-9]+(?:e[0-9]+)?", sid):
        sid = json.dumps(sid)
    address = host(s["host"])
    if ":" in address:
        address = json.dumps(address)
    servername = domain(s["sni"])
    return f"""  type: vless
  server: {address}
  port: {number(s["port"])}
  uuid: {uuid.UUID(u["id"])}
  udp: true
  tls: true
  network: xhttp
  client-fingerprint: chrome
  servername: {servername}
  xhttp-opts:
    path: {x_path(s["path"])}
    host: {servername}
  reality-opts:
    public-key: {s["public"]}
    short-id: {sid}
    support-x25519mlkem768: true
"""


def save_yaml(document, account, directory=Path("/root/hybridniko-exports")):
    directory.mkdir(mode=0o700, exist_ok=True)
    require(not directory.is_symlink() and directory.is_dir(), "匯出目錄無效")
    if os.name == "posix":
        require(directory.stat().st_uid == os.geteuid(), "匯出目錄不屬於目前使用者")
        directory.chmod(0o700)
    prefix = "user-" + name(account)
    fd, path = tempfile.mkstemp(prefix=prefix + "-", suffix=".yaml", dir=directory)
    try:
        with os.fdopen(fd, "wb") as out:
            out.write(document.encode("utf-8"))
    except BaseException:
        Path(path).unlink(missing_ok=True)
        raise
    return Path(path)


def export_all(s):
    documents = [(user, mihomo_yaml(s, user)) for user in s["users"]]
    for user, document in documents:
        print(save_yaml(document, user))


def yaml_menu(s):
    print("每個帳號各一份節點片段，含登入憑證。請分別保管，使用後刪除。")
    scope = ask("1 單一帳號   2 全部帳號分檔儲存   0 返回", 1)
    if scope == "0":
        return
    if scope == "2":
        export_all(s)
        return
    require(scope == "1", "沒有這個選項")
    account = choose("選擇帳號", s["users"])
    document = mihomo_yaml(s, account)
    target = ask("1 顯示 YAML   2 儲存至 /root/hybridniko-exports/   0 返回", 2)
    if target == "1":
        print(document, end="")
    elif target == "2":
        path = save_yaml(document, account)
        print(f"已儲存至 {path}，請妥善保管並於使用後刪除。")
    else:
        require(target == "0", "沒有這個選項")


def upgrade_manager():
    slots()
    marker = b"#!/bin/bash\n# HybridNiko |"
    require(CMD.is_file() and not CMD.is_symlink() and CMD.read_bytes().startswith(marker),
            "找不到原本的 HybridNiko 管理指令，停止更新")
    script = SOURCE.read_bytes()
    require(script.startswith(marker) and script.endswith(b"\nHYBRIDNIKO_" + b"PY\n"),
            "請使用完整的 HybridNiko 安裝檔")
    atomic(CMD, script, 0o700)
    print(f"管理程式已更新至 {VERSION}，帳號、分流與服務保持原狀。")


def direct(tag, strategy, redirect=None):
    opts = {"firewall": [{"action": "block", "ip": PRIVATE}]}
    if redirect:
        opts["redirect"] = redirect
    return {"tag": tag, "protocol": "freedom", "settings": opts,
            "streamSettings": {"sockopt": {"domainStrategy": strategy}}}


def config(s):
    users = s["users"]
    require(users, "至少保留一位使用者")
    inbound = {
        "tag": "entry", "port": s["port"], "protocol": "vless",
        "settings": {"decryption": "none", "clients": [
            {"id": u["id"], "email": k + "@hybridniko.local"} for k, u in users.items()]},
        "streamSettings": {
            "network": "xhttp", "security": "reality",
            "realitySettings": {"show": False, "target": target_string(s), "xver": 0,
                                "minClientVer": "1.8.2", "maxTimeDiff": 70000,
                                **({"mldsa65Seed": s["signature"]["Seed"]} if s.get("signature") else {}),
                                "serverNames": [s["sni"]], "privateKey": s["private"],
                                "shortIds": [u["sid"] for u in users.values()]},
            "xhttpSettings": {"host": s["sni"], "path": s["path"], "mode": "auto"}},
        "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"],
                     "routeOnly": True}}
    exits = [direct("direct", "ForceIP"), direct("ipv4", "ForceIPv4"),
             direct("ipv6", "ForceIPv6"), {"tag": "block", "protocol": "blackhole"}]
    exits.extend(s["exits"].values())
    tags = [e["tag"] for e in exits]
    require(len(tags) == len(set(tags)) and s["default"] in tags, "出口重複或不存在")
    rules = [{"inboundTag": ["hybridniko-dns"], "outboundTag": "direct"},
             {"ip": PRIVATE, "outboundTag": "block"}]
    if s["bt"]:
        rules.append({"protocol": ["bittorrent"], "outboundTag": "block"})
    for entry in s["rules"]:
        require(entry["outboundTag"] in tags, "規則使用了不存在的出口")
        require(all(u in {k + "@hybridniko.local" for k in users} for u in entry.get("user", [])),
                "此帳號仍有分流規則，請先調整規則")
        rules.append(dict(entry, inboundTag=["entry"]))
    rules.append({"inboundTag": ["entry"], "outboundTag": s["default"]})
    return {"log": {"loglevel": "warning", "access": "none", "dnsLog": False},
            **({"policy": {"levels": {"0": s["policy"]}}} if s.get("policy") else {}),
            "dns": {"tag": "hybridniko-dns", "servers": s["dns"] + ["localhost"]},
            "inbounds": [inbound], "outbounds": exits,
            "routing": {"domainStrategy": "IPOnDemand", "rules": rules}}


def client(s, user, port):
    u = s["users"][user]
    return {"log": {"loglevel": "warning"},
            "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                          "settings": {"auth": "noauth"}}],
            "outbounds": [{"protocol": "vless",
                           "settings": {"address": "127.0.0.1", "port": s["port"],
                                        "id": u["id"], "encryption": "none"},
                           "streamSettings": {
                               "network": "xhttp", "security": "reality",
                               "xhttpSettings": {"path": s["path"], "host": s["sni"],
                                                 "mode": s["mode"]},
                               "realitySettings": {"serverName": s["sni"],
                                                   "fingerprint": "chrome",
                                                   "password": s["public"],
                                                   "shortId": u["sid"],
                                                   **({"mldsa65Verify": s["signature"]["Verify"]}
                                                      if s.get("signature") else {})}}}]}


def wg_settings(file, reserved=""):
    p = Path(file).expanduser()
    require(p.is_file() and p.stat().st_size < 65536, "請提供單一 Peer 的 WireGuard 設定檔")
    parser = configparser.ConfigParser(interpolation=None, inline_comment_prefixes=("#", ";"))
    # wg-quick 允許多行 Address、DNS 及 AllowedIPs，僅讀取資料，絕不執行掛鉤。
    lines = p.read_text(encoding="utf-8-sig").splitlines()
    merged, pos = [], {}
    for line in lines:
        key, sep, value = line.partition("=")
        k = key.strip().lower()
        if sep and k in ("address", "dns", "allowedips"):
            value = value.split("#")[0].split(";")[0].strip()
            if k in pos:
                merged[pos[k]] += "," + value
                continue
            pos[k] = len(merged)
            line = k + "=" + value
        merged.append(line)
    parser.read_string("\n".join(merged))
    local, peer = parser["Interface"], parser["Peer"]
    addresses = [ip.ip_interface(v) for v in csv(local["Address"])]
    allowed = [str(ip.ip_network(v)) for v in csv(peer["AllowedIPs"])]
    end = urlsplit("//" + peer["Endpoint"])
    require(end.hostname and end.port and not (end.username or end.path or end.query or end.fragment),
            "WireGuard Endpoint 格式錯誤")
    def key(val):
        require(len(base64.b64decode(val, validate=True)) == 32, "WireGuard 金鑰長度錯誤")
        return val
    remote = {"publicKey": key(peer["PublicKey"]), "allowedIPs": allowed,
              "endpoint": f"{bracket(host(end.hostname))}:{end.port}",
              "keepAlive": number(peer.get("PersistentKeepalive", "0"), 0)}
    if peer.get("PresharedKey"):
        remote["preSharedKey"] = key(peer["PresharedKey"])
    opts = {"secretKey": key(local["PrivateKey"]), "noKernelTun": True,
            "address": [str(a) for a in addresses], "peers": [remote],
            "mtu": number(local.get("MTU", "1280"), 576, 9000)}
    if local.get("DNS"):
        opts["remoteDNS"] = [str(ip.ip_address(v)) for v in csv(local["DNS"])]
    if reserved:
        values = [number(v, 0, 255) for v in csv(reserved)]
        require(len(values) == 3, "Reserved 必須有三個位元組")
        opts["reserved"] = values
    return opts


def add_exit(s, kind):
    tag = name(ask("出口名稱，例如 warp4 或 hk"))
    require(tag not in STANDARD and tag not in s["exits"], "出口名稱已存在")
    if kind == "socks":
        opts = {"address": host(ask("SOCKS5 位址", "127.0.0.1")),
                "port": number(ask("SOCKS5 連接埠", 1080))}
        user = ask("SOCKS5 帳號（免驗證則留白）")
        if user:
            pw = getpass.getpass("密碼 › ")
            require(0 < len(pw.encode()) <= 255 and len(user.encode()) <= 255,
                    "帳號及密碼需為 1 至 255 位元組")
            opts.update(user=user, **{"pass": pw})
        out = {"tag": tag, "protocol": "socks", "settings": opts}
    elif kind == "wg":
        opts = wg_settings(ask("WireGuard / WARP .conf 絕對路徑"),
                           ask("Reserved 三個十進位數，以逗號分隔（可留白）"))
        family = choose("選擇目的網域解析方式", ["隧道內解析", "IPv4", "IPv6"])
        out = {"tag": tag, "protocol": "wireguard", "settings": opts}
        if family != "隧道內解析":
            v = int(family[-1])
            require(any(ip.ip_interface(a).version == v for a in opts["address"]),
                    "隧道未配置此 IP 版本")
            out["targetStrategy"] = "Force" + family
    else:
        address = ip.ip_address(ask("既有 SNI 反向代理公網 IP"))
        require(address.is_global, "需使用公網位址")
        port = number(ask("目的埠（0 沿用原埠）", 0), 0)
        out = direct(tag, "ForceIP", f"{bracket(str(address))}:{port}")
    s["exits"][tag] = out
    print("新增後請另設分流規則或預設出口。")


def destination(s):
    return choose("選取出口", list(STANDARD) + list(s["exits"]))


def rule(s):
    print("可用逗號分隔同類條件，例如 example.com,full:www.example.org,geosite:youtube")
    kind = choose("條件", ["網域", "IP／CIDR", "只按帳號分流"])
    r = {}
    if kind != "只按帳號分流":
        key = "domain" if kind == "網域" else "ip"
        r[key] = [pattern(v, key) for v in csv(ask("條件值"))]
    print("帳號：" + ", ".join(s["users"]))
    names = ask("限定帳號（可逗號分隔，留白代表所有人）")
    require(names or r, "帳號規則必須指定帳號")
    if names:
        accounts = [name(v) for v in csv(names)]
        require(all(u in s["users"] for u in accounts), "帳號不存在")
        r["user"] = [u + "@hybridniko.local" for u in accounts]
    r["outboundTag"] = destination(s)
    return r


def show_routes(s):
    print("\n內建出口  direct 直連 · ipv4 / ipv6 指定網域解析 · block 封鎖")
    for tag, out in s["exits"].items():
        opts = out["settings"]
        info = opts.get("redirect", opts.get("address", out.get("targetStrategy", "隧道內解析")))
        print(f'  {tag}  {out["protocol"]}  {info}')
    print("私有位址優先封鎖 · BT 辨識封鎖" + ("開啟" if s["bt"] else "關閉"))
    print("分流規則依序比對，第一條符合即生效。")
    for i, r in enumerate(s["rules"], 1):
        users = ",".join(u.split("@")[0] for u in r.get("user", [])) or "全部"
        cond = ", ".join(r.get("domain", r.get("ip", ["全部目的地"])))
        print(f'  {i}. {users}  {cond} → {r["outboundTag"]}')
    print("預設出口  " + s["default"])
    for i, d in enumerate(s["dns"], 1):
        print(f'  DNS {i}. {", ".join(d["domains"])} → {d["address"]}')
    print("其餘 DNS 使用系統解析器。")


def index(items, title="編號"):
    require(items, "清單為空")
    return number(ask(title), 1, len(items)) - 1


def route_menu(s):
    show_routes(s)
    print("""
  1  新增分流規則        2  修改規則          3  調整優先順序
  4  刪除分流規則        5  修改預設出口      6  切換 BT 封鎖
  7  新增 SOCKS5 出口    8  匯入 WireGuard    9  新增 SNI 轉發
 10  移除自訂出口       11  新增 DNS 分流    12  刪除 DNS 分流
  0  返回""")
    a = ask("分流", 0)
    rules = s["rules"]
    if a == "1":
        rules.append(rule(s))
    elif a == "2":
        i = index(rules)
        rules[i] = rule(s)
    elif a == "3":
        i, j = index(rules, "原編號"), index(rules, "移到第幾條")
        rules.insert(j, rules.pop(i))
    elif a == "4":
        rules.pop(index(rules))
    elif a == "5":
        s["default"] = destination(s)
    elif a == "6":
        s["bt"] = not s["bt"]
    elif a in ("7", "8", "9"):
        add_exit(s, {"7": "socks", "8": "wg", "9": "sni"}[a])
    elif a == "10":
        tag = choose("移除出口", s["exits"])
        require(tag != s["default"] and not any(r["outboundTag"] == tag for r in rules),
                "此出口仍被使用，請先修改預設出口和規則")
        del s["exits"][tag]
    elif a == "11":
        ds = [pattern(v, "domain") for v in csv(ask("網域或 geosite 分類"))]
        addr = ip.ip_address(ask("公用 DNS 伺服器 IP（UDP 53）"))
        require(addr.is_global and not addr.is_multicast, "請使用公網 DNS 位址")
        addr = str(addr)
        s["dns"].append({"address": addr, "domains": ds, "skipFallback": True,
                         "finalQuery": True})
    elif a == "12":
        s["dns"].pop(index(s["dns"], "DNS 編號"))
    else:
        return False
    return True


def account_menu(s):
    print("帳號  " + " · ".join(s["users"]))
    a = ask("1 新增   2 刪除   3 重設憑證   4 匯出節點   0 返回", 0)
    if a == "1":
        user = name(ask("新帳號"))
        require(user not in s["users"], "名稱已存在")
    elif a in ("2", "3", "4"):
        user = choose("選擇帳號", s["users"])
        if a == "4":
            show_link(s, user)
            return False
        require(ask("舊連結將失效，輸入帳號名稱確認") == user, "已取消")
        if a == "2":
            require(len(s["users"]) > 1, "不能刪除最後一個帳號")
            del s["users"][user]
            return True
    else:
        return False
    s["users"][user] = new_user()
    return True


def fetch(url, dst, limit):
    req = Request(url, headers={"User-Agent": "HybridNiko/" + VERSION})
    sha, size = hashlib.sha256(), 0
    with urlopen(req, timeout=60) as response:
        require(response.geturl().startswith("https://"), "拒絕不安全的下載")
        while True:
            chunk = response.read(262144)
            if not chunk:
                break
            size += len(chunk)
            require(size <= limit, "下載超過大小限制")
            dst.write(chunk)
            sha.update(chunk)
    return "sha256:" + sha.hexdigest()


def download(folder):
    machine = platform.machine().lower()
    arch = {"x86_64": "64", "amd64": "64", "aarch64": "arm64-v8a", "arm64": "arm64-v8a"}
    require(machine in arch, "只支援 x86_64 和 arm64")
    asset = "Xray-linux-" + arch[machine] + ".zip"
    print("取得 XTLS/Xray-core 官方穩定版本及校驗資料…")
    with tempfile.TemporaryFile() as tmp:
        fetch("https://api.github.com/repos/XTLS/Xray-core/releases/latest", tmp, 4 << 20)
        tmp.seek(0)
        release = json.load(tmp)
    tag = release["tag_name"]
    require(re.fullmatch(r"v\d+\.\d+\.\d+", tag), "非正式版本")
    item = next((i for i in release["assets"] if i["name"] == asset), None)
    require(item and re.fullmatch(r"sha256:[a-f0-9]{64}", item.get("digest") or ""),
            "缺少官方 SHA-256，已停止下載")
    url = f"https://github.com/XTLS/Xray-core/releases/download/{tag}/{asset}"
    require(url == item["browser_download_url"], "發行檔位置不符")
    print(f"下載 {asset}  {tag}…")
    with tempfile.TemporaryFile() as tmp:
        digest = fetch(url, tmp, 128 << 20)
        require(digest == item["digest"], "SHA-256 不符，已停止")
        with zipfile.ZipFile(tmp) as z:
            for filename in FILES:
                info = z.getinfo(filename)
                require(0 < info.file_size <= (192 << 20), "解壓縮大小異常")
                dest = folder / filename
                with z.open(info) as src, dest.open("xb") as out:
                    shutil.copyfileobj(src, out)
                dest.chmod(0o755 if filename == "xray" else 0o644)
    print("SHA-256 校驗通過。")
    return tag


def atomic(path, data, mode=0o600):
    fd, temp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(temp, mode)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def write_json(path, obj):
    atomic(path, (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode())


def unit(current, previous="-"):
    root = "/opt/hybridniko/" + current
    return f"""# HybridNiko {current} {previous}
[Unit]
Description=HybridNiko Xray XHTTP REALITY
Wants=network-online.target
After=network-online.target

[Service]
Type=exec
DynamicUser=yes
WorkingDirectory={root}
LoadCredential=config.json:{root}/config.json
ExecStart={root}/xray run -config %d/config.json
Restart=on-failure
RestartSec=4
LimitNOFILE=65536
UMask=0077
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
""".encode()


def slots():
    data = UNIT.read_bytes()
    m = re.fullmatch(rb"# HybridNiko (rev-[0-9a-f]{16}) (rev-[0-9a-f]{16}|-)", data.split(b"\n")[0])
    require(m and not UNIT.is_symlink() and not BASE.is_symlink(), "服務或目錄不屬於 HybridNiko")
    cur, prev = (v.decode() for v in m.groups())
    require(data == unit(cur, prev), "服務檔有外部改動，為避免覆寫已停止")
    for key in (cur, prev):
        if key != "-":
            require((BASE / key).is_dir() and not (BASE / key).is_symlink(), "找不到有效版本目錄")
    return cur, prev


def state(key):
    return json.loads((BASE / key / "state.json").read_text(encoding="utf-8"))


def ctl(*args, check=True):
    return sp.run(["systemctl", *args], check=check, timeout=60)


def active():
    return ctl("is-active", "--quiet", SERVICE, check=False).returncode == 0


def check_free(port):
    for family, address in [(socket.AF_INET, "0.0.0.0"), (socket.AF_INET, "127.0.0.1"),
                            (socket.AF_INET6, "::")]:
        if family == socket.AF_INET6 and not Path("/proc/net/if_inet6").exists():
            continue
        with socket.socket(family) as sock:
            if family == socket.AF_INET6:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            try:
                sock.bind((address, port))
            except OSError as exc:
                raise ValueError(f"TCP {port} 無法綁定，請換埠或先檢查佔用情況") from exc


def test_file(folder, path):
    result = sp.run([str(folder / "xray"), "run", "-test", "-config", str(path)],
                    cwd=folder, capture_output=True, timeout=45)
    if result.returncode:
        msg = (result.stdout + result.stderr).decode(errors="replace")
        # 錯誤可能含憑證，僅顯示已遮蔽的尾端。
        msg = re.sub(r"[A-Za-z0-9_+/=-]{32,}", "***", msg)
        raise RuntimeError("核心拒絕設定，未套用。\n" + msg[-650:])


def health(port):
    for _ in range(16):
        if active():
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1):
                    pass
                time.sleep(0.6)
                if active():
                    return
            except OSError:
                pass
        time.sleep(0.5)
    raise RuntimeError("服務未正常監聽，請檢查 journalctl -u hybridniko")


def activate(key, old=None):
    before = UNIT.read_bytes() if old else None
    was_active = bool(old and active())
    try:
        atomic(UNIT, unit(key, old or "-"), 0o644)
        ctl("daemon-reload")
        if not old:
            ctl("enable", SERVICE)
        ctl("restart", SERVICE)
        health(state(key)["port"])
    except BaseException:
        print("啟動失敗，正在還原…")
        if before:
            atomic(UNIT, before, 0o644)
            ctl("daemon-reload")
            if was_active:
                ctl("restart", SERVICE)
                health(state(old)["port"])
            else:
                ctl("stop", SERVICE)
        else:
            ctl("disable", "--now", SERVICE, check=False)
            UNIT.unlink(missing_ok=True)
            ctl("daemon-reload")
        raise


def update_geo(folder):
    """Validate a complete pair before moving it into the unpublished revision."""
    repo = "Loyalsoldier/v2ray-rules-dat"
    publishing = False
    try:
        with tempfile.TemporaryFile() as meta:
            fetch(f"https://api.github.com/repos/{repo}/releases/latest", meta, 4 << 20)
            meta.seek(0)
            release = json.load(meta)
        tag = release["tag_name"]
        require(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9._-]*", tag), "Geo 版本格式不符")
        assets = {a["name"]: a for a in release["assets"]}
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            for filename in FILES[1:]:
                url = f"https://github.com/{repo}/releases/download/{tag}/{filename}"
                info = assets[filename]
                require(info["browser_download_url"] == url and
                        re.fullmatch(r"sha256:[a-f0-9]{64}", info.get("digest") or ""),
                        "缺少 Geo 官方摘要")
                dest = Path(tmp) / filename
                with dest.open("xb") as out:
                    digest = fetch(url, out, 192 << 20)
                require(digest == info["digest"] and dest.stat().st_size > 0, "Geo 資料校驗不符")
                dest.chmod(0o644)
            publishing = True
            for filename in FILES[1:]:
                os.replace(Path(tmp) / filename, folder / filename)
        print(f"GeoIP、GeoSite 已更新至 {tag}。")
        return tag
    except ERRORS as exc:
        if publishing:
            raise
        print("未取得完整的 Geo 資料，保留 Xray 內附版本。", exc)
        return "bundled"


def firewall(port):
    """Manage only the selected port. Do not start an inactive firewall."""
    def run(*args, check=True):
        return sp.run(list(args), text=True, timeout=20, capture_output=True,
                      env=dict(os.environ, LC_ALL="C"), check=check)
    try:
        ufw = shutil.which("ufw")
        fw = shutil.which("firewall-cmd")
        if ufw and "Status: active" in run(ufw, "status", check=False).stdout:
            tool = "UFW"
        elif fw and run(fw, "--state", check=False).returncode == 0:
            zone = run(fw, "--get-default-zone").stdout.strip()
            require(re.fullmatch(r"[\w.-]+", zone), "無法辨識 firewalld 預設區域")
            tool = "firewalld / " + zone
        elif shutil.which("netfilter-persistent") and shutil.which("iptables") and \
                run("systemctl", "is-active", "--quiet", "netfilter-persistent", check=False).returncode == 0:
            tool = "netfilter-persistent / IPv4"
        else:
            print("未偵測到支援的運行中防火牆。請自行檢查 nftables、iptables 和安全組。")
            return
        print(f"{tool} 入口 {port}。REALITY + XHTTP 使用 TCP，原版也會開放 UDP。")
        choice = ask("1 僅放行 TCP   2 放行 TCP 與 UDP   0 不修改防火牆", 0)
        if choice not in ("1", "2"):
            return
        for proto in (["tcp"] if choice == "1" else ["tcp", "udp"]):
            value = f"{port}/{proto}"
            if tool == "UFW":
                run(ufw, "allow", value, "comment", "HybridNiko")
                require(re.search(r"^" + re.escape(value) + r"\s+(?:\(v6\)\s+)?ALLOW\b",
                                  run(ufw, "status").stdout, re.M), "未確認 UFW 放行規則")
            elif tool.startswith("netfilter-persistent"):
                rule = ["INPUT", "-p", proto, "--dport", str(port), "-m", "comment",
                        "--comment", "HybridNiko", "-j", "ACCEPT"]
                code = run("iptables", "-w", "5", "-C", *rule, check=False).returncode
                require(code in (0, 1), "無法檢查 iptables")
                if code == 1:
                    run("iptables", "-w", "5", "-I", *rule)
                run("iptables", "-w", "5", "-C", *rule)
            else:
                for flags in ([], ["--permanent"]):
                    args = [fw, "--zone=" + zone, *flags]
                    query = "--query-port=" + value
                    if run(*args, query, check=False).returncode != 0:
                        run(*args, "--add-port=" + value)
                    run(*args, query)
            print(f"已確認 {value}，換埠或卸載後請檢查舊規則。")
        if tool.startswith("netfilter-persistent"):
            if ask("netfilter-persistent save 會保存目前整套防火牆規則。確認保存？y/N", "n").lower() == "y":
                run("netfilter-persistent", "save")
            else:
                print("已略過永久保存。重啟後請檢查規則。")
    except ERRORS as exc:
        print("服務已啟動，防火牆操作未完整確認，請手動檢查。", exc)


def finish_install(s):
    print("6/6  已確認服務啟動與 TCP 監聽。")
    firewall(s["port"])
    print(f'請在雲端安全組放行 TCP {s["port"]}。管理指令 sudo hybridniko。')
    for user in s["users"]:
        print(f"\n帳號 {user}")
        show_link(s, user)
        print("Mihomo／Clash YAML")
        print(mihomo_yaml(s, user), end="")


def initial_routes():
    return {"rules": [{"domain": ["domain:gstatic.com", "domain:googleapis.com",
                                  "domain:googleapis.cn"], "outboundTag": "direct"}],
            "exits": {}, "dns": [], "default": "direct", "bt": True}


def configure_install(s, reuse):
    print("4/6  準備帳號、入口與 REALITY 目標。")
    if reuse:
        check_target(s)
    else:
        if not s.get("users"):
            s["users"] = install_account()
        elif ask("保留所有帳號？若選 n 將重設所有 UUID 和 Short ID，帳號名稱及分流保留", "y").lower() == "n":
            require(ask("舊憑證將失效，輸入 RESET 確認") == "RESET", "已取消")
            s["users"] = {key: new_user() for key in s["users"]}
        ask_address(s)
        select_port(s)
        choose_target(s)
    if not s.get("policy"):
        s["policy"] = {"handshake": secrets.randbelow(4) + 1, "connIdle": secrets.randbelow(51) + 250}
    replace = not s.get("private") or (not reuse and
                ask("沿用現有 REALITY 金鑰對？", "y").lower() == "n")
    if replace:
        s.pop("signature", None)
        pair = imported_pair()
        if pair:
            s.update(pair)
            return False
    return replace


def reinstall():
    current, _ = slots()
    s = state(current)
    status(s)
    reuse = ask("沿用上次安裝設定（入口、帳號、金鑰和分流）？Y/n", "y").lower() != "n"
    preflight()
    print("2/6  沿用原路徑。" if reuse else "2/6  選擇 XHTTP 路徑。")
    if not reuse:
        s["path"] = install_path(s["path"])
        if ask("保留目前分流、出口和 DNS？Y/n", "y").lower() == "n":
            require(ask("重設全部分流，請輸入 RESET 確認") == "RESET", "已取消")
            s.update(initial_routes())
    update = not reuse and ask("一併更新核心與 Geo 資料？y/N", "n").lower() == "y"
    deploy(s, update=update, wizard=True, reuse=reuse)
    finish_install(s)



def deploy(s, update=False, rotate=False, wizard=False, reuse=False):
    old, expired = slots() if UNIT.exists() else (None, "-")
    previous = state(old) if old else {}
    if wizard:
        print("3/6  準備 Xray、Geo 資料與開機啟動設定。")
    key = "rev-" + secrets.token_hex(8)
    folder = BASE / key
    folder.mkdir(mode=0o700)
    try:
        if old is None or update:
            s["core"] = download(folder)
            s["geo"] = update_geo(folder)
        else:
            for f in FILES:
                src, dst = BASE / old / f, folder / f
                try:
                    os.link(src, dst)
                except OSError as exc:
                    if exc.errno not in (errno.EPERM, errno.EACCES, errno.EXDEV,
                                         errno.EOPNOTSUPP, errno.EMLINK):
                        raise
                    shutil.copy2(src, dst)
        if wizard:
            rotate = configure_install(s, reuse)
        if not old or previous["port"] != s["port"] or not active():
            check_free(s["port"])
        if rotate or not s.get("private"):
            output = sp.check_output([str(folder / "xray"), "x25519"], cwd=folder,
                                     timeout=15, text=True)
            s.update(keypair(output))
        if wizard or rotate or (old and target_string(previous) != target_string(s)):
            configure_signature(folder, s, rotate)
        if wizard:
            print(f'5/6  驗證設定與啟動服務。入口 {bracket(s["host"])}:{s["port"]}，路徑 {s["path"]}，目標 {target_string(s)}')
            require(ask("套用設定並啟動服務？輸入 y 確認", "n").lower() == "y", "已取消")
        write_json(folder / "config.json", config(s))
        write_json(folder / "state.json", s)
        require((folder / "config.json").stat().st_size < 1000000, "設定超出 systemd 憑證大小限制")
        test_file(folder, folder / "config.json")
        if wizard or rotate or (old and target_string(previous) != target_string(s)):
            with tempfile.TemporaryDirectory(dir=folder) as tmp:
                check = Path(tmp) / "client.json"
                write_json(check, client(s, next(iter(s["users"])), 1080))
                test_file(folder, check)
        folder.chmod(0o755)
        activate(key, old)
    except BaseException:
        # 若系統層還原失敗，保留服務檔所指向的版本供修復。
        if not UNIT.exists() or key.encode() not in UNIT.read_bytes().split(b"\n")[0]:
            shutil.rmtree(folder)
        raise
    if expired != "-":
        shutil.rmtree(BASE / expired)
    print(f'已套用，Xray {s["core"]} 正在監聽 TCP {s["port"]}。')


def install():
    for path in (BASE, UNIT, CMD):
        require(not os.path.lexists(path), f"{path} 已存在，未覆寫")
    require(not any((Path(d) / SERVICE).exists() for d in
                    ("/usr/lib/systemd/system", "/lib/systemd/system", "/run/systemd/system")),
            "系統已有同名服務")
    s = initial_routes()
    preflight()
    print("2/6  生成 XHTTP 路徑。")
    s.update(path=install_path(), mode="auto")
    script = SOURCE.read_bytes()
    require(script.startswith(b"#!/bin/bash\n# HybridNiko |"), "請下載完整腳本後從檔案執行")
    for parent in (CMD.parent, BASE.parent):
        if not parent.exists():
            parent.mkdir(parents=True)
            parent.chmod(0o755)
    BASE.mkdir(mode=0o700)
    BASE.chmod(0o755)
    try:
        atomic(CMD, script, 0o700)
        deploy(s, wizard=True)
    except BaseException:
        if not UNIT.exists():
            if CMD.exists() and CMD.read_bytes() == script:
                CMD.unlink()
            if not any(BASE.iterdir()):
                BASE.rmdir()
        raise
    finish_install(s)
    offer_bbr()


def uninstall():
    cur, prev = slots()
    require(ask("將刪除服務、所有帳號、密鑰及保留版本。輸入 DELETE 確認") == "DELETE", "已取消")
    if BBR_BACKUP.exists():
        bbr_menu("restore")
        if BBR_BACKUP.exists():
            print("已保留 BBR 設定。之後可執行 sudo bash hybridniko.sh bbr restore。")
    if TCPX_BIN.exists():
        print("第三方 tcpx 及其設定將保留。")
    ctl("stop", SERVICE)
    ctl("disable", SERVICE)
    UNIT.unlink()
    ctl("daemon-reload")
    for key in (cur, prev):
        if key != "-":
            folder = BASE / key
            for f in FILES + ("config.json", "state.json"):
                (folder / f).unlink(missing_ok=True)
            if not any(folder.iterdir()):
                folder.rmdir()
    if not any(BASE.iterdir()):
        BASE.rmdir()
    else:
        print(f"尚有未識別的檔案，已保留於 {BASE}，請檢查是否含敏感資料。")
    if CMD.exists() and not CMD.is_symlink() and CMD.read_bytes().startswith(b"#!/bin/bash\n# HybridNiko |"):
        CMD.unlink()
    print("卸載完成。先前放行的防火牆規則未自動刪除，請檢查。")


def probe(folder, s, user):
    require(shutil.which("curl"), "此功能需要 curl，可執行 apt install curl")
    require(active(), "請先啟動服務")
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "client.json"
        write_json(path, client(s, user, port))
        test_file(folder, path)
        with sp.Popen([str(folder / "xray"), "run", "-config", str(path)],
                      cwd=folder, stdout=sp.DEVNULL, stderr=sp.DEVNULL) as proc:
            try:
                for _ in range(40):
                    require(proc.poll() is None, "臨時客戶端啟動失敗")
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("臨時客戶端逾時")
                sp.run(["curl", "-q", "--silent", "--show-error", "--noproxy", "",
                        "--proxy", f"socks5h://127.0.0.1:{port}", "--max-time", "18",
                        "--output", os.devnull, "https://example.com/"], check=True, timeout=22)
                print("本機 XHTTP + REALITY 握手和 HTTPS 出站成功。仍需從外部測試公網入口。")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=4)
                except sp.TimeoutExpired:
                    proc.kill()


def status(s):
    print(f'HybridNiko {VERSION}   Xray {s["core"]}   ' + ("運行中" if active() else "已停止或異常"))
    print(f'{bracket(s["host"])}:{s["port"]}   XHTTP {s["mode"]}   REALITY {target_string(s)}')
    print(f'帳號 {len(s["users"])}   規則 {len(s["rules"])}   預設出口 {s["default"]}')


def action(a):
    if a == "bbr":
        return bbr_menu()
    if a == "netspeed":
        return netspeed()
    if a in ("install", "reinstall"):
        if UNIT.exists() or a == "reinstall":
            reinstall()
        else:
            install()
        return
    cur, prev = slots()
    s = state(cur)
    folder = BASE / cur
    if a == "status":
        status(s)
    elif a == "link":
        show_link(s, choose("選擇帳號", s["users"]))
    elif a == "yaml":
        yaml_menu(s)
    elif a == "accounts":
        if account_menu(s):
            deploy(s)
    elif a == "routes":
        if route_menu(s):
            show_routes(s)
            if ask("確認儲存並重啟？y/N", "n").lower() == "y":
                deploy(s)
    elif a == "endpoint":
        previous_port = s["port"]
        endpoint(s)
        if ask("需重新匯入節點。確認變更？y/N", "n").lower() == "y":
            deploy(s)
            if previous_port != s["port"]:
                firewall(s["port"])
                print(f'請確認 TCP {s["port"]} 已在安全組放行，並檢查舊埠 {previous_port} 的規則。')
    elif a == "rotate":
        if ask("輪替 REALITY 金鑰會使所有舊連結失效，輸入 ROTATE 確認") == "ROTATE":
            deploy(s, rotate=True)
    elif a == "check":
        test_file(folder, folder / "config.json")
        check_target(s)
        health(s["port"])
        print("設定、目標和本機監聽檢查通過。")
    elif a == "probe":
        print("將透過本機節點請求 https://example.com/，封鎖此站的規則會使測試失敗。")
        probe(folder, s, choose("選擇測試帳號", s["users"]))
    elif a in ("start", "stop", "restart"):
        ctl(a, SERVICE)
        if a != "stop":
            health(s["port"])
        status(s)
    elif a == "logs":
        sp.run(["journalctl", "--no-pager", "-u", SERVICE, "-n", "60"], check=True)
    elif a == "update":
        deploy(s, update=True)
    elif a == "rollback":
        require(prev != "-", "目前沒有上一版")
        previous = state(prev)
        print(f'上一版  {previous["core"]}  TCP {previous["port"]}  帳號 {len(previous["users"])}')
        print("回復包括核心、規則、帳號和金鑰，已撤銷的帳號可能重新生效。")
        if ask("輸入 ROLLBACK 確認") == "ROLLBACK":
            test_file(BASE / prev, BASE / prev / "config.json")
            activate(prev, cur)
            print("已切回上一版。")
    elif a == "uninstall":
        uninstall()
    else:
        raise ValueError("指令無效，請用 --help 查看用法")


def selftest():
    sample = {"host": "2001:db8::1", "port": secrets.choice(ENTRY_PORTS), "sni": "www.example.org",
              "path": "/sample", "mode": "auto", "users": {"main": new_user()},
              "private": "A" * 43, "public": "B" * 43, "rules": [], "exits": {},
              "default": "direct", "bt": True, "dns": []}
    uri = link(sample, "main")
    require(f'[2001:db8::1]:{sample["port"]}?' in uri and "type=xhttp" in uri and "path=%2Fsample" in uri
            and "A" * 43 not in uri, "節點格式錯誤")
    doc = mihomo_yaml(sample, "main")
    require(f'  port: {sample["port"]}\n' in doc and
            "support-x25519mlkem768: true" in doc and sample["private"] not in doc
            and sample["users"]["main"]["id"] in doc, "YAML 節點匯出錯誤")
    node = config(sample)["inbounds"][0]
    require(node["streamSettings"]["network"] == "xhttp" and
            node["streamSettings"]["security"] == "reality", "協議格式錯誤")
    require(pattern("example.org", "domain") == "domain:example.org", "網域格式錯誤")
    print("離線自測通過，未下載核心或更動服務。")


def main(args):
    if args in (["--help"], ["-h"]):
        print("sudo bash hybridniko.sh  或安裝後 sudo hybridniko")
        print("yaml [帳號或 --all] | upgrade")
        print("bbr [status|enable|restore] | netspeed")
        print("install | reinstall | status | accounts | link | routes | endpoint | rotate | check | probe")
        print("start | stop | restart | logs | update | rollback | uninstall | selftest")
        return
    if args == ["selftest"]:
        selftest()
        return
    require(sys.version_info >= (3, 10), "需要 Python 3.10 或更新版本")
    require(sys.platform == "linux" and os.geteuid() == 0, "請在 Linux 使用 sudo 或 root 執行")
    require(Path("/run/systemd/system").is_dir(), "此主機需要 systemd")
    version = sp.check_output(["systemctl", "--version"], text=True).split()[1]
    require(int(version.split(".")[0]) >= 249, "需要 systemd 249 或更新版本")
    import fcntl
    with open("/run/hybridniko.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("另一個 HybridNiko 選單正在執行")
        if args == ["upgrade"]:
            upgrade_manager()
            return
        if len(args) == 2 and args[0] == "bbr":
            bbr_menu(args[1])
            return
        if len(args) == 2 and args[0] == "yaml":
            current = state(slots()[0])
            if args[1] == "--all":
                export_all(current)
            else:
                print(mihomo_yaml(current, name(args[1])), end="")
            return
        if args:
            require(len(args) == 1, "每次僅接受一個指令")
            action(args[0])
            return
        while True:
            print(f"\n━━ HybridNiko {VERSION}  ·  VLESS + XHTTP + REALITY ━━")
            if not UNIT.exists():
                print("  1  安裝 Xray 與建立節點     0  離開")
                print(" 17  BBR + FQ 管理          18  第三方 Linux-NetSpeed")
                menu = {"1": "install", "17": "bbr", "18": "netspeed"}
            else:
                status(state(slots()[0]))
                print("""
  1  節點連結與 QR Code     2  帳號管理       3  分流與出口
  4  修改入口與 XHTTP       5  輪替金鑰       6  設定檢查
  7  本機握手測試           8  查看日誌       9  重啟服務
 10  啟動服務              11  停止服務      12  更新核心與 Geo 資料
 13  回復上一版            14  卸載          15  Mihomo／Clash YAML 匯出
 16  重新安裝 XHTTP + REALITY
 17  BBR + FQ 管理         18  第三方 Linux-NetSpeed
  0  離開""")
                actions = "link accounts routes endpoint rotate check probe logs restart start stop update rollback uninstall yaml reinstall bbr netspeed"
                menu = {str(i): a for i, a in enumerate(actions.split(), 1)}
            choice = ask("選擇", 0)
            if choice == "0":
                return
            try:
                require(choice in menu, "沒有這個選項")
                action(menu[choice])
                if menu[choice] == "uninstall":
                    return
            except ERRORS as err:
                print("操作失敗或已取消：", err, file=sys.stderr)


if __name__ == "__main__":
    try:
        main(sys.argv[2:])
    except (EOFError, KeyboardInterrupt):
        print("\n已中止。", file=sys.stderr)
        sys.exit(130)
    except ERRORS as err:
        print("操作失敗：", err, file=sys.stderr)
        sys.exit(1)
HYBRIDNIKO_PY
