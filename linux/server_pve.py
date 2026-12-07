#!/usr/bin/env python3
"""
PERC Manager - Backend para Proxmox VE (PVE) / Linux
Porta padrao: 8730 (http://0.0.0.0:8730)

Autenticacao & Permissoes (Opcao A - Nativa Proxmox VE):
- Le todos os usuarios cadastrados no Proxmox VE (/etc/pve/user.cfg ou pveum user list)
- Valida usuario e senha direto na API de acesso do Proxmox VE (https://127.0.0.1:8006/api2/json/access/ticket)
  com fallback para PAM local se nao estiver num cluster PVE
- Regra de papeis:
  * root@pam = SEMPRE 'admin' (Super Admin fixo, nao pode ser rebaixado)
  * Qualquer outro usuario do PVE (ex: joao@pve, noc@pam) = inicia como 'operator' (Operador: leitura + piscar LED)
    e precisa ser promovido por um Admin na aba "Usuarios & Permissoes" (salvo em roles.json, chmod 600)
    para poder converter discos entre JBOD e UGood.
"""
import os
import re
import sys
import json
import time
import ssl
import secrets
import socket
import subprocess
import threading
import urllib.request
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.2.0"
ROOT = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("PERC_PORT", "8730"))
ROLES_FILE = os.path.join(ROOT, "roles.json")
SAMPLE_FILE = os.path.join(ROOT, "sample_h730p.json")
INDEX_FILE = os.path.join(ROOT, "index.html")
LOG_DIR = os.path.join(ROOT, "logs")
os.makedirs(LOG_DIR, exist_ok=True)
AUDIT_LOG = os.path.join(LOG_DIR, "acoes.log")
METRICS_FILE = os.path.join(LOG_DIR, "metrics.jsonl")
METRICS_INTERVAL_SEC = 300
METRICS_RETENTION_DAYS = 30
METRICS_STATE = {"last_ts": 0.0, "last_prune": 0.0}
METRICS_LOCK = threading.Lock()

PERCCLI_CANDIDATES = [
    os.environ.get("PERCCLI_BIN", ""),
    "/opt/MegaRAID/perccli/perccli64",
    "/opt/MegaRAID/storcli/storcli64",
    "/usr/sbin/perccli64",
    "/usr/local/sbin/perccli64",
    os.path.join(ROOT, "perccli64"),
]

SESSIONS = {}       # token -> {username, role, superAdmin, ip, lastSeen}
FAILED_LOGINS = {}  # ip -> {count, firstFail, lockedUntil}
SESSION_TTL = 1800  # 30 min
STATUS_CACHE = {"data": None, "ts": 0.0}
EVENTS_CACHE = {"data": None, "ts": 0.0}
DRIVE_SCOPE = None
LOCATED = {}


def log_audit(msg: str):
    line = f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {msg}\n"
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass
    sys.stdout.write(line)
    sys.stdout.flush()


def find_perccli():
    for c in PERCCLI_CANDIDATES:
        if c and os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def read_roles_map() -> dict:
    if not os.path.exists(ROLES_FILE):
        return {}
    try:
        with open(ROLES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return {str(k).lower(): str(v).lower() for k, v in data.items()}
    except Exception:
        return {}


def save_roles_map(m: dict):
    tmp = ROLES_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(dict(sorted(m.items())), f, indent=2)
    os.chmod(tmp, 0o600)
    os.replace(tmp, ROLES_FILE)


def normalize_pve_user(u: str) -> str:
    u = (u or "").strip()
    if not u:
        return ""
    if "@" not in u:
        # Se existir no user.cfg apenas em @pve, usa @pve; caso contrario assume @pam
        users = read_pve_users_raw()
        matches = [x["userid"] for x in users if x["userid"].split("@")[0].lower() == u.lower()]
        if len(matches) == 1:
            return matches[0]
        return f"{u}@pam"
    return u


def is_super_admin(userid: str) -> bool:
    return normalize_pve_user(userid).lower() == "root@pam"


def get_effective_role(userid: str) -> str:
    uid = normalize_pve_user(userid).lower()
    if not uid:
        return "blocked"
    if uid == "root@pam":
        return "admin"
    roles = read_roles_map()
    r = roles.get(uid, "operator")
    return r if r in ("admin", "operator", "blocked") else "operator"


def read_pve_users_raw() -> list:
    """Le os usuarios diretamente do /etc/pve/user.cfg do Proxmox VE."""
    out = []
    seen = set()
    user_cfg = "/etc/pve/user.cfg"
    if os.path.exists(user_cfg):
        try:
            with open(user_cfg, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    line = line.strip()
                    # Formato PVE: user:userid:enable:expire:firstname:lastname:email:comment:...
                    if line.startswith("user:"):
                        parts = line.split(":")
                        if len(parts) >= 3:
                            uid = parts[1].strip()
                            enabled = parts[2].strip() != "0"
                            fname = parts[4].strip() if len(parts) > 4 else ""
                            lname = parts[5].strip() if len(parts) > 5 else ""
                            comment = parts[7].strip() if len(parts) > 7 else ""
                            label = " ".join(x for x in (fname, lname, comment) if x).strip()
                            seen.add(uid.lower())
                            out.append({
                                "userid": uid,
                                "enabled": enabled,
                                "comment": label,
                            })
        except Exception as e:
            log_audit(f"Aviso ao ler /etc/pve/user.cfg: {e}")
    if "root@pam" not in seen:
        out.insert(0, {"userid": "root@pam", "enabled": True, "comment": "Proxmox VE Superuser"})
    return out


def list_users_with_roles() -> list:
    raw = read_pve_users_raw()
    roles = read_roles_map()
    result = []
    seen = set()
    for u in raw:
        uid = u["userid"]
        seen.add(uid.lower())
        realm = uid.split("@")[1] if "@" in uid else "pam"
        result.append({
            "username": uid,
            "realm": realm,
            "enabled": bool(u["enabled"]),
            "superAdmin": is_super_admin(uid),
            "role": get_effective_role(uid),
            "comment": u.get("comment", ""),
        })
    for uid_lower, r in sorted(roles.items()):
        if uid_lower not in seen:
            realm = uid_lower.split("@")[1] if "@" in uid_lower else "pam"
            result.append({
                "username": uid_lower,
                "realm": realm,
                "enabled": True,
                "superAdmin": is_super_admin(uid_lower),
                "role": get_effective_role(uid_lower),
                "comment": "Configurado em roles.json",
            })
    return result


def authenticate_pve(raw_user: str, password: str) -> dict:
    if not raw_user or not password:
        return {"ok": False, "message": "Informe usuário e senha."}
    userid = normalize_pve_user(raw_user)
    for u in read_pve_users_raw():
        if u["userid"].lower() == userid.lower():
            userid = u["userid"]
            if not u["enabled"]:
                return {"ok": False, "message": f"A conta '{userid}' está desativada no Proxmox VE."}
            break

    # Autentica contra a API local do Proxmox VE (porta 8006)
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        form = urllib.parse.urlencode({"username": userid, "password": password}).encode("utf-8")
        req = urllib.request.Request(
            "https://127.0.0.1:8006/api2/json/access/ticket",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, context=ctx, timeout=8) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            if not body.get("data", {}).get("ticket"):
                return {"ok": False, "message": "Usuário ou senha inválidos no Proxmox VE."}
    except urllib.error.HTTPError:
        return {"ok": False, "message": "Usuário ou senha inválidos no Proxmox VE."}
    except Exception as e:
        return {"ok": False, "message": f"Falha ao validar no Proxmox VE (127.0.0.1:8006): {e}"}

    role = get_effective_role(userid)
    if role == "blocked":
        return {"ok": False, "message": f"Acesso ao PERC Manager bloqueado para '{userid}'."}
    return {"ok": True, "username": userid, "role": role, "superAdmin": is_super_admin(userid)}


def invoke_perc(args: str, timeout: int = 90) -> dict:
    bin_path = find_perccli()
    if not bin_path:
        raise RuntimeError("perccli64 nao encontrado")
    t0 = time.time()
    p = subprocess.run([bin_path] + args.split(), capture_output=True, text=True, timeout=timeout, cwd=LOG_DIR)
    return {"code": p.returncode, "out": p.stdout, "err": p.stderr, "ms": int((time.time() - t0) * 1000)}


def extract_json(text: str):
    if not text:
        return None
    a, b = text.find("{"), text.rfind("}")
    return text[a:b + 1] if (a >= 0 and b > a) else None


def perc_ok(j: str) -> bool:
    return bool(j and re.search(r'"Command Status"\s*:\s*\{[^}]*"Status"\s*:\s*"Success"', j))


def get_status_json(force: bool = False) -> str:
    global DRIVE_SCOPE
    if not force and STATUS_CACHE["data"] and (time.time() - STATUS_CACHE["ts"] < 3):
        return STATUS_CACHE["data"]
    t0 = time.time()
    host = socket.gethostname()
    bin_path = find_perccli()
    if bin_path:
        errors = []
        r_ctrl = invoke_perc("/c0 show all J")
        ctrl = extract_json(r_ctrl["out"])
        if perc_ok(ctrl):
            drives = None
            scopes = ["/c0/eall/sall", "/c0/sall"]
            if DRIVE_SCOPE in scopes:
                scopes = [DRIVE_SCOPE] + [s for s in scopes if s != DRIVE_SCOPE]
            for sc in scopes:
                r_d = invoke_perc(f"{sc} show all J")
                j = extract_json(r_d["out"])
                if perc_ok(j) and '"Drive /c0' in j:
                    drives = j
                    DRIVE_SCOPE = sc
                    break
                if not drives:
                    drives = j
            bbu = None
            for b in ("/c0/bbu", "/c0/cv"):
                r_b = invoke_perc(f"{b} show all J")
                j = extract_json(r_b["out"])
                if perc_ok(j):
                    bbu = j
                    break
                if not bbu:
                    bbu = j
            payload = json.dumps({
                "ok": True,
                "source": "live",
                "version": VERSION,
                "host": host,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "admin": (os.geteuid() == 0),
                "driveScope": DRIVE_SCOPE,
                "durationMs": int((time.time() - t0) * 1000),
                "located": list(LOCATED.keys()),
                "overrides": {},
                "pcie": {},
                "errors": errors,
                "controller": ctrl,
                "drives": drives,
                "bbu": bbu,
            })
            STATUS_CACHE["data"] = payload
            STATUS_CACHE["ts"] = time.time()
            if time.time() - METRICS_STATE["last_ts"] >= METRICS_INTERVAL_SEC:
                try:
                    save_metrics_snapshot(ctrl, drives, bbu)
                except Exception as e:
                    log_audit(f"Aviso ao gravar metrica: {e}")
            return payload

    with open(SAMPLE_FILE, "r", encoding="utf-8") as f:
        sample = json.load(f)
    return json.dumps({
        "ok": True,
        "source": "demo",
        "version": VERSION,
        "host": host,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "admin": True,
        "durationMs": int((time.time() - t0) * 1000),
        "located": list(LOCATED.keys()),
        "overrides": {},
        "errors": [],
        "sample": sample,
    })


def prune_metrics_file():
    now = time.time()
    if now - METRICS_STATE["last_prune"] < 6 * 3600:
        return
    METRICS_STATE["last_prune"] = now
    if not os.path.exists(METRICS_FILE):
        return
    cutoff = int(now) - (METRICS_RETENTION_DAYS * 86400)
    try:
        with open(METRICS_FILE, "r", encoding="utf-8") as f:
            lines = f.readlines()
        if len(lines) <= 10:
            return
        kept = []
        for ln in lines:
            m = re.match(r'^\{"ts":(\d+)', ln.strip())
            if m and int(m.group(1)) >= cutoff:
                kept.append(ln)
        if len(kept) < len(lines):
            tmp = METRICS_FILE + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.writelines(kept)
            os.replace(tmp, METRICS_FILE)
    except Exception as e:
        log_audit(f"Aviso prune_metrics_file: {e}")


def save_metrics_snapshot(ctrl_json: str, drives_json: str, bbu_json: str):
    if not ctrl_json or not drives_json:
        return None
    with METRICS_LOCK:
        now = time.time()
        ts = int(now)
        iso = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(now))

        roc = None
        ctrl_t = None
        m_roc = re.search(r'"ROC temperature\(Degree Celsius\)"\s*:\s*(-?\d+)', ctrl_json)
        if m_roc:
            roc = int(m_roc.group(1))
        m_ct = re.search(r'"Ctrl temperature\(Degree Celsius\)"\s*:\s*(-?\d+)', ctrl_json)
        if m_ct:
            ctrl_t = int(m_ct.group(1))

        bbu_t = None
        bbu_chg = None
        if bbu_json:
            m_bt = re.search(r'"Property"\s*:\s*"Temperature"\s*,\s*"Value"\s*:\s*"(-?\d+)\s*C"', bbu_json)
            if m_bt:
                bbu_t = int(m_bt.group(1))
            m_bc = re.search(r'"Property"\s*:\s*"Relative State of Charge"\s*,\s*"Value"\s*:\s*"(\d+)\s*%"', bbu_json)
            if m_bc:
                bbu_chg = int(m_bc.group(1))

        drv_entries = {}
        try:
            d_obj = json.loads(drives_json)
            d_root = d_obj.get("Controllers", [{}])[0].get("Response Data", {})
            for k, v in d_root.items():
                mm = re.match(r"^Drive /c\d+(?:/e(\d+))?/s(\d+)$", k)
                if mm and isinstance(v, list):
                    slot = str(int(mm.group(2)))
                    row = v[0] if v else {}
                    det = d_root.get(f"{k} - Detailed Information", {})
                    st_o = det.get(f"{k} State", {}) if isinstance(det, dict) else {}
                    at_o = det.get(f"{k} Device attributes", {}) if isinstance(det, dict) else {}

                    t_val = None
                    dt_str = str(st_o.get("Drive Temperature", ""))
                    mt = re.search(r"(-?\d+)\s*C", dt_str)
                    if mt:
                        t_val = int(mt.group(1))

                    drv_entries[slot] = {
                        "t": t_val,
                        "m": int(st_o.get("Media Error Count", 0) or 0),
                        "o": int(st_o.get("Other Error Count", 0) or 0),
                        "p": int(st_o.get("Predictive Failure Count", 0) or 0),
                        "sn": str(at_o.get("SN", "")).strip(),
                        "st": str(row.get("State", "")).strip(),
                    }
        except Exception as e:
            log_audit(f"Aviso parse drives em save_metrics_snapshot: {e}")

        snap = {
            "ts": ts,
            "iso": iso,
            "roc": roc,
            "ctrl": ctrl_t,
            "bbu": bbu_t,
            "bbuCharge": bbu_chg,
            "drives": drv_entries,
        }
        line = json.dumps(snap, separators=(",", ":"))
        with open(METRICS_FILE, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        METRICS_STATE["last_ts"] = now
        prune_metrics_file()
        return line


def collect_metrics_sample(force: bool = False):
    global DRIVE_SCOPE
    if not force and (time.time() - METRICS_STATE["last_ts"] < METRICS_INTERVAL_SEC):
        return None
    bin_path = find_perccli()
    if not bin_path:
        if os.path.exists(SAMPLE_FILE):
            with open(SAMPLE_FILE, "r", encoding="utf-8") as f:
                s = json.load(f)
            return save_metrics_snapshot(
                json.dumps(s.get("controller", {})),
                json.dumps(s.get("drives", {})),
                json.dumps(s.get("bbu", {})),
            )
        return None
    r_ctrl = invoke_perc("/c0 show all J")
    ctrl = extract_json(r_ctrl["out"])
    if not perc_ok(ctrl):
        return None
    drives = None
    scopes = ["/c0/eall/sall", "/c0/sall"]
    if DRIVE_SCOPE in scopes:
        scopes = [DRIVE_SCOPE] + [s for s in scopes if s != DRIVE_SCOPE]
    for sc in scopes:
        try:
            r_d = invoke_perc(f"{sc} show all J")
            j = extract_json(r_d["out"])
            if perc_ok(j) and '"Drive /c0' in j:
                drives = j
                DRIVE_SCOPE = sc
                break
            if not drives:
                drives = j
        except Exception:
            pass
    bbu = None
    for b in ("/c0/bbu", "/c0/cv"):
        try:
            r_b = invoke_perc(f"{b} show all J")
            j = extract_json(r_b["out"])
            if perc_ok(j):
                bbu = j
                break
        except Exception:
            pass
    return save_metrics_snapshot(ctrl, drives, bbu)


def get_metrics_json(rng: str = "24h") -> str:
    rng = (rng or "24h").lower()
    if rng == "7d":
        win_sec = 7 * 86400
    elif rng == "30d":
        win_sec = 30 * 86400
    else:
        rng = "24h"
        win_sec = 86400

    if not os.path.exists(METRICS_FILE):
        try:
            collect_metrics_sample(True)
        except Exception:
            pass

    now_ts = int(time.time())
    cutoff_range = now_ts - win_sec
    cutoff_24h = now_ts - 86400

    in_range = []
    in_24h = []
    total_valid = 0
    if os.path.exists(METRICS_FILE):
        try:
            with open(METRICS_FILE, "r", encoding="utf-8") as f:
                for ln in f:
                    ln = ln.strip()
                    if not ln:
                        continue
                    m = re.match(r'^\{"ts":(\d+)', ln)
                    if m:
                        total_valid += 1
                        t = int(m.group(1))
                        if t >= cutoff_range:
                            in_range.append(ln)
                        if t >= cutoff_24h:
                            in_24h.append(ln)
        except Exception:
            pass

    max_pts = 360
    if len(in_range) <= max_pts:
        sampled = in_range
    else:
        step = float(len(in_range) - 1) / float(max_pts - 1)
        sampled = [in_range[min(len(in_range) - 1, int(round(i * step)))] for i in range(max_pts)]

    pts_json = "[" + ",".join(sampled) + "]"
    pts24_json = pts_json if rng == "24h" else ("[" + ",".join(in_24h) + "]")
    return (
        '{"ok":true,"range":' + json.dumps(rng) +
        f',"intervalSec":{METRICS_INTERVAL_SEC},"retentionDays":{METRICS_RETENTION_DAYS}' +
        f',"totalSamples":{total_valid},"rangeSamples":{len(in_range)}' +
        f',"points":{pts_json},"points24h":{pts24_json}}}'
    )


def _metrics_worker():
    try:
        collect_metrics_sample(True)
    except Exception as e:
        log_audit(f"Aviso coleta inicial metricas: {e}")
    while True:
        time.sleep(30)
        if time.time() - METRICS_STATE["last_ts"] >= METRICS_INTERVAL_SEC:
            try:
                collect_metrics_sample(False)
            except Exception as e:
                log_audit(f"Aviso coleta periodica metricas: {e}")


class PercPVEHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8", cookie: str = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj: dict, cookie: str = None):
        self._send(code, json.dumps(obj).encode("utf-8"), cookie=cookie)

    def _session(self):
        tok = self.headers.get("X-PERC-Session", "").strip()
        if not tok:
            m = re.search(r"(?:^|;\s*)perc_session=([0-9a-fA-F]{32,128})", self.headers.get("Cookie", ""))
            if m:
                tok = m.group(1).lower()
        s = SESSIONS.get(tok)
        if not s:
            return None
        if time.time() - s["lastSeen"] > SESSION_TTL:
            SESSIONS.pop(tok, None)
            return None
        role = get_effective_role(s["username"])
        if role == "blocked":
            SESSIONS.pop(tok, None)
            return None
        s["role"] = role
        s["superAdmin"] = is_super_admin(s["username"])
        s["lastSeen"] = time.time()
        return s

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.lower()
        qs = urllib.parse.parse_qs(parsed.query)
        host = socket.gethostname()

        if path in ("/", "/index.html"):
            with open(INDEX_FILE, "rb") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
            return
        if path == "/favicon.ico":
            self._send(204, b"", "text/plain")
            return
        if path == "/api/health":
            self._json(200, {"ok": True, "app": "PERC Manager", "version": VERSION, "authRequired": True, "backend": "pve", "host": host})
            return
        if path == "/api/auth/me":
            s = self._session()
            if not s:
                self._json(200, {"ok": True, "authenticated": False, "backend": "pve", "host": host})
            else:
                self._json(200, {"ok": True, "authenticated": True, "backend": "pve", "host": host, "username": s["username"], "role": s["role"], "superAdmin": s["superAdmin"]})
            return

        s = self._session()
        if not s:
            self._json(401, {"ok": False, "code": "AUTH_REQUIRED", "message": "Sessão expirada ou não autenticada. Faça login."})
            return

        if path == "/api/status":
            self._send(200, get_status_json(qs.get("force", ["0"])[0] == "1").encode("utf-8"))
            return
        if path == "/api/metrics":
            rng = qs.get("range", ["24h"])[0]
            self._send(200, get_metrics_json(rng).encode("utf-8"))
            return
        if path == "/api/events":
            bin_path = find_perccli()
            if bin_path:
                try:
                    cnt = max(10, min(2000, int(qs.get("count", ["200"])[0])))
                    r = invoke_perc(f"/c0 show events type=latest={cnt}", timeout=120)
                    self._json(200, {"ok": True, "source": "live", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "error": "", "text": r["out"]})
                    return
                except Exception as e:
                    self._json(200, {"ok": False, "source": "live", "error": str(e), "text": ""})
                    return
            ev_txt = ""
            if os.path.exists(SAMPLE_FILE):
                with open(SAMPLE_FILE, "r", encoding="utf-8") as f:
                    ev_txt = str(json.load(f).get("events", ""))
            self._json(200, {"ok": True, "source": "demo", "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "error": "", "text": ev_txt})
            return
        if path == "/api/users":
            self._json(200, {"ok": True, "backend": "pve", "host": host, "canEdit": (s["role"] == "admin"), "users": list_users_with_roles()})
            return
        self._json(404, {"ok": False, "message": "Rota nao encontrada"})

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path.lower()
        ip = self.client_address[0]
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}

        if path == "/api/auth/login":
            res = authenticate_pve(body.get("username", ""), body.get("password", ""))
            if not res["ok"]:
                log_audit(f"AUTH FALHA ip={ip} user='{body.get('username','')}': {res['message']}")
                self._json(401, {"ok": False, "code": "AUTH_FAILED", "message": res["message"]})
                return
            tok = secrets.token_hex(32)
            SESSIONS[tok] = {"token": tok, "username": res["username"], "role": res["role"], "superAdmin": res["superAdmin"], "ip": ip, "lastSeen": time.time()}
            log_audit(f"AUTH LOGIN OK ip={ip} user='{res['username']}' role={res['role']}")
            self._json(200, {"ok": True, "authenticated": True, "token": tok, "username": res["username"], "role": res["role"], "superAdmin": res["superAdmin"]}, cookie=f"perc_session={tok}; HttpOnly; SameSite=Strict; Path=/")
            return

        if path == "/api/auth/logout":
            s = self._session()
            if s:
                log_audit(f"AUTH LOGOUT ip={ip} user='{s['username']}'")
                SESSIONS.pop(s["token"], None)
            self._json(200, {"ok": True, "authenticated": False}, cookie="perc_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
            return

        s = self._session()
        if not s:
            self._json(401, {"ok": False, "code": "AUTH_REQUIRED", "message": "Sessão expirada ou não autenticada."})
            return

        actor = f"{s['username']}({s['role']})@{ip}"
        if path == "/api/metrics/collect":
            try:
                ln = collect_metrics_sample(True)
                if not ln:
                    self._json(500, {"ok": False, "message": "Não foi possível coletar amostra da controladora."})
                    return
                log_audit(f"[{actor}] METRICS COLLECT manual")
                self._send(200, ('{"ok":true,"message":"Amostra coletada e gravada em metrics.jsonl.","sample":' + ln + '}').encode("utf-8"))
            except Exception as e:
                self._json(500, {"ok": False, "message": str(e)})
            return

        if path == "/api/users/role":
            if s["role"] != "admin":
                self._json(403, {"ok": False, "code": "FORBIDDEN", "message": "Apenas Administradores podem alterar permissões."})
                return
            target = normalize_pve_user(body.get("username", ""))
            new_role = str(body.get("role", "")).lower()
            if is_super_admin(target):
                self._json(400, {"ok": False, "message": "root@pam é Super Admin fixo e não pode ser alterado."})
                return
            if new_role not in ("admin", "operator", "blocked"):
                self._json(400, {"ok": False, "message": "Papel inválido."})
                return
            m = read_roles_map()
            old_role = get_effective_role(target)
            m[target.lower()] = new_role
            save_roles_map(m)
            log_audit(f"[{actor}] ROLE CHANGE user='{target}' {old_role} -> {new_role}")
            self._json(200, {"ok": True, "username": target, "previousRole": old_role, "role": new_role, "message": f"Permissão de '{target}' alterada para '{new_role}'."})
            return

        self._json(404, {"ok": False, "message": "Rota nao encontrada"})


if __name__ == "__main__":
    t = threading.Thread(target=_metrics_worker, daemon=True)
    t.start()
    srv = ThreadingHTTPServer(("0.0.0.0", PORT), PercPVEHandler)
    log_audit(f"PERC Manager PVE {VERSION} ouvindo em 0.0.0.0:{PORT}")
    srv.serve_forever()
