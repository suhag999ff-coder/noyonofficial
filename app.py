import os
import sys
import json
import base64
import hashlib
import urllib.parse
import urllib3
from datetime import datetime

from flask import Flask, render_template, request, jsonify
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import MajoRLogin_pb2 as mLpB
    import MajorLoginRes_pb2 as mLrPb
    PROTOBUF_OK = True
except ImportError as e:
    PROTOBUF_OK = False
    print(f"[WARN] Protobuf load failed: {e}")

app = Flask(__name__)

# ═══════════════════════════════════════════════════════════
#  CONSTANTS
# ═══════════════════════════════════════════════════════════
AeSkEy = b'Yg&tc%DEuh6%Zc^8'
AeSiV  = b'6oyZDr22E3ychjM%'

PLATFORM_MAP = {
    1: "Garena", 3: "Facebook", 4: "Guest", 5: "VK",
    6: "Huawei", 7: "Apple", 8: "Google", 10: "GameCenter / Line",
    11: "X (Twitter)", 13: "Apple ID", 28: "Line", 35: "TikTok",
}

UA_BROWSER = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
              "AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/120.0.0.0 Safari/537.36")
UA_ANDROID = "GarenaMSDK/4.0.30"
UA_MOBILE  = "Dalvik/2.1.0 (Linux; U; Android 11; SM-S908E Build/TP1A.220624.014)"

# ═══════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════
def enc(d): return AES.new(AeSkEy, AES.MODE_CBC, AeSiV).encrypt(pad(d, 16))
def dec(d): return unpad(AES.new(AeSkEy, AES.MODE_CBC, AeSiV).decrypt(d), 16)

def ok(data=None, msg="Success"):
    return jsonify({"success": True, "message": msg, "data": data or {}})

def err(msg, code=400):
    return jsonify({"success": False, "message": msg, "data": {}}), code

def secs(s):
    d, h = divmod(s, 86400); h, m = divmod(h, 3600); m, s = divmod(m, 60)
    return f"{d}d {h}h {m}m {s}s"

def get_player_info(tok):
    try:
        url = f"https://api-otrss.garena.com/support/callback/?access_token={tok}"
        r = requests.get(url, headers={"User-Agent": UA_BROWSER},
                         timeout=15, allow_redirects=True)
        q = urllib.parse.parse_qs(urllib.parse.urlparse(r.url).query)
        return {
            "uid": q.get("account_id", ["Unknown"])[0],
            "nickname": q.get("nickname", ["Unknown"])[0],
            "region": q.get("region", ["Unknown"])[0],
        }
    except Exception:
        return {"uid": "Unknown", "nickname": "Unknown", "region": "Unknown"}

def get_bind_info(tok):
    try:
        r = requests.get(
            "https://100067.connect.garena.com/game/account_security/bind:get_bind_info",
            params={'app_id': "100067", 'access_token': tok},
            headers={'User-Agent': UA_ANDROID,
                     'Connection': "Keep-Alive",
                     'Accept-Encoding': "gzip"},
            timeout=15,
        )
        return r.json()
    except Exception as e:
        return {"result": -1, "error": str(e)}

def build_majorlogin(tok, open_id, p_type):
    m = mLpB.MajorLogin()
    m.event_time = str(datetime.now())[:-7]
    m.game_name = "free fire"
    m.platform_id = p_type
    m.client_version = "1.120.1"
    m.system_software = "Android OS 9 / API-28"
    m.system_hardware = "Handheld"
    m.telecom_operator = "Verizon"
    m.network_type = "WIFI"
    m.screen_width = 1920
    m.screen_height = 1080
    m.screen_dpi = "280"
    m.processor_details = "ARM64 FP ASIMD AES VMH | 2865 | 4"
    m.memory = 3003
    m.gpu_renderer = "Adreno (TM) 640"
    m.gpu_version = "OpenGL ES 3.1 v1.46"
    m.unique_device_id = "Google|34a7dcdf-a7d5-4cb6-8d7e-3b0e448a0c57"
    m.client_ip = "223.191.51.89"
    m.language = "en"
    m.open_id = open_id
    m.open_id_type = str(p_type)
    m.device_type = "Handheld"
    m.access_token = tok
    m.platform_sdk_id = 1
    m.client_using_version = "7428b253defc164018c604a1ebbfebdf"
    m.login_by = 3
    m.channel_type = 3
    m.cpu_type = 2
    m.cpu_architecture = "64"
    m.client_version_code = "2019118695"
    m.login_open_id_type = p_type
    m.origin_platform_type = str(p_type)
    m.primary_platform_type = str(p_type)
    return enc(m.SerializeToString())

def _varint(data, off):
    res = 0; sh = 0
    while off < len(data):
        b = data[off]; off += 1
        res |= (b & 0x7f) << sh
        if not (b & 0x80): break
        sh += 7
    return res, off

def _record(data):
    rec = {}; off = 0
    while off < len(data):
        tag, off = _varint(data, off)
        wt, f = tag & 7, tag >> 3
        if wt == 0:
            v, off = _varint(data, off)
            if f == 1: rec['ts'] = v
            elif f == 2: rec['ram'] = v
        elif wt == 2:
            ln, off = _varint(data, off)
            v = data[off:off+ln]; off += ln
            if f == 3: rec['dev'] = v.decode(errors='ignore')
            elif f == 4: rec['arch'] = v.decode(errors='ignore')
        else: break
    return rec

def _history(data):
    recs = []; off = 0
    while off < len(data):
        tag, off = _varint(data, off)
        wt, f = tag & 7, tag >> 3
        if wt == 0: v, off = _varint(data, off)
        elif wt == 2:
            ln, off = _varint(data, off)
            v = data[off:off+ln]; off += ln
            if f == 1: recs.append(_record(v))
        else: break
    return recs

# ═══════════════════════════════════════════════════════════
#  ROUTES
# ═══════════════════════════════════════════════════════════
@app.route("/")
def home():
    return render_template("index.html")

# ── Bind Info ──────────────────────────────────────────────
@app.route("/api/bind-info", methods=["POST"])
def api_bind_info():
    tok = (request.json or {}).get("access_token", "").strip()
    if not tok: return err("Access token required")
    player = get_player_info(tok)
    bind = get_bind_info(tok)
    email = bind.get("email", "")
    email_to_be = bind.get("email_to_be", "")
    cd = bind.get("request_exec_countdown", 0)
    return ok({
        "player": player,
        "email": email or None,
        "pending_email": email_to_be or None,
        "countdown": secs(cd) if email_to_be else None,
        "result": bind.get("result", -1),
    })

# ── Bind Email ─────────────────────────────────────────────
@app.route("/api/bind/send-otp", methods=["POST"])
def bind_send_otp():
    d = request.json or {}
    tok, email = d.get("access_token", "").strip(), d.get("email", "").strip()
    if not tok or not email: return err("Token & email required")
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:send_otp",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data={"email": email, "locale": "en_PK", "region": "PK",
              "app_id": "100067", "access_token": tok}, timeout=20)
    return ok({"raw": r.json()}) if r.status_code == 200 else err(r.text)

@app.route("/api/bind/verify-otp", methods=["POST"])
def bind_verify_otp():
    d = request.json or {}
    tok, email, otp = (d.get("access_token", "").strip(),
                       d.get("email", "").strip(),
                       d.get("otp", "").strip())
    if not all([tok, email, otp]): return err("Missing fields")
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:verify_otp",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data={"app_id": "100067", "access_token": tok, "email": email,
              "code": otp, "otp": otp, "type": "1"}, timeout=20)
    js = r.json()
    if not js.get("verifier_token"):
        return err("No verifier_token received")
    return ok({"verifier_token": js["verifier_token"]})

@app.route("/api/bind/create", methods=["POST"])
def bind_create():
    d = request.json or {}
    tok, email = d.get("access_token", "").strip(), d.get("email", "").strip()
    vt, sc = d.get("verifier_token", "").strip(), d.get("security_code", "").strip()
    if not all([tok, email, vt, sc]): return err("Missing fields")
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:create_bind_request",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data={"email": email, "app_id": "100067", "access_token": tok,
              "verifier_token": vt, "secondary_password": sc}, timeout=20)
    return ok({"raw": r.json()})

# ── Change Bind ────────────────────────────────────────────
@app.route("/api/change/send-old-otp", methods=["POST"])
def change_send_old_otp():
    d = request.json or {}
    tok, email = d.get("access_token", "").strip(), d.get("email", "").strip()
    if not tok or not email: return err("Token & email required")
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:send_otp",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data={"email": email, "locale": "en_PK", "region": "PK",
              "app_id": "100067", "access_token": tok}, timeout=20)
    return ok({"raw": r.json()})

@app.route("/api/change/verify-old", methods=["POST"])
def change_verify_old():
    d = request.json or {}
    tok, email = d.get("access_token", "").strip(), d.get("email", "").strip()
    method = d.get("method")  # 'otp' or 'code'
    if method == "otp":
        payload = {"email": email, "app_id": "100067",
                   "access_token": tok, "otp": d.get("otp", "").strip()}
    else:
        sc = d.get("security_code", "").strip()
        payload = {"email": email, "app_id": "100067",
                   "access_token": tok,
                   "secondary_password": hashlib.sha256(sc.encode()).hexdigest()}
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:verify_identity",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data=payload, timeout=20)
    js = r.json()
    if not js.get("identity_token"):
        return err("Identity verification failed")
    return ok({"identity_token": js["identity_token"]})

@app.route("/api/change/send-new-otp", methods=["POST"])
def change_send_new_otp():
    d = request.json or {}
    tok, email = d.get("access_token", "").strip(), d.get("email", "").strip()
    if not tok or not email: return err("Token & email required")
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:send_otp",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data={"email": email, "locale": "en_PK", "region": "PK",
              "app_id": "100067", "access_token": tok}, timeout=20)
    return ok({"raw": r.json()})

@app.route("/api/change/verify-new", methods=["POST"])
def change_verify_new():
    d = request.json or {}
    tok, email, otp = (d.get("access_token", "").strip(),
                       d.get("email", "").strip(),
                       d.get("otp", "").strip())
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:verify_otp",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data={"email": email, "app_id": "100067",
              "access_token": tok, "otp": otp}, timeout=20)
    js = r.json()
    if not js.get("verifier_token"):
        return err("No verifier_token")
    return ok({"verifier_token": js["verifier_token"]})

@app.route("/api/change/create", methods=["POST"])
def change_create():
    d = request.json or {}
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:create_rebind_request",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data={"identity_token": d.get("identity_token", ""),
              "email": d.get("email", ""),
              "app_id": "100067",
              "verifier_token": d.get("verifier_token", ""),
              "access_token": d.get("access_token", "")}, timeout=20)
    return ok({"raw": r.json()})

# ── Unbind ─────────────────────────────────────────────────
@app.route("/api/unbind/send-otp", methods=["POST"])
def unbind_send_otp():
    d = request.json or {}
    tok, email = d.get("access_token", "").strip(), d.get("email", "").strip()
    if not tok or not email: return err("Token & email required")
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:send_otp",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data={"email": email, "locale": "en_PK", "region": "PK",
              "app_id": "100067", "access_token": tok}, timeout=20)
    return ok({"raw": r.json()})

@app.route("/api/unbind/verify", methods=["POST"])
def unbind_verify():
    d = request.json or {}
    tok, email = d.get("access_token", "").strip(), d.get("email", "").strip()
    method = d.get("method")
    if method == "otp":
        payload = {"email": email, "app_id": "100067",
                   "access_token": tok, "otp": d.get("otp", "").strip()}
    else:
        sc = d.get("security_code", "").strip()
        payload = {"email": email, "app_id": "100067",
                   "access_token": tok,
                   "secondary_password": hashlib.sha256(sc.encode()).hexdigest()}
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:verify_identity",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data=payload, timeout=20)
    js = r.json()
    if not js.get("identity_token"):
        return err("Identity verification failed")
    return ok({"identity_token": js["identity_token"]})

@app.route("/api/unbind/create", methods=["POST"])
def unbind_create():
    d = request.json or {}
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:create_unbind_request",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data={"app_id": "100067",
              "access_token": d.get("access_token", ""),
              "identity_token": d.get("identity_token", "")}, timeout=20)
    return ok({"raw": r.json()})

# ── Cancel Bind ────────────────────────────────────────────
@app.route("/api/cancel-bind", methods=["POST"])
def cancel_bind():
    tok = (request.json or {}).get("access_token", "").strip()
    if not tok: return err("Token required")
    r = requests.post(
        "https://100067.connect.garena.com/game/account_security/bind:cancel_request",
        headers={"User-Agent": UA_ANDROID,
                 "Content-Type": "application/x-www-form-urlencoded"},
        data={"app_id": "100067", "access_token": tok}, timeout=20)
    return ok({"raw": r.json()})

# ── EAT → Access Token ─────────────────────────────────────
@app.route("/api/eat-to-token", methods=["POST"])
def eat_to_token():
    raw = (request.json or {}).get("eat", "").strip()
    if not raw: return err("EAT token required")
    eat = raw
    if "http" in raw or "?" in raw:
        q = urllib.parse.parse_qs(urllib.parse.urlparse(raw).query)
        eat = q.get("eat", [""])[0]
    if not eat: return err("No eat param found")
    try:
        r = requests.get(
            f"https://api-otrss.garena.com/support/callback/?access_token={eat}",
            headers={"User-Agent": UA_BROWSER},
            allow_redirects=True, timeout=20)
        p = urllib.parse.parse_qs(urllib.parse.urlparse(r.url).query)
        if "access_token" not in p: return err("EAT expired or invalid")
        return ok({
            "access_token": p["access_token"][0],
            "nickname": urllib.parse.unquote(p.get("nickname", [""])[0]),
            "account_id": p.get("account_id", [""])[0],
            "region": p.get("region", [""])[0],
        })
    except Exception as e:
        return err(str(e))

# ── Revoke Token ───────────────────────────────────────────
@app.route("/api/revoke-token", methods=["POST"])
def revoke_token():
    tok = (request.json or {}).get("access_token", "").strip()
    if not tok: return err("Token required")
    player = get_player_info(tok)
    if player["uid"] == "Unknown": return err("Token already invalid/expired")
    r = requests.get(
        f"https://100067.connect.garena.com/oauth/logout"
        f"?access_token={tok}"
        f"&refresh_token=1380dcb63ab3a077dc05bdf0b25ba4497c403a5b4eae96d7203010eafa6c83a8",
        headers={"User-Agent": UA_BROWSER}, timeout=20)
    if r.status_code == 200 and "error" not in r.text:
        return ok({"player": player})
    return err("Failed to revoke token")

# ── Login History ──────────────────────────────────────────
@app.route("/api/login-history", methods=["POST"])
def login_history():
    if not PROTOBUF_OK: return err("Protobuf modules missing")
    tok = (request.json or {}).get("token", "").strip()
    if not tok: return err("Token required")

    jwt = None
    if tok.startswith("ey") and "." in tok:
        jwt = tok
    else:
        # resolve open_id
        oId = None
        try:
            r = requests.get(
                f"https://100067.connect.garena.com/oauth/token/inspect?token={tok}",
                headers={"User-Agent": UA_BROWSER}, timeout=10).json()
            oId = r.get("open_id")
        except Exception: pass
        if not oId:
            try:
                r = requests.get(
                    "https://prod-api.reward.ff.garena.com/redemption/api/auth/inspect_token/",
                    headers={"access-token": tok, "user-agent": UA_BROWSER},
                    verify=False, timeout=10).json()
                uid = r.get("uid")
                if uid:
                    r2 = requests.post(
                        "https://topup.pk/api/auth/player_id_login",
                        json={"app_id": 100067, "login_id": str(uid)},
                        verify=False, timeout=10).json()
                    oId = r2.get("open_id")
            except Exception: pass
        if not oId: return err("Failed to extract Open ID")

        for p_type in [8, 3, 4, 6]:
            try:
                body = build_majorlogin(tok, oId, p_type)
                r = requests.post(
                    "https://loginbp.ppmainecoonghj.com/MajorLogin",
                    headers={"User-Agent": UA_MOBILE,
                             "Content-Type": "application/octet-stream",
                             "X-GA": "v1 1",
                             "X-Unity-Version": "2018.4.11f1",
                             "ReleaseVersion": "OB55"},
                    data=body, timeout=15, verify=False)
                if r.status_code == 200:
                    try:
                        res = mLrPb.MajorLoginRes()
                        res.ParseFromString(dec(r.content))
                    except Exception:
                        res = mLrPb.MajorLoginRes()
                        res.ParseFromString(r.content)
                    if res.token:
                        jwt = res.token
                        break
            except Exception: continue
        if not jwt: return err("MajorLogin failed for all platforms")

    # decode JWT payload
    player = {}
    try:
        p_b64 = jwt.split(".")[1]
        p_b64 += "=" * ((4 - len(p_b64) % 4) % 4)
        pl = json.loads(base64.urlsafe_b64decode(p_b64).decode("utf-8"))
        player = {
            "nickname": urllib.parse.unquote(pl.get("nickname", "Unknown")),
            "account_id": str(pl.get("account_id", "Unknown")),
            "region": pl.get("lock_region", "Unknown"),
            "platform": PLATFORM_MAP.get(pl.get("external_type", 0), "Unknown"),
        }
    except Exception:
        pass

    # fetch login history
    try:
        r = requests.post(
            "https://client.ind.freefiremobile.com/GetLoginHistory",
            headers={"Authorization": f"Bearer {jwt}",
                     "X-Unity-Version": "2018.4.11f1",
                     "X-GA": "v1 1",
                     "ReleaseVersion": "OB55",
                     "Content-Type": "application/x-www-form-urlencoded",
                     "User-Agent": UA_MOBILE,
                     "Host": "client.ind.freefiremobile.com",
                     "Connection": "close"},
            data=enc(b""), timeout=20, verify=False)
        if r.status_code != 200: return err(f"History HTTP {r.status_code}")
        try: raw = dec(r.content)
        except Exception: raw = r.content
        recs = _history(raw)
        out = []
        for i, rec in enumerate(recs, 1):
            ts = rec.get("ts", 0)
            try: date = datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
            except Exception: date = "Invalid"
            out.append({
                "index": i, "timestamp": ts, "date": date,
                "device": rec.get("dev", "Unknown"),
                "arch": rec.get("arch", "Unknown"),
                "ram": rec.get("ram", 0),
            })
        return ok({"player": player, "records": out})
    except Exception as e:
        return err(str(e))

# ── Bound Accounts ─────────────────────────────────────────
@app.route("/api/bound-accounts", methods=["POST"])
def bound_accounts():
    tok = (request.json or {}).get("access_token", "").strip()
    if not tok: return err("Token required")
    try:
        r = requests.get(
            "https://100067.connect.garena.com/bind/app/platform/info/get",
            params={"access_token": tok},
            headers={"User-Agent": UA_ANDROID,
                     "Connection": "Keep-Alive",
                     "Accept-Encoding": "gzip"}, timeout=15)
        if r.status_code != 200: return err(f"HTTP {r.status_code}")
        d = r.json()
        return ok({
            "bound": [{"id": p, "name": PLATFORM_MAP.get(p, f"Unknown ({p})")}
                      for p in d.get("bounded_accounts", [])],
            "available": [{"id": p, "name": PLATFORM_MAP.get(p, f"Unknown ({p})")}
                          for p in d.get("available_platforms", [])],
        })
    except Exception as e:
        return err(str(e))

# ── Access → JWT ───────────────────────────────────────────
@app.route("/api/access-to-jwt", methods=["POST"])
def access_to_jwt():
    tok = (request.json or {}).get("access_token", "").strip()
    if not tok: return err("Token required")
    try:
        r = requests.get(
            f"https://acesstojwt-sigma.vercel.app/token?access_token={tok}",
            headers={"User-Agent": UA_BROWSER}, timeout=25)
        if r.status_code != 200: return err(f"HTTP {r.status_code}")
        raw = r.text.strip()
        jwt = None
        try:
            j = json.loads(raw)
            if isinstance(j, dict) and "token" in j: jwt = j["token"]
        except Exception: jwt = raw
        if not jwt or len(jwt) < 20: return err("Invalid token format")
        return ok({"jwt": jwt})
    except Exception as e:
        return err(str(e))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)), debug=False)