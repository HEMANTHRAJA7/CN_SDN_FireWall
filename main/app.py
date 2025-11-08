# app.py
import os, json, bcrypt, base64, secrets
from datetime import datetime
from flask import (Flask, render_template, request, jsonify, session,
                   redirect, url_for, send_from_directory)
from flask_socketio import SocketIO, emit, join_room, leave_room, disconnect
import re

# --- App setup ---
app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = "super_secret_key_replace_this"
socketio = SocketIO(app, cors_allowed_origins="*", manage_session=False)

@app.after_request
def add_ngrok_skip_warning_header(response):
    response.headers["ngrok-skip-browser-warning"] = "true"
    return response

# --- File paths & ensure directories ---
DATA_DIR = "data"
USERS_FILE = os.path.join(DATA_DIR, "users.json")
ROOMS_FILE = os.path.join(DATA_DIR, "rooms.json")
MESSAGES_DIR = os.path.join(DATA_DIR, "messages")
UPLOADS_DIR = "uploads"

APPEAL_CHATS_DIR = os.path.join(DATA_DIR, "appeal_chats")
os.makedirs(APPEAL_CHATS_DIR, exist_ok=True)
APPEALS_FILE = os.path.join(DATA_DIR, "appeals.json")

os.makedirs(DATA_DIR, exist_ok=True)
if not os.path.exists(APPEALS_FILE):
    with open(APPEALS_FILE, "w") as f:
        json.dump({}, f, indent=2)

os.makedirs(MESSAGES_DIR, exist_ok=True)
os.makedirs(UPLOADS_DIR, exist_ok=True)

# --- Helpers ---
def load_json(path, default=None):
    if default is None:
        default = {}
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(default, f, indent=2)
        return default.copy()
    with open(path, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            return default.copy()

def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

def append_message(room, text):
    os.makedirs(MESSAGES_DIR, exist_ok=True)
    fname = os.path.join(MESSAGES_DIR, f"{room}.txt")
    with open(fname, "a", encoding="utf-8") as f:
        f.write(f"{datetime.utcnow().isoformat()} {text}\n")

# --- Initialize defaults if missing ---
if not os.path.exists(USERS_FILE):
    hashed = bcrypt.hashpw("admin123".encode(), bcrypt.gensalt()).decode()
    save_json(USERS_FILE, {
        "admin": {
            "password": hashed, "role": "admin",
            "banned": False, "muted": False,
            "approved_rooms": []
        }
    })
if not os.path.exists(ROOMS_FILE):
    save_json(ROOMS_FILE, {"general": {"locked": False, "members": [], "created_by": "system"}})

# --- In-memory state ---
connected_sids = {}   # sid -> username
user_sids = {}        # username -> set(sids)
room_requests = {}    # room -> list(username)
user_rooms = {}       # username -> current room (students only; admin may be None)

# --- Routes ---
@app.route("/signup", methods=["POST"])
def signup():
    data = request.get_json() or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    role = (data.get("role") or "student").lower()
    email = (data.get("email") or "").strip()
    identity = (data.get("identity") or "").strip()  # admin_id or reg_no

    # --- Validation checks ---
    if not username or not password or not email or not identity:
        return jsonify({"status": "error", "message": "All fields are required"}), 400

    # Email format
    email_pattern = r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$"
    if not re.match(email_pattern, email):
        return jsonify({"status": "error", "message": "Invalid email format"}), 400

    # Password policy
    if len(password) < 8:
        return jsonify({"status": "error", "message": "Password must be at least 8 characters long"}), 400
    if not any(c.isupper() for c in password):
        return jsonify({"status": "error", "message": "Password must contain at least one uppercase letter"}), 400
    if not any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?/" for c in password):
        return jsonify({"status": "error", "message": "Password must contain at least one special character"}), 400

    # Role-based identity format
    if role == "admin":
        if not identity.startswith("ADM"):
            return jsonify({"status": "error", "message": "Invalid Admin ID format (must start with ADM)"}), 400
    elif role == "student":
        if not identity.startswith("REG"):
            return jsonify({"status": "error", "message": "Invalid Registration Number format (must start with REG)"}), 400
    else:
        return jsonify({"status": "error", "message": "Invalid role"}), 400

    # Existence checks
    users = load_json(USERS_FILE, {})
    if username in users:
        return jsonify({"status": "error", "message": "Username already exists"}), 409
    if any(u.get("email") == email for u in users.values()):
        return jsonify({"status": "error", "message": "Email already registered"}), 409
    if any(u.get("identity") == identity for u in users.values()):
        return jsonify({"status": "error", "message": "Identity already registered"}), 409

    # Create user
    hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
    users[username] = {
        "password": hashed,
        "email": email,
        "role": role,
        "identity": identity,
        "banned": False,
        "muted": False,
        "approved_rooms": []
        # Optional: "ip": "10.0.0.x" (add manually for SDN bans)
    }
    save_json(USERS_FILE, users)
    return jsonify({"status": "success", "message": "Account created successfully"})

@app.route("/")
def login_page():
    return render_template("login.html")

@app.route("/signup_page")
def signup_page():
    return render_template("signup.html")

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json() or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    role = (data.get("role") or "").lower()
    identity = (data.get("identity") or "").strip()
    users = load_json(USERS_FILE, {})

    if username not in users:
        return jsonify({"status": "error", "message": "User not found"}), 404

    user = users[username]

    # Verify role
    if user.get("role") != role:
        return jsonify({"status": "error", "message": "Invalid user role"}), 403

    # Verify identity
    if user.get("identity") != identity:
        return jsonify({"status": "error", "message": "Invalid ID or Registration Number"}), 401

    # Verify password
    if not bcrypt.checkpw(password.encode(), user["password"].encode()):
        return jsonify({"status": "error", "message": "Invalid password"}), 401

    if user.get("banned"):
        return jsonify({"status": "error", "message": "You are banned"}), 403

    session["username"] = username
    session["role"] = user["role"]

    return jsonify({"status": "success", "username": username, "role": user["role"]})

@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login_page"))

# Role-based pages
@app.route("/admin")
def admin_page():
    if "role" in session and session["role"] == "admin":
        return render_template("chat.html")
    return redirect(url_for("login_page"))

@app.route("/student")
def student_page():
    if "role" in session and session["role"] == "student":
        return render_template("chat.html")
    return redirect(url_for("login_page"))

@app.route("/whoami")
def whoami():
    if "username" in session and "role" in session:
        return jsonify({"username": session["username"], "role": session["role"]})
    return jsonify({"username": None, "role": None}), 401

@app.route("/rooms")
def rooms_list():
    rooms = load_json(ROOMS_FILE, {})
    out = {r: {"locked": rooms[r].get("locked", False), "members": rooms[r].get("members", [])} for r in rooms}
    return jsonify(out)

@app.route("/uploads/<filename>")
def uploaded_file(filename):
    return send_from_directory(UPLOADS_DIR, filename, as_attachment=True)

@app.route("/appeal_chat_history/<username>")
def appeal_chat_history(username):
    current = session.get("username")
    role = session.get("role")
    if role != "admin" and current != username:
        return jsonify({"status": "error", "message": "Unauthorized"}), 403
    history = load_chat_history(username)
    return jsonify({"status": "success", "history": history})

# --- Socket handlers ---
@socketio.on("connect")
def on_connect():
    sid = request.sid
    username = session.get("username")
    print(f"[connect] sid={sid} username={username}")

    if username:
        connected_sids[sid] = username
        user_sids.setdefault(username, set()).add(sid)

        emit("online_users", {"users": sorted(list(set(connected_sids.values())))}, broadcast=True)

        if session.get("role") == "admin":
            emit("pending_requests", {"queue": room_requests}, room=sid)

        rooms = load_json(ROOMS_FILE, {})
        if "general" not in rooms:
            rooms["general"] = {"locked": False, "members": [], "created_by": "system"}
            save_json(ROOMS_FILE, rooms)

        join_room("general")
        rooms["general"].setdefault("members", [])
        if username not in rooms["general"]["members"]:
            rooms["general"]["members"].append(username)
            save_json(ROOMS_FILE, rooms)

        emit("system_message", {
            "msg": f"👋 Welcome to <b>Let'sConnect</b>, {username}! You are now connected to the <b>general</b> room."
        }, room=sid)
    else:
        emit("system_message", {"msg": "Connected as guest. Please login to chat."}, room=sid)

@socketio.on("disconnect")
def on_disconnect():
    sid = request.sid
    username = connected_sids.pop(sid, None)
    print(f"[disconnect] sid={sid} username={username}")
    if username:
        user_sids.get(username, set()).discard(sid)
        if not user_sids.get(username):
            user_sids.pop(username, None)
        emit("online_users", {"users": sorted(list(set(connected_sids.values())))}, broadcast=True)

# Create room (admin)
@socketio.on("create_room")
def on_create_room(data):
    username = session.get("username")
    role = session.get("role")
    room = (data.get("room") or "").strip() if isinstance(data, dict) else ""
    if not username:
        emit("system_message", {"msg": "You must be logged in to create rooms."}, room=request.sid)
        return
    if role != "admin":
        emit("system_message", {"msg": "Only admins can create rooms."}, room=request.sid)
        return
    if not room:
        emit("system_message", {"msg": "Room name required."}, room=request.sid)
        return

    rooms = load_json(ROOMS_FILE, {})
    if room in rooms:
        emit("system_message", {"msg": f"Room '{room}' already exists."}, room=request.sid)
        return

    rooms[room] = {"locked": False, "members": []}
    save_json(ROOMS_FILE, rooms)

    emit("new_room", {"room": room}, broadcast=True)
    emit("system_message", {"msg": f"Room '{room}' created by {username}."}, broadcast=True)
    emit("rooms_list", {r: {"locked": rooms[r].get("locked", False)} for r in rooms}, broadcast=True)

# Delete room (admin)
@socketio.on("delete_room")
def on_delete_room(data):
    username = session.get("username")
    print(f"[delete_room] by {username} -> {data}")
    if session.get("role") != "admin":
        emit("system_message", {"msg": "Only admins can delete rooms."}, room=request.sid)
        return
    room = (data.get("room") or "").strip()
    if not room:
        emit("system_message", {"msg": "Room name required."}, room=request.sid)
        return
    rooms = load_json(ROOMS_FILE, {})
    if room not in rooms:
        emit("system_message", {"msg": f"Room '{room}' not found."}, room=request.sid)
        return
    if room == "general":
        emit("system_message", {"msg": "Cannot delete default 'general' room."}, room=request.sid)
        return

    rooms.pop(room, None)
    save_json(ROOMS_FILE, rooms)

    try:
        os.remove(os.path.join(MESSAGES_DIR, f"{room}.txt"))
    except OSError:
        pass

    room_requests.pop(room, None)
    users = load_json(USERS_FILE, {})
    changed = False
    for u, v in users.items():
        if "approved_rooms" in v and room in v["approved_rooms"]:
            v["approved_rooms"].remove(room)
            changed = True
    if changed:
        save_json(USERS_FILE, users)

    emit("room_deleted", {"room": room}, broadcast=True)
    emit("system_message", {"msg": f"Room '{room}' deleted by {username}"}, broadcast=True)
    emit("force_leave_room", {"room": room, "msg": f"The room '{room}' was deleted by admin. Please join another room."}, room=room)

# Request join (student)
@socketio.on("request_join")
def on_request_join(data):
    username = session.get("username")
    room = data.get("room")
    print(f"[request_join] {username} -> {room}")
    if not username:
        emit("system_message", {"msg":"login required"}, room=request.sid); return
    rooms = load_json(ROOMS_FILE, {})
    if room not in rooms:
        emit("system_message", {"msg": f"Room '{room}' does not exist."}, room=request.sid); return
    if not rooms[room].get("locked", False):
        join_room(room)
        rooms[room].setdefault("members", [])
        if username not in rooms[room]["members"]:
            rooms[room]["members"].append(username)
            save_json(ROOMS_FILE, rooms)
        user_rooms[username] = room
        emit("system_message", {"msg": f"You joined '{room}'"}, room=request.sid)
        emit("system_message", {"msg": f"{username} joined '{room}'"}, room=room)
        append_message(room, f"{username} joined")
        return
    room_requests.setdefault(room, [])
    if username in room_requests[room]:
        emit("system_message", {"msg":"Already requested"}, room=request.sid); return
    room_requests[room].append(username)
    emit("room_request", {"room": room, "user": username}, broadcast=True)
    emit("system_message", {"msg": f"Requested to join '{room}'. Await approval."}, room=request.sid)

# Approve/Deny (admin)
@socketio.on("approve_request")
def on_approve_request(data):
    admin = session.get("username")
    print(f"[approve_request] by {admin} -> {data}")
    if session.get("role") != "admin":
        emit("system_message", {"msg":"Only admins can approve."}, room=request.sid); return
    room = data.get("room"); target = data.get("user")
    rooms = load_json(ROOMS_FILE, {}); users = load_json(USERS_FILE, {})
    if room not in room_requests or target not in room_requests[room]:
        emit("system_message", {"msg":"No such pending request."}, room=request.sid); return
    users.setdefault(target, {}).setdefault("approved_rooms", [])
    if room not in users[target]["approved_rooms"]:
        users[target]["approved_rooms"].append(room)
    save_json(USERS_FILE, users)
    room_requests[room].remove(target)
    for sid in list(user_sids.get(target, [])):
        emit("system_message", {"msg": f"You were approved to join '{room}' by {admin}"}, room=sid)
    emit("system_message", {"msg": f"{admin} approved {target} for '{room}'"}, broadcast=True)
    emit("pending_requests", {"queue": room_requests}, broadcast=True)

@socketio.on("deny_request")
def on_deny_request(data):
    admin = session.get("username")
    print(f"[deny_request] by {admin} -> {data}")
    if session.get("role") != "admin":
        emit("system_message", {"msg":"Only admins can deny."}, room=request.sid); return
    room = data.get("room"); target = data.get("user")
    if room in room_requests and target in room_requests[room]:
        room_requests[room].remove(target)
    emit("system_message", {"msg": f"{admin} denied {target} for '{room}'"}, broadcast=True)
    emit("pending_requests", {"queue": room_requests}, broadcast=True)

# Join room
@socketio.on("join_room")
def on_join_room_event(data):
    room = data.get("room")
    username = session.get("username")
    role = session.get("role")
    print(f"[join_room] {username} -> {room} (role={role})")

    if not username:
        emit("system_message", {"msg": "Please login before joining a room."}, room=request.sid)
        return

    rooms = load_json(ROOMS_FILE, {})
    users = load_json(USERS_FILE, {})

    if room not in rooms:
        emit("system_message", {"msg": f"Room '{room}' does not exist."}, room=request.sid)
        return

    locked = rooms[room].get("locked", False)
    approved_rooms = users.get(username, {}).get("approved_rooms", [])

    if locked and room not in approved_rooms and role != "admin":
        emit("system_message", {"msg": f"'{room}' is locked. Request access first using /request {room}."}, room=request.sid)
        return

    # Enforce single-room membership for students
    if role == "student":
        for rname, rinfo in rooms.items():
            if username in rinfo.get("members", []) and rname != room:
                rinfo["members"].remove(username)
        save_json(ROOMS_FILE, rooms)

    join_room(room)
    rooms[room].setdefault("members", [])
    if username not in rooms[room]["members"]:
        rooms[room]["members"].append(username)
    save_json(ROOMS_FILE, rooms)
    user_rooms[username] = room

    emit("system_message", {"msg": f"You joined '{room}'"}, room=request.sid)
    emit("system_message", {"msg": f"{username} joined '{room}'"}, room=room, include_self=False)
    append_message(room, f"{username} joined the room")
    print(f"[JOIN] {username} joined {room} (role={role})")

# Chat + commands
@socketio.on("chat_message")
def on_chat_message(data):
    username = session.get("username")
    room = data.get("room")
    msg = data.get("msg", "")
    print(f"[chat_message] {username} @ {room}: {msg[:80]}")

    if not username:
        emit("system_message", {"msg": "Login required to send messages."}, room=request.sid)
        return

    users = load_json(USERS_FILE, {})
    role = users.get(username, {}).get("role", "student")

    if users.get(username, {}).get("banned"):
        emit("system_message", {"msg": "You are banned."}, room=request.sid)
        return
    if users.get(username, {}).get("muted"):
        emit("system_message", {"msg": "You are muted."}, room=request.sid)
        return
    if not room:
        emit("system_message", {"msg": "Choose a room first."}, room=request.sid)
        return
    if role != "admin" and user_rooms.get(username) != room:
        emit("system_message", {"msg": "You must join that room before chatting."}, room=request.sid)
        return

    if msg.startswith("/"):
        handle_command(username, room, msg)
        return

    timestamp = datetime.utcnow().strftime("%H:%M")
    append_message(room, f"[{timestamp}] {username}: {msg}")

    socketio.emit("message", {
        "user": username, "role": role, "msg": msg, "room": room, "time": timestamp
    }, room=room)

# File upload
@socketio.on("file_upload")
def on_file_upload(data):
    username = session.get("username")
    room = data.get("room")
    filename = data.get("filename")
    dataurl = data.get("data")
    print(f"[file_upload] {username} @ {room}: {filename}")
    if not (username and room and filename and dataurl):
        emit("system_message", {"msg":"Invalid file upload"}, room=request.sid); return
    users = load_json(USERS_FILE, {})
    role = users.get(username, {}).get("role", "student")
    if role != "admin" and user_rooms.get(username) != room:
        emit("system_message", {"msg": "You must join that room before sending files."}, room=request.sid)
        return
    try:
        header, b64 = dataurl.split(",",1)
        binary = base64.b64decode(b64)
    except Exception:
        emit("system_message", {"msg":"Failed to decode file"}, room=request.sid); return
    safe = f"{datetime.utcnow().strftime('%Y%m%d%H%M%S')}_{secrets.token_hex(4)}_{os.path.basename(filename)}"
    path = os.path.join(UPLOADS_DIR, safe)
    with open(path, "wb") as f:
        f.write(binary)
    url = url_for("uploaded_file", filename=safe)
    append_message(room, f"{username} sent file {filename} -> {safe}")
    emit("file_shared", {"user": username, "name": filename, "url": url}, room=room)

def load_appeals():
    return load_json(APPEALS_FILE, {})

def save_appeals(data):
    save_json(APPEALS_FILE, data)

# --- Commands handler (includes SDN ban/unban) ---
def handle_command(username, room, msg):
    users = load_json(USERS_FILE, {})
    rooms = load_json(ROOMS_FILE, {})
    parts = msg.strip().split()
    cmd = parts[0].lower()
    role = users.get(username, {}).get("role", "student")

    admin_cmds = {"/mute","/unmute","/ban","/unban","/kick","/lock","/unlock","/approve","/deny","/delete"}
    student_cmds = {"/who","/help","/leave","/request"}

    if role != "admin" and user_rooms.get(username) != room:
        emit("system_message", {"msg":"Join a room first to run commands."}, room=request.sid); return

    if cmd == "/help":
        if role == "admin":
            help_text = ("Admin: /who /help /create <room> /delete <room> /lock <room> /unlock <room> "
                         "/mute <user> /unmute <user> /ban <user> /unban <user> "
                         "/approve <user> <room> /deny <user> <room> /kick <user>")
        else:
            help_text = "Student: /who /help /leave /request <room>"
        emit("system_message", {"msg": help_text}, room=request.sid); return

    if cmd == "/who":
        online = sorted(list(set(connected_sids.values())))
        emit("system_message", {"msg": "Online: " + ", ".join(online)}, room=request.sid); return

    if cmd == "/leave":
        leave_room(room)
        if room in rooms and username in rooms[room].get("members", []):
            rooms[room]["members"].remove(username)
            save_json(ROOMS_FILE, rooms)
        user_rooms.pop(username, None)
        emit("system_message", {"msg": f"{username} left {room}"}, room=room)
        emit("system_message", {"msg": f"You left {room}"}, room=request.sid); return

    if cmd == "/request":
        if len(parts) < 2:
            emit("system_message", {"msg":"Use /request <room>"}, room=request.sid); return
        r = parts[1]
        if r not in rooms:
            emit("system_message", {"msg":f"Room '{r}' not found"}, room=request.sid); return
        socketio.emit("room_request", {"room": r, "user": username}, broadcast=True)
        room_requests.setdefault(r, [])
        if username not in room_requests[r]:
            room_requests[r].append(username)
        emit("system_message", {"msg": f"Requested to join {r}"}, room=request.sid); return

    if cmd in admin_cmds and role != "admin":
        emit("system_message", {"msg":"Admin-only command"}, room=request.sid); return

    if cmd == "/mute" and len(parts) >= 2:
        t = parts[1]; users.setdefault(t, {})["muted"] = True; save_json(USERS_FILE, users)
        emit("system_message", {"msg": f"{t} muted by {username}"}, broadcast=True); return

    if cmd == "/unmute" and len(parts) >= 2:
        t = parts[1]; users.setdefault(t, {})["muted"] = False; save_json(USERS_FILE, users)
        emit("system_message", {"msg": f"{t} unmuted by {username}"}, broadcast=True); return

    # ===== SDN BAN using static IP from users.json =====
    if cmd == "/ban" and len(parts) >= 2:
        t = parts[1]
        users.setdefault(t, {})["banned"] = True
        save_json(USERS_FILE, users)

        target_ip = users.get(t, {}).get("ip", None)
        print("[DEBUG] Target user:", t, "IP:", target_ip)

        if target_ip:
            try:
                import requests
                requests.post("http://127.0.0.1:6001/ban", json={"ip": target_ip})
                print(f"[SDN] installed DROP flow for {t} ({target_ip})")
            except Exception as e:
                print("[SDN] error contacting Ryu:", e)
        else:
            print("[SDN] no IP present in users.json for", t)

        # disconnect any sockets they have
        for sid in list(user_sids.get(t, [])):
            try:
                emit("system_message", {"msg": "You have been banned (SDN firewall active)."}, room=sid)
                disconnect(sid)
            except:
                pass

        emit("system_message", {"msg": f"{t} banned by {username} (SDN enforced)"}, broadcast=True)
        return

    # ===== SDN UNBAN (removes drop rules) =====
    if cmd == "/unban" and len(parts) >= 2:
        t = parts[1]
        users.setdefault(t, {})["banned"] = False
        save_json(USERS_FILE, users)

        target_ip = users.get(t, {}).get("ip", None)
        if target_ip:
            try:
                import requests
                requests.delete("http://127.0.0.1:6001/unban", json={"ip": target_ip})
                print(f"[SDN] removed DROP flow for {t} ({target_ip})")
            except Exception as e:
                print("[SDN] error contacting Ryu (unban):", e)
        emit("system_message", {"msg": f"{t} unbanned by {username}"}, broadcast=True)
        return

    if cmd == "/kick" and len(parts) >= 2:
        t = parts[1]
        for sid in list(user_sids.get(t, [])):
            try:
                emit("system_message", {"msg":"You were kicked by admin. Visit /appeal to request access again."}, room=sid)
                disconnect(sid)
            except:
                pass
        emit("system_message", {"msg": f"{t} kicked by {username}"}, broadcast=True); return

    if cmd == "/lock" and len(parts) >= 2:
        r = parts[1]; rooms.setdefault(r, {})["locked"] = True; save_json(ROOMS_FILE, rooms)
        emit("system_message", {"msg": f"Room {r} locked by {username}"}, broadcast=True); return

    if cmd == "/unlock" and len(parts) >= 2:
        r = parts[1]; rooms.setdefault(r, {})["locked"] = False; save_json(ROOMS_FILE, rooms)
        emit("system_message", {"msg": f"Room {r} unlocked by {username}"}, broadcast=True); return

    if cmd == "/approve" and len(parts) >= 3:
        t = parts[1]; r = parts[2]
        udata = load_json(USERS_FILE, {})
        udata.setdefault(t, {}).setdefault("approved_rooms", [])
        if r not in udata[t]["approved_rooms"]:
            udata[t]["approved_rooms"].append(r)
        save_json(USERS_FILE, udata)
        if r in room_requests and t in room_requests[r]:
            room_requests[r].remove(t)
        emit("system_message", {"msg": f"{t} approved for {r} by {username}"}, broadcast=True)
        for sid in list(user_sids.get(t, [])):
            emit("system_message", {"msg": f"You were approved to join {r} by {username}"}, room=sid)
        emit("pending_requests", {"queue": room_requests}, broadcast=True); return

    if cmd == "/deny" and len(parts) >= 3:
        t = parts[1]; r = parts[2]
        if r in room_requests and t in room_requests[r]:
            room_requests[r].remove(t)
        emit("system_message", {"msg": f"{t} denied for {r} by {username}"}, broadcast=True)
        emit("pending_requests", {"queue": room_requests}, broadcast=True); return

    if cmd == "/delete" and len(parts) >= 2:
        r = parts[1]
        on_delete_room({"room": r})
        return

    emit("system_message", {"msg":"Unknown command or wrong usage."}, room=request.sid)

# --- Appeal pages/APIs ---
@app.route("/appeal")
def appeal_page():
    return render_template("appeal.html")

@app.route("/appeal_chat/<username>")
def appeal_chat(username):
    current_user = session.get("username")
    role = session.get("role")
    if role == "admin":
        return render_template("appeal_chat.html", user=username)
    if current_user == username and role == "student":
        return render_template("appeal_chat.html", user="admin")
    return redirect(url_for("login_page"))

@app.route("/submit_appeal", methods=["POST"])
def submit_appeal():
    data = request.get_json() or {}
    username = data.get("username")
    reason = data.get("reason", "").strip()
    if not username or not reason:
        return jsonify({"status":"error","message":"Missing username or reason"}),400

    appeals = load_appeals()
    appeals[username] = {"reason":reason, "timestamp": datetime.utcnow().isoformat()}
    save_appeals(appeals)

    for sid, uname in connected_sids.items():
        user_data = load_json(USERS_FILE, {})
        if uname in user_data and user_data[uname].get("role") == "admin":
            socketio.emit("new_appeal", {"user": username, "reason": reason}, room=sid)
    return jsonify({"status":"success"})

@app.route("/appeals")
def view_appeals():
    if session.get("role") != "admin":
        return redirect(url_for("login_page"))
    appeals = load_appeals()
    return render_template("appeal_table.html", appeals=appeals)

@app.route("/unban_user", methods=["POST"])
def unban_user():
    if session.get("role") != "admin":
        return jsonify({"status":"error","message":"Unauthorized"}),403
    data = request.get_json() or {}
    target = data.get("username")
    users = load_json(USERS_FILE, {})
    appeals = load_appeals()
    if target in users:
        users[target]["banned"] = False
        save_json(USERS_FILE, users)
        if target in appeals:
            appeals.pop(target)
            save_appeals(appeals)
        return jsonify({"status":"success"})
    return jsonify({"status":"error","message":"User not found"}),404

@app.route("/dashboard")
def dashboard():
    if "role" not in session:
        return redirect(url_for("login_page"))
    if session["role"] == "admin":
        return redirect(url_for("admin_page"))
    return redirect(url_for("student_page"))

# Appeal chat socket
@socketio.on("appeal_chat_message")
def handle_appeal_chat(data):
    sender = session.get("username")
    role = session.get("role")
    target = data.get("to")
    msg = data.get("msg", "").strip()
    print(f"[appeal_chat_message] {sender} -> {target}: {msg}")

    if not sender or not msg:
        return

    if target == "admin":
        save_chat_message(sender, sender, msg)
        users = load_json(USERS_FILE, {})
        for sid, uname in connected_sids.items():
            if uname in users and users[uname].get("role") == "admin":
                emit("appeal_chat_message", {"from": sender, "msg": msg}, room=sid)
                emit("new_appeal_message", {"from": sender, "msg": msg}, room=sid)
    elif target:
        save_chat_message(target, sender, msg)
        if target in user_sids:
            for sid in user_sids[target]:
                emit("appeal_chat_message", {"from": sender, "msg": msg}, room=sid)

    emit("appeal_chat_message", {"from": sender, "msg": msg}, room=request.sid)

def load_chat_history(username):
    path = os.path.join(APPEAL_CHATS_DIR, f"{username}.json")
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except:
        return []

def save_chat_message(username, sender, msg):
    path = os.path.join(APPEAL_CHATS_DIR, f"{username}.json")
    history = load_chat_history(username)
    history.append({
        "from": sender,
        "msg": msg,
        "timestamp": datetime.utcnow().strftime("%H:%M")
    })
    with open(path, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2)

# --- Run ---
if __name__ == "__main__":
    socketio.run(app, host="0.0.0.0", port=5002, debug=True)
