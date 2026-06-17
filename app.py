import os
import json
import threading
import time
import requests
import logging
import urllib3
from datetime import datetime, timedelta
from flask import Flask, send_from_directory, request, jsonify, redirect, session
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from protobuf_decoder.protobuf_decoder import Parser
from byte import Encrypt_ID, encrypt_api
from xH import gJwt
import telebot
from telebot import types

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ============================================================
# إعدادات Flask
# ============================================================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "DATA")
USERS_DB = os.path.join(DATA_DIR, "users.json")
KEYS_DB = os.path.join(DATA_DIR, "pro_keys.json")
os.makedirs(DATA_DIR, exist_ok=True)

app = Flask(__name__)
app.secret_key = os.environ.get("PANEL_SECRET_KEY", "CHANGE_ME_" + os.urandom(16).hex())

ADMIN_USERNAME = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.environ.get("ADMIN_PASS", "admin")
ADMIN_SECRET_CODE = "STRAVEX2025"

# ============================================================
# بيانات المالك الثابتة
# ============================================================
MASTER_USERNAME = "WEB-ADMIN"
MASTER_PASSWORD = "ONR-KEY"

# ============================================================
# Crypto Configurations
# ============================================================
key = bytes([89, 103, 38, 116, 99, 37, 68, 69, 117, 104, 54, 37, 90, 99, 94, 56])
iv = bytes([54, 111, 121, 90, 68, 114, 50, 50, 69, 51, 121, 99, 104, 106, 77, 37])

def EnC_AEs(HeX):
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(bytes.fromhex(HeX), AES.block_size)).hex()

def EnC_Uid(n):
    e = []
    while n:
        e.append((n & 0x7F) | (0x80 if n > 0x7F else 0))
        n >>= 7
    return bytes(e).hex()

def EnC_Vr(n):
    e = []
    while n:
        e.append((n & 0x7F) | (0x80 if n > 0x7F else 0))
        n >>= 7
    return bytes(e)

def Fix_PackEt(parsed_results):
    result_dict = {}
    for result in parsed_results:
        field_data = {'wire_type': result.wire_type}
        if result.wire_type in ["varint", "string", "bytes"]:
            field_data['data'] = result.data
        elif result.wire_type == 'length_delimited':
            field_data["data"] = Fix_PackEt(result.data.results)
        result_dict[result.field] = field_data
    return result_dict

def DeCode_PackEt(input_text):
    try:
        parsed_results = Parser().parse(input_text)
        parsed_results_dict = Fix_PackEt(parsed_results)
        return json.dumps(parsed_results_dict)
    except Exception:
        return None

def CrEaTe_VarianT(field_number, value):
    field_header = (field_number << 3) | 0
    return EnC_Vr(field_header) + EnC_Vr(value)

def CrEaTe_LenGTh(field_number, value):
    field_header = (field_number << 3) | 2
    encoded_value = value.encode() if isinstance(value, str) else value
    return EnC_Vr(field_header) + EnC_Vr(len(encoded_value)) + encoded_value

def CrEaTe_ProTo(fields):
    packet = bytearray()
    for field, value in fields.items():
        if isinstance(value, dict):
            nested_packet = CrEaTe_ProTo(value)
            packet.extend(CrEaTe_LenGTh(field, nested_packet))
        elif isinstance(value, int):
            packet.extend(CrEaTe_VarianT(field, value))
        elif isinstance(value, str) or isinstance(value, bytes):
            packet.extend(CrEaTe_LenGTh(field, value))
    return packet

# ============================================================
# المتغيرات المشتركة
# ============================================================
active_bots = {}
bot_tokens = {}
JWT_ToKeNs = {}
JWT_LOCK = threading.Lock()
SpAm_RunNiNg = {}
SPAM_LOCK = threading.Lock()
IMAGE_URL = "https://ibb.co/JjGq8HSy"

# الحسابات الأساسية
oTman_ToK = []
OTMAN_ADDX_TOK = []

# ============================================================
# تحميل وحفظ البيانات
# ============================================================
def load_users():
    if not os.path.exists(USERS_DB):
        return {"users": []}
    try:
        with open(USERS_DB, "r", encoding="utf-8") as f:
            return json.load(f) or {"users": []}
    except:
        return {"users": []}

def save_users(db):
    with open(USERS_DB, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2, ensure_ascii=False)

def load_pro_keys():
    if not os.path.exists(KEYS_DB):
        return {"keys": []}
    try:
        with open(KEYS_DB, "r", encoding="utf-8") as f:
            return json.load(f) or {"keys": []}
    except:
        return {"keys": []}

def save_pro_keys(db):
    with open(KEYS_DB, "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2, ensure_ascii=False)

def find_user(db, username):
    u = (username or "").strip().lower()
    for x in db.get("users", []):
        if (x.get("username") or "").strip().lower() == u:
            return x
    return None

def is_admin_session():
    u = session.get("user") or {}
    return bool(u.get("is_admin"))

def current_username():
    u = session.get("user") or {}
    return (u.get("username") or "").strip()

def get_owner_info(username):
    """جلب معلومات المطور من قاعدة البيانات"""
    db = load_users()
    user = find_user(db, username)
    if user:
        return {
            "name": user.get("owner_name", "STRAVEX"),
            "username": user.get("owner_username", "STRAVEX_vib")
        }
    return {"name": "STRAVEX", "username": "STRAVEX_vib"}

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            return redirect("/login")
        return fn(*args, **kwargs)
    return wrapper

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user"):
            return redirect("/login")
        if not is_admin_session():
            return jsonify({"success": False, "message": "Admin only"}), 403
        return fn(*args, **kwargs)
    return wrapper

# ============================================================
# دوال JWT والتوكنات
# ============================================================
def load_accounts_from_db():
    """تحميل الحسابات من قاعدة البيانات"""
    global oTman_ToK, OTMAN_ADDX_TOK
    db = load_users()
    accounts = []
    for u in db.get("users", []):
        uid = u.get("ff_uid")
        password = u.get("ff_password")
        if uid and password:
            accounts.append((uid, password))
    
    if accounts:
        oTman_ToK = [accounts[0]]
        OTMAN_ADDX_TOK = accounts
        print(f"[FF] ✅ تم تحميل {len(accounts)} حساب من قاعدة البيانات")
    else:
        oTman_ToK = [("4640836500", "ADBB64B3823C9351C85B0A3D83118A290E83AF2BC49702ACA9A35E3F0AE57BF3")]
        OTMAN_ADDX_TOK = [("4640836500", "ADBB64B3823C9351C85B0A3D83118A290E83AF2BC49702ACA9A35E3F0AE57BF3")]
        print("[FF] ⚠️ لا توجد حسابات، استخدم الحساب الافتراضي")

def oTman_UpdateJwt():
    """تحديث التوكنات لجميع الحسابات"""
    while True:
        try:
            with JWT_LOCK:
                for uId, PaSs in oTman_ToK:
                    try:
                        token = gJwt(uId, PaSs)
                        if token:
                            JWT_ToKeNs[uId] = token
                    except Exception as e:
                        pass
                for uId, PaSs in OTMAN_ADDX_TOK:
                    try:
                        token = gJwt(uId, PaSs)
                        if token:
                            JWT_ToKeNs[uId] = token
                    except Exception as e:
                        pass
        except Exception as e:
            pass
        time.sleep(5)

def oTman_SendFriend(target_uid, token):
    try:
        enc_target = Encrypt_ID(target_uid)
        payload = f"08a7c4839f1e10{enc_target}1801"
        enc_payload = encrypt_api(payload)

        headers = {
            "Authorization": f"Bearer {token}",
            "X-Unity-Version": "2018.4.11f1",
            "X-GA": "v1 1",
            "ReleaseVersion": "OB53",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "Dalvik/2.1.0 (Linux; Android 9)"
        }

        response = requests.post(
            "https://clientbp.ggpolarbear.com/RequestAddingFriend",
            headers=headers,
            data=bytes.fromhex(enc_payload),
            timeout=10
        )
        return response
    except Exception:
        return None

def oTman_InfiniteSpam(target_uid, chat_id, username, bot_instance):
    success = 0
    failed = 0
    
    with SPAM_LOCK:
        SpAm_RunNiNg[chat_id] = True

    init_time = datetime.now().strftime("%H:%M:%S | %Y-%m-%d")
    
    initial_text = (
        f"<b>✅ SPAM STARTED</b>\n"
        f"<b>OPERATOR :</b> @{username}\n"
        f"<b>TARGET ID :</b> <code>{target_uid}</code>\n"
        f"<b>CORE ENG  :</b> MULTI-SPAM PACKET\n"
        f"<b>STATUS    :</b> INJECTING CODES...\n"
        f"<b>SUCCESS   :</b> <code>0</code>\n"
        f"<b>FAILED    :</b> <code>0</code>\n"
        f"<b>TIME STAR :</b> <code>{init_time}</code>\n"
    )
    
    try:
        msg = bot_instance.send_photo(chat_id, IMAGE_URL, caption=initial_text, parse_mode="HTML")
    except:
        msg = bot_instance.send_message(chat_id, initial_text, parse_mode="HTML")

    while SpAm_RunNiNg.get(chat_id, False):
        with JWT_LOCK:
            accounts = list(JWT_ToKeNs.items())
        
        if not accounts:
            time.sleep(1)
            continue

        for uid, token in accounts:
            if not SpAm_RunNiNg.get(chat_id, False):
                break

            response = oTman_SendFriend(target_uid, token)

            if response is None:
                failed += 1
            elif response.status_code == 200:
                success += 1
            else:
                failed += 1

            current_time = datetime.now().strftime("%H:%M:%S | %Y-%m-%d")
            updated_text = (
                f"<b>⚡ SPAM RUNNING</b>\n"
                f"<b>OPERATOR :</b> @{username}\n"
                f"<b>TARGET ID :</b> <code>{target_uid}</code>\n"
                f"<b>CORE ENG  :</b> MULTI-SPAM PACKET\n"
                f"<b>STATUS    :</b> HIGH FLOOD ACTIVE\n"
                f"<b>SUCCESS   :</b> <code>{success}</code>\n"
                f"<b>FAILED    :</b> <code>{failed}</code>\n"
                f"<b>LOG TIME  :</b> <code>{current_time}</code>\n"
            )
            
            try:
                if hasattr(msg, 'edit_message_caption'):
                    bot_instance.edit_message_caption(
                        chat_id=chat_id,
                        message_id=msg.message_id,
                        caption=updated_text,
                        parse_mode="HTML"
                    )
                else:
                    bot_instance.edit_message_text(
                        chat_id=chat_id,
                        message_id=msg.message_id,
                        text=updated_text,
                        parse_mode="HTML"
                    )
            except Exception:
                pass

            time.sleep(0.15)

# ============================================================
# دوال API الخارجية
# ============================================================
INFO_API_URL = "https://otman-info-api-9xq2.vercel.app/player-info?uid={uid}"
OUTFIT_API_URL = "https://otman-outfit-api.vercel.app/outfit-image?uid={uid}&key=OTHMANE"
CLAN_API_URL = "https://otman-info-clan-qusf.vercel.app/clan-info?clan_id={clan_id}"
GHOST_API_URL = "https://otman-ghost-api.vercel.app/ghost?team_code={team_code}&name={name}"

def get_player_info_via_api(uid):
    try:
        url = INFO_API_URL.format(uid=uid)
        response = requests.get(url, timeout=15, verify=False)
        if response.status_code == 200:
            data = response.json()
            basic = data.get("basicInfo", {})
            clan = data.get("clanBasicInfo", {})
            pet = data.get("petInfo", {})
            credit = data.get("creditScoreInfo", {})
            social = data.get("socialInfo", {})
            captain = data.get("captainBasicInfo", {})
            profile = data.get("profileInfo", {})
            return {
                "name": basic.get("nickname", "N/A"),
                "uid": basic.get("accountId", uid),
                "region": basic.get("region", "ME"),
                "level": basic.get("level", "N/A"),
                "exp": basic.get("exp", "N/A"),
                "likes": basic.get("liked", "N/A"),
                "br_rank": basic.get("rank", "N/A"),
                "br_points": basic.get("rankingPoints", "N/A"),
                "cs_rank": basic.get("csRank", "N/A"),
                "cs_points": basic.get("csRankingPoints", "N/A"),
                "max_rank": basic.get("maxRank", "N/A"),
                "badges": basic.get("badgeId", "N/A"),
                "season": basic.get("seasonId", "N/A"),
                "version": basic.get("releaseVersion", "OB53"),
                "elite_pass": "No",
                "clan_name": clan.get("clanName", "N/A"),
                "clan_id": clan.get("clanId", "N/A"),
                "clan_level": clan.get("clanLevel", "N/A"),
                "clan_members": clan.get("memberNum", "N/A"),
                "leader_name": captain.get("nickname", "N/A"),
                "leader_level": captain.get("level", "N/A"),
                "leader_likes": captain.get("liked", "N/A"),
                "pet_name": pet.get("name", "N/A"),
                "pet_level": pet.get("level", "N/A"),
                "pet_id": pet.get("id", "N/A"),
                "pet_exp": pet.get("exp", "N/A"),
                "credit_score": credit.get("creditScore", "100"),
                "language": social.get("language", "Arabic"),
                "signature": social.get("signature", "No signature"),
                "avatar_id": profile.get("avatarId", "N/A")
            }
        return None
    except Exception as e:
        return None

def get_player_outfit_image(uid):
    try:
        return OUTFIT_API_URL.format(uid=uid)
    except Exception:
        return None

def get_clan_info_via_api(clan_id):
    try:
        url = CLAN_API_URL.format(clan_id=clan_id)
        response = requests.get(url, timeout=15, verify=False)
        if response.status_code == 200:
            data = response.json()
            result = {
                "id": data.get("id", clan_id),
                "clan_name": data.get("clan_name", "N/A"),
                "level": data.get("level", "N/A"),
                "rank": data.get("rank", "N/A"),
                "xp": data.get("xp", "N/A"),
                "energy": data.get("energy", "N/A"),
                "balance": data.get("balance", "N/A"),
                "score": data.get("score", "N/A"),
                "region": data.get("region", "N/A"),
                "welcome_message": data.get("welcome_message", "N/A"),
                "version": data.get("version", "N/A"),
                "status_code": data.get("status_code", "N/A"),
                "sub_type": data.get("sub_type", "N/A"),
                "flags": data.get("flags", "N/A"),
                "value_a": data.get("value_a", "N/A"),
                "big_numbers": data.get("big_numbers", "N/A"),
                "upgrades": data.get("upgrades", "N/A"),
                "achievements": data.get("achievements", "N/A"),
                "total_playtime": data.get("total_playtime", "N/A"),
                "error_code": data.get("error_code", "N/A"),
                "timestamp1": data.get("timestamp1", "N/A"),
                "timestamp2": data.get("timestamp2", "N/A"),
                "last_active": data.get("last_active", "N/A")
            }
            guild = data.get("guild_details", {})
            result["clan_id"] = guild.get("clan_id", result["id"])
            result["total_members"] = guild.get("total_members", "N/A")
            result["online_members"] = guild.get("members_online", "N/A")
            return result
        return None
    except Exception:
        return None

def send_ghost_via_api(team_code, ghost_name):
    try:
        url = GHOST_API_URL.format(team_code=team_code, name=ghost_name)
        response = requests.get(url, timeout=15, verify=False)
        if response.status_code == 200:
            data = response.json()
            return data.get("data", data)
        return None
    except Exception:
        return None

# ============================================================
# تسجيل Handlers البوت
# ============================================================
def register_bot_handlers(bot_instance, username):
    """تسجيل جميع أوامر البوت مع اسم المطور من قاعدة البيانات"""
    
    # جلب معلومات المطور
    owner = get_owner_info(username)
    OWNER_NAME = owner["name"]
    OWNER_USERNAME = owner["username"]
    
    # ===== دوال مساعدة =====
    def is_user_banned(user_id):
        """التحقق مما إذا كان المستخدم محظوراً"""
        try:
            ban_file = os.path.join(DATA_DIR, f"banned_users_{username}.json")
            if os.path.exists(ban_file):
                with open(ban_file, "r", encoding="utf-8") as f:
                    banned = json.load(f)
                    return str(user_id) in banned.get("users", [])
            return False
        except:
            return False
    
    def is_group_active(group_id):
        """التحقق مما إذا كانت المجموعة مفعلة"""
        try:
            groups_file = os.path.join(DATA_DIR, f"active_groups_{username}.json")
            if os.path.exists(groups_file):
                with open(groups_file, "r", encoding="utf-8") as f:
                    groups = json.load(f)
                    return groups.get(str(group_id), True)
            return True
        except:
            return True
    
    def check_permissions(message):
        user_id = str(message.from_user.id)
        chat_id = message.chat.id
        
        # التحقق من الحظر
        if is_user_banned(user_id):
            keyboard = types.InlineKeyboardMarkup()
            keyboard.add(types.InlineKeyboardButton(
                "📝 تقديم طلب إعادة النظر",
                callback_data=f"appeal_{user_id}"
            ))
            bot_instance.reply_to(message, 
                f"🚫 <b>لقد قام المالك بحظرك</b>\n"
                f"إذا احسست أن هناك خطأ يرجى التواصل مع (@{OWNER_USERNAME})\n\n"
                f"📌 يمكنك تقديم طلب إعادة النظر بالضغط على الزر أدناه:",
                parse_mode="HTML",
                reply_markup=keyboard
            )
            return False
        
        # التحقق من المجموعة
        if message.chat.type in ["group", "supergroup"]:
            if not is_group_active(chat_id):
                bot_instance.reply_to(message, 
                    f"⚠️ <b>المجموعة غير مفعلة</b>\n"
                    f"يرجى التواصل مع المالك @{OWNER_USERNAME} لتفعيلها",
                    parse_mode="HTML")
                return False
        
        return True
    
    # ===== معالج طلب إعادة النظر =====
    @bot_instance.callback_query_handler(func=lambda call: call.data.startswith('appeal_'))
    def handle_appeal(call):
        user_id = call.data.split('_')[1]
        bot_instance.send_message(
            call.message.chat.id,
            f"📝 <b>تقديم طلب إعادة النظر</b>\n\n"
            f"الرجاء كتابة سبب طلبك لإعادة النظر في الحظر.\n"
            f"(سيتم إرسال طلبك إلى المالك للمراجعة)",
            parse_mode="HTML"
        )
        # تسجيل انتظار الرد
        bot_instance.register_next_step_handler(call.message, process_appeal_reason, user_id, call.message.chat.id)
    
    def process_appeal_reason(message, user_id, chat_id):
        reason = message.text
        # تخزين الطلب
        try:
            appeals_file = os.path.join(DATA_DIR, f"appeals_{username}.json")
            appeals = []
            if os.path.exists(appeals_file):
                with open(appeals_file, "r", encoding="utf-8") as f:
                    appeals = json.load(f)
            
            appeals.append({
                "user_id": user_id,
                "user_name": message.from_user.username or message.from_user.first_name,
                "reason": reason,
                "timestamp": datetime.now().isoformat(),
                "status": "pending"
            })
            
            with open(appeals_file, "w", encoding="utf-8") as f:
                json.dump(appeals, f, indent=2)
            
            bot_instance.send_message(
                chat_id,
                f"✅ <b>تم تقديم طلبك بنجاح</b>\n\n"
                f"سيتم مراجعة طلبك من قبل المالك وسيتم إعلامك بالقرار.\n"
                f"📌 للمتابعة: @{OWNER_USERNAME}",
                parse_mode="HTML"
            )
            
            # إشعار للمالك (إذا كان البوت يعرف المالك)
            try:
                owner_chat_id = int(owner.get("owner_id", 0))
                if owner_chat_id:
                    bot_instance.send_message(
                        owner_chat_id,
                        f"📝 <b>طلب إعادة نظر جديد</b>\n"
                        f"👤 المستخدم: @{message.from_user.username or 'N/A'}\n"
                        f"🆔 المعرف: {user_id}\n"
                        f"📌 السبب: {reason}\n"
                        f"⏰ الوقت: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
                        parse_mode="HTML"
                    )
            except:
                pass
                
        except Exception as e:
            bot_instance.send_message(
                chat_id,
                f"❌ حدث خطأ أثناء تقديم الطلب: {str(e)}",
                parse_mode="HTML"
            )
    
    # ==================== أمر /start ====================
    @bot_instance.message_handler(commands=['start'])
    def handle_start(message):
        if not check_permissions(message):
            return
        user_name = message.from_user.first_name or "Unknown"
        
        welcome = (
            f"<b>🔥 {OWNER_NAME} LEGENDARY TERMINAL v3.0</b>\n"
            f"\n"
            f"<b>👑 OWNER :</b> {OWNER_NAME}\n"
            f"<b>📌 COMMANDS :</b>\n"
            f"  • <code>/add [uid]</code> → FRIEND REQUEST\n"
            f"  • <code>/spam [uid]</code> → MASS FLOOD\n"
            f"  • <code>/stop</code> → KILL PROCESS\n"
            f"  • <code>/info [uid]</code> → PLAYER INFO + OUTFIT\n"
            f"  • <code>/clan [clan_id]</code> → CLAN INFO\n"
            f"  • <code>/ghost [team_code] [name]</code> → SEND 3 GHOSTS VIA API\n"
            f"\n"
            f"<b>⚡ SYSTEM READY</b>\n"
            f"<b>👑 DEV : @{OWNER_USERNAME}</b>\n"
        )
        bot_instance.reply_to(message, welcome, parse_mode="HTML")

    # ==================== أمر /info ====================
    @bot_instance.message_handler(func=lambda m: m.text and m.text.startswith('/info'))
    def handle_info(message):
        if not check_permissions(message):
            return
        try:
            parts = message.text.split()
            if len(parts) < 2:
                bot_instance.reply_to(message, 
                    "<b>⚠️ SYSTEM ERROR : INVALID UID</b>\n"
                    "<code>✓ USE : /info [uid]</code>",
                    parse_mode="HTML")
                return
            
            target_uid = parts[1]
            username_tg = message.from_user.username or "UNKNOWN"
            
            wait_msg = bot_instance.reply_to(message, "<b>⏳ Please wait... Fetching player info...</b>", parse_mode="HTML")
            bot_instance.send_chat_action(message.chat.id, 'typing')
            
            player_data = get_player_info_via_api(target_uid)
            outfit_url = get_player_outfit_image(target_uid)
            
            try:
                bot_instance.delete_message(message.chat.id, wait_msg.message_id)
            except:
                pass
            
            if player_data and player_data.get("name") != "N/A":
                info_text = (
                    f"<b>📋 ACCOUNT INFO</b>\n"
                    f"\n"
                    f" NAME: <code>{player_data.get('name', 'N/A')}</code>\n"
                    f" UID: <code>{player_data.get('uid', target_uid)}</code>\n"
                    f" Region: <code>{player_data.get('region', 'ME')}</code>\n"
                    f" Level: <code>{player_data.get('level', 'N/A')}</code> | EXP: <code>{player_data.get('exp', 'N/A')}</code>\n"
                    f" Likes: <code>{player_data.get('likes', 'N/A')}</code>\n"
                    f"\n"
                    f"<b>🎖 RANK INFO</b>\n"
                    f" BR Rank: <code>{player_data.get('br_rank', 'N/A')}</code> | <code>{player_data.get('br_points', 'N/A')}</code> pts\n"
                    f" Max Rank: <code>{player_data.get('max_rank', 'N/A')}</code>\n"
                    f" CS Rank: <code>{player_data.get('cs_rank', 'N/A')}</code> | <code>{player_data.get('cs_points', 'N/A')}</code> pts\n"
                    f"\n"
                    f"<b>🏰 CLAN INFO</b>\n"
                    f" Name: <code>{player_data.get('clan_name', 'N/A')}</code>\n"
                    f" ID: <code>{player_data.get('clan_id', 'N/A')}</code>\n"
                    f" Level: <code>{player_data.get('clan_level', 'N/A')}</code>\n"
                    f" Members: <code>{player_data.get('clan_members', 'N/A')}</code>\n"
                    f"\n"
                    f"<b>👑 LEADER</b>\n"
                    f" Nickname: <code>{player_data.get('leader_name', 'N/A')}</code>\n"
                    f" Level: <code>{player_data.get('leader_level', 'N/A')}</code>\n"
                    f"\n"
                    f"<b>🐾 PET</b>\n"
                    f" Name: <code>{player_data.get('pet_name', 'N/A')}</code>\n"
                    f" Level: <code>{player_data.get('pet_level', 'N/A')}</code>\n"
                    f"\n"
                    f"<b>⭐ CREDIT SCORE</b>\n"
                    f" Score: <code>{player_data.get('credit_score', '100')}</code>\n"
                    f"\n"
                    f" Requested by: @{username_tg}\n"
                    f" Time: <code>{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</code>\n"
                    f"\n"
                    f"<b> Dev: @{OWNER_USERNAME}</b>\n"
                )
                
                if outfit_url:
                    bot_instance.send_photo(message.chat.id, outfit_url, caption=info_text, parse_mode="HTML")
                else:
                    bot_instance.send_message(message.chat.id, info_text, parse_mode="HTML")
            else:
                bot_instance.send_message(message.chat.id, 
                    f"<b>❌ PLAYER NOT FOUND</b>\nUID: <code>{target_uid}</code>\n\n"
                    f"<b> Dev: @{OWNER_USERNAME}</b>",
                    parse_mode="HTML")
        except Exception as e:
            bot_instance.reply_to(message, f"<b>💀 ERROR :</b> <code>{str(e)[:100]}</code>\n\n<b> Dev: @{OWNER_USERNAME}</b>", parse_mode="HTML")

    # ==================== أمر /clan ====================
    @bot_instance.message_handler(func=lambda m: m.text and m.text.startswith('/clan'))
    def handle_clan(message):
        if not check_permissions(message):
            return
        try:
            parts = message.text.split()
            if len(parts) < 2:
                bot_instance.reply_to(message,
                    "<b>⚠️ SYSTEM ERROR : INVALID CLAN ID</b>\n"
                    "<code>✓ USE : /clan [clan_id]</code>",
                    parse_mode="HTML")
                return
            
            clan_id = parts[1]
            wait_msg = bot_instance.reply_to(message, "<b>⏳ Please wait... Fetching clan info...</b>", parse_mode="HTML")
            
            clan_data = get_clan_info_via_api(clan_id)
            
            try:
                bot_instance.delete_message(message.chat.id, wait_msg.message_id)
            except:
                pass
            
            if clan_data and clan_data.get("clan_name") != "N/A":
                clan_text = (
                    f"<b>🏰 CLAN INFO</b>\n"
                    f"\n"
                    f" Name: <code>{clan_data.get('clan_name', 'N/A')}</code>\n"
                    f" ID: <code>{clan_data.get('id', clan_id)}</code>\n"
                    f" Region: <code>{clan_data.get('region', 'N/A')}</code>\n"
                    f" Level: <code>{clan_data.get('level', 'N/A')}</code>\n"
                    f" Rank: <code>{clan_data.get('rank', 'N/A')}</code>\n"
                    f" XP: <code>{clan_data.get('xp', 'N/A')}</code>\n"
                    f" Energy: <code>{clan_data.get('energy', 'N/A')}</code>\n"
                    f" Balance: <code>{clan_data.get('balance', 'N/A')}</code>\n"
                    f" Score: <code>{clan_data.get('score', 'N/A')}</code>\n"
                    f" Total Members: <code>{clan_data.get('total_members', 'N/A')}</code>\n"
                    f" Online: <code>{clan_data.get('online_members', 'N/A')}</code>\n"
                    f"\n"
                    f"<b> Dev: @{OWNER_USERNAME}</b>\n"
                )
                bot_instance.send_message(message.chat.id, clan_text, parse_mode="HTML")
            else:
                bot_instance.send_message(message.chat.id, 
                    f"<b>❌ CLAN NOT FOUND</b>\nID: <code>{clan_id}</code>\n\n"
                    f"<b> Dev: @{OWNER_USERNAME}</b>",
                    parse_mode="HTML")
        except Exception as e:
            bot_instance.reply_to(message, f"<b>💀 ERROR :</b> <code>{str(e)[:100]}</code>\n\n<b> Dev: @{OWNER_USERNAME}</b>", parse_mode="HTML")

    # ==================== أمر /ghost ====================
    @bot_instance.message_handler(func=lambda m: m.text and m.text.startswith('/ghost'))
    def handle_ghost(message):
        if not check_permissions(message):
            return
        try:
            parts = message.text.split()
            if len(parts) < 3:
                bot_instance.reply_to(message, 
                    "<b>⚠️ SYSTEM ERROR : INVALID FORMAT</b>\n"
                    "<code>✓ USE : /ghost [team_code] [name]</code>",
                    parse_mode="HTML")
                return
            
            team_code = parts[1]
            ghost_name = ' '.join(parts[2:])
            
            wait_msg = bot_instance.reply_to(message, "<b>⏳ Please wait... Sending ghosts...</b>", parse_mode="HTML")
            
            result = send_ghost_via_api(team_code, ghost_name)
            
            try:
                bot_instance.delete_message(message.chat.id, wait_msg.message_id)
            except:
                pass

            if result:
                success_count = result.get('success_count', result.get('success', 3))
                fail_count = result.get('fail_count', result.get('failed', 0))
                ghost_text = (
                    f"<b>👻 GHOST MODE - TEAM CODE</b>\n"
                    f"\n"
                    f" TEAM CODE: <code>{team_code}</code>\n"
                    f" GHOST NAME: <code>{ghost_name}</code>\n"
                    f" ✅ SUCCESS: <code>{success_count}</code>\n"
                    f" ❌ FAILED: <code>{fail_count}</code>\n"
                    f"\n"
                    f"<b> Dev: @{OWNER_USERNAME}</b>\n"
                )
            else:
                ghost_text = (
                    f"<b>❌ GHOST MODE FAILED</b>\n"
                    f" TEAM CODE: <code>{team_code}</code>\n"
                    f" Status: <code>API ERROR</code>\n"
                    f"\n"
                    f"<b> Dev: @{OWNER_USERNAME}</b>\n"
                )
            
            bot_instance.send_message(message.chat.id, ghost_text, parse_mode="HTML")
        except Exception as e:
            bot_instance.reply_to(message, f"<b>💀 ERROR :</b> <code>{str(e)[:100]}</code>\n\n<b> Dev: @{OWNER_USERNAME}</b>", parse_mode="HTML")

    # ==================== أمر /spam ====================
    @bot_instance.message_handler(func=lambda m: m.text and m.text.startswith('/spam'))
    def handle_spam(message):
        if not check_permissions(message):
            return
        try:
            parts = message.text.split()
            if len(parts) < 2:
                bot_instance.reply_to(message, 
                    "<b>⚠️ SYSTEM ERROR : INVALID TARGET ID</b>\n"
                    "<code>USE : /spam [id]</code>",
                    parse_mode="HTML")
                return
            
            target = parts[1]
            username_tg = message.from_user.username or "👻 GHOST"
            
            # التحقق من PRO
            db = load_users()
            user_data = find_user(db, username)
            if not user_data or not user_data.get("is_pro", False):
                bot_instance.reply_to(message, 
                    "<b>⚠️ PRO REQUIRED</b>\n"
                    "This feature is only available for PRO users.\n"
                    f"Contact @{OWNER_USERNAME} to upgrade.",
                    parse_mode="HTML")
                return
            
            threading.Thread(
                target=oTman_InfiniteSpam,
                args=(target, message.chat.id, username_tg, bot_instance),
                daemon=True
            ).start()
            
            bot_instance.reply_to(message, 
                f"<b>✅ SPAM STARTED ON</b> <code>{target}</code>\n\n"
                f"<b> Dev: @{OWNER_USERNAME}</b>",
                parse_mode="HTML")
        except Exception as e:
            bot_instance.reply_to(message, f"<b>💀 ERROR :</b> <code>{str(e)[:100]}</code>\n\n<b> Dev: @{OWNER_USERNAME}</b>", parse_mode="HTML")

    # ==================== أمر /add ====================
    @bot_instance.message_handler(func=lambda m: m.text and m.text.startswith('/add'))
    def handle_add(message):
        if not check_permissions(message):
            return
        try:
            parts = message.text.split()
            if len(parts) < 2:
                bot_instance.reply_to(message, 
                    "<b>⚠️ SYSTEM ERROR : INVALID TARGET ID</b>\n"
                    "<code>USE : /add [id]</code>",
                    parse_mode="HTML")
                return
            
            target = parts[1]
            username_tg = message.from_user.username or "👻 GHOST"
            
            with JWT_LOCK:
                accounts = list(JWT_ToKeNs.items())
            
            if not accounts:
                bot_instance.reply_to(message, 
                    f"<b>🔴 CRITICAL ERROR : NO TOKENS AVAILABLE</b>\n\n"
                    f"<b> Dev: @{OWNER_USERNAME}</b>",
                    parse_mode="HTML")
                return
            
            uid_source, token = accounts[0]
            response = oTman_SendFriend(target, token)
            
            if response and response.status_code == 200:
                status_text = "✅ REQUEST SENT SUCCESSFULLY"
            elif response and "REQUEST ALREADY SENT" in response.text:
                status_text = "⚠️ REQUEST ALREADY EXISTS"
            else:
                status_text = "❌ FAILED // SERVER DOWN"
                
            response_text = (
                f"<b>📨 SINGLE REQUEST SENT</b>\n"
                f"<b>OPERATOR :</b> @{username_tg}\n"
                f"<b>TARGET ID :</b> <code>{target}</code>\n"
                f"<b>STATUS    :</b> <code>{status_text}</code>\n"
                f"\n"
                f"<b> Dev: @{OWNER_USERNAME}</b>"
            )
            
            try:
                bot_instance.send_photo(message.chat.id, IMAGE_URL, caption=response_text, parse_mode="HTML")
            except:
                bot_instance.send_message(message.chat.id, response_text, parse_mode="HTML")
        except Exception as e:
            bot_instance.reply_to(message, f"<b>💀 ERROR :</b> <code>{str(e)[:100]}</code>\n\n<b> Dev: @{OWNER_USERNAME}</b>", parse_mode="HTML")

    # ==================== أمر /stop ====================
    @bot_instance.message_handler(commands=['stop'])
    def handle_stop(message):
        if not check_permissions(message):
            return
        chat_id = message.chat.id
        with SPAM_LOCK:
            if SpAm_RunNiNg.get(chat_id, False):
                SpAm_RunNiNg[chat_id] = False
                stop_text = (
                    f"<b>🛑 SPAM STOPPED</b>\n"
                    f"<b>PROCESS  :</b> INSTANT ABORT TRIGGERED VIA /stop\n"
                    f"<b>ENGINE   :</b> SYSTEM CLEANED\n"
                    f"\n"
                    f"<b> Dev: @{OWNER_USERNAME}</b>"
                )
                bot_instance.reply_to(message, stop_text, parse_mode="HTML")
            else:
                bot_instance.reply_to(message, 
                    f"<b>📡 SYS INFO : NO ACTIVE PROCESS</b>\n\n"
                    f"<b> Dev: @{OWNER_USERNAME}</b>",
                    parse_mode="HTML")

# ============================================================
# دوال تشغيل وإيقاف البوتات
# ============================================================
def start_bot_for_user(username, token):
    try:
        if username in active_bots:
            stop_bot_for_user(username)
        
        bot_instance = telebot.TeleBot(token, parse_mode='HTML')
        register_bot_handlers(bot_instance, username)
        
        def polling_loop():
            try:
                bot_instance.infinity_polling()
            except Exception as e:
                print(f"[BOT] {username} توقف: {e}")
                time.sleep(5)
                if username in active_bots:
                    start_bot_for_user(username, token)
        
        thread = threading.Thread(target=polling_loop, daemon=True)
        thread.start()
        active_bots[username] = bot_instance
        bot_tokens[username] = token
        print(f"[BOT] ✅ تم تشغيل بوت المستخدم {username}")
        
        db = load_users()
        u = find_user(db, username)
        if u:
            u["active"] = True
            save_users(db)
        
        return True
    except Exception as e:
        print(f"[BOT] ❌ فشل تشغيل بوت {username}: {e}")
        return False

def stop_bot_for_user(username):
    if username in active_bots:
        try:
            active_bots[username].stop_polling()
        except:
            pass
        del active_bots[username]
        if username in bot_tokens:
            del bot_tokens[username]
        print(f"[BOT] 🛑 تم إيقاف بوت {username}")
        
        db = load_users()
        u = find_user(db, username)
        if u:
            u["active"] = False
            save_users(db)

def start_all_bots_from_db():
    db = load_users()
    for u in db.get("users", []):
        username = u.get("username")
        token = u.get("telegram_token", "")
        if token and u.get("active", True):
            start_bot_for_user(username, token)

# ============================================================
# واجهات API للواجهة العربية
# ============================================================
@app.route("/")
def home():
    return send_from_directory(BASE_DIR, "index.html")

@app.route("/login")
def login_page():
    return send_from_directory(BASE_DIR, "login.html")

@app.route("/create")
def create_page():
    return send_from_directory(BASE_DIR, "create.html")

@app.route("/admin")
def admin_page():
    return send_from_directory(BASE_DIR, "admin.html")

@app.route("/logout")
def logout():
    session.pop("user", None)
    return redirect("/login")

# ============================================================
# API المصادقة
# ============================================================
@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    
    # ===== التحقق من المالك أولاً =====
    if username == MASTER_USERNAME and password == MASTER_PASSWORD:
        session["user"] = {
            "username": MASTER_USERNAME,
            "is_admin": True,
            "is_pro": True,
            "is_master": True
        }
        return jsonify({
            "success": True,
            "username": username,
            "is_master": True,
            "is_pro": True,
            "is_admin": True
        })
    
    # ===== التحقق من المستخدمين العاديين =====
    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "error": "بيانات غير صحيحة"}), 401
    if not check_password_hash(u.get("password_hash", ""), password):
        return jsonify({"success": False, "error": "بيانات غير صحيحة"}), 401
    
    # ===== التحقق من صلاحية الحساب =====
    expiry = u.get("expiry_date")
    if expiry:
        try:
            expiry_date = datetime.fromisoformat(expiry)
            if expiry_date < datetime.now():
                return jsonify({"success": False, "error": "انتهت صلاحية الحساب"}), 401
        except:
            pass
    
    session["user"] = {
        "username": u.get("username"),
        "is_admin": False,
        "is_pro": u.get("is_pro", False),
        "is_master": False
    }
    
    return jsonify({
        "success": True,
        "username": username,
        "is_master": False,
        "is_pro": u.get("is_pro", False),
        "expiry_date": u.get("expiry_date")
    })

@app.route("/api/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    key = (data.get("key") or "").strip().upper()
    
    if not username or len(username) < 3:
        return jsonify({"success": False, "error": "يجب أن يكون اسم المستخدم 3 أحرف على الأقل"}), 400
    if len(password) < 4:
        return jsonify({"success": False, "error": "كلمة السر قصيرة جداً"}), 400
    
    db = load_users()
    if find_user(db, username):
        return jsonify({"success": False, "error": "اسم المستخدم موجود مسبقاً"}), 409
    
    is_pro = False
    expiry_days = 7
    
    if key and key != "FREE-KEY":
        keys_db = load_pro_keys()
        found_key = None
        for k in keys_db.get("keys", []):
            if k.get("key") == key and not k.get("used", False):
                if datetime.fromisoformat(k.get("expiry")) > datetime.now():
                    found_key = k
                    break
        if found_key:
            is_pro = True
            found_key["used"] = True
            found_key["used_by"] = username
            found_key["used_at"] = datetime.now().isoformat()
            save_pro_keys(keys_db)
            expiry_days = 30
        else:
            return jsonify({"success": False, "error": "مفتاح PRO غير صالح"}), 400
    
    new_user = {
        "username": username,
        "password_hash": generate_password_hash(password),
        "active": True,
        "is_pro": is_pro,
        "telegram_token": "",
        "admin_password": "X1R_RAGNAR",
        "max_users": 100,
        "active_users": 0,
        "owner_id": "",
        "owner_name": "",
        "owner_username": "",
        "ff_uid": "",
        "ff_password": "",
        "welcome_message": "",
        "help_message": "",
        "expiry_date": (datetime.now() + timedelta(days=expiry_days)).isoformat()
    }
    db["users"].append(new_user)
    save_users(db)
    return jsonify({"success": True})

@app.route("/api/upgrade-to-pro", methods=["POST"])
def upgrade_to_pro():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    code = data.get("code", "").strip().upper()
    
    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "error": "المستخدم غير موجود"}), 404
    
    if u.get("is_pro", False):
        return jsonify({"success": False, "error": "أنت بالفعل في الإصدار PRO"}), 400
    
    keys_db = load_pro_keys()
    found_key = None
    for k in keys_db.get("keys", []):
        if k.get("key") == code and not k.get("used", False):
            if datetime.fromisoformat(k.get("expiry")) > datetime.now():
                found_key = k
                break
    
    if not found_key:
        return jsonify({"success": False, "error": "مفتاح PRO غير صالح"}), 400
    
    found_key["used"] = True
    found_key["used_by"] = username
    found_key["used_at"] = datetime.now().isoformat()
    save_pro_keys(keys_db)
    
    u["is_pro"] = True
    u["expiry_date"] = (datetime.now() + timedelta(days=30)).isoformat()
    save_users(db)
    
    return jsonify({"success": True, "message": "🎉 تم الترقية إلى PRO بنجاح!"})

@app.route("/api/generate-pro-key", methods=["POST"])
def generate_pro_key():
    data = request.get_json(silent=True) or {}
    admin_key = data.get("admin_key", "")
    if admin_key != ADMIN_SECRET_CODE:
        return jsonify({"success": False, "error": "غير مصرح"}), 403
    
    key_value = data.get("key")
    expiry_days = data.get("expiry_days", 7)
    
    keys_db = load_pro_keys()
    keys_db["keys"].append({
        "key": key_value,
        "expiry": (datetime.now() + timedelta(days=expiry_days)).isoformat(),
        "created": datetime.now().isoformat(),
        "used": False
    })
    save_pro_keys(keys_db)
    return jsonify({"success": True})

@app.route("/api/delete-pro-key", methods=["POST"])
def delete_pro_key():
    data = request.get_json(silent=True) or {}
    admin_key = data.get("admin_key", "")
    if admin_key != ADMIN_SECRET_CODE:
        return jsonify({"success": False, "error": "غير مصرح"}), 403
    
    key_value = data.get("key")
    keys_db = load_pro_keys()
    keys_db["keys"] = [k for k in keys_db.get("keys", []) if k.get("key") != key_value]
    save_pro_keys(keys_db)
    return jsonify({"success": True})

@app.route("/api/get-all-pro-keys", methods=["POST"])
def get_all_pro_keys():
    data = request.get_json(silent=True) or {}
    admin_key = data.get("admin_key", "")
    if admin_key != ADMIN_SECRET_CODE:
        return jsonify({"success": False, "error": "غير مصرح"}), 403
    
    keys_db = load_pro_keys()
    keys = keys_db.get("keys", [])
    available = [k for k in keys if not k.get("used", False) and datetime.fromisoformat(k.get("expiry")) > datetime.now()]
    return jsonify({"success": True, "keys": keys, "available_count": len(available), "total": len(keys)})

# ============================================================
# API إدارة المستخدمين والبوتات
# ============================================================
@app.route("/api/can-create-bot", methods=["POST"])
def can_create_bot():
    """التحقق من أن المستخدم PRO أو مالك"""
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    
    if not username:
        return jsonify({"success": False, "error": "Username required"}), 400
    
    if username == MASTER_USERNAME:
        return jsonify({"success": True, "can_create": True, "is_master": True})
    
    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "error": "User not found"}), 404
    
    is_pro = u.get("is_pro", False)
    if not is_pro:
        return jsonify({
            "success": False,
            "can_create": False,
            "error": "⚠️ هذه الميزة متاحة فقط لمستخدمي PRO",
            "is_pro": False
        })
    
    return jsonify({
        "success": True,
        "can_create": True,
        "is_pro": True,
        "expiry_date": u.get("expiry_date")
    })

@app.route("/api/get-user-data", methods=["POST"])
def get_user_data():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "error": "User not found"}), 404
    return jsonify({
        "token": u.get("telegram_token", ""),
        "admin_password": u.get("admin_password", ""),
        "max_users": u.get("max_users", 100),
        "active_users": u.get("active_users", 0),
        "is_active": u.get("active", True),
        "is_pro": u.get("is_pro", False),
        "expiry_date": u.get("expiry_date"),
        "owner_name": u.get("owner_name", ""),
        "owner_username": u.get("owner_username", "")
    })

@app.route("/api/get-user-owner-info", methods=["POST"])
def get_user_owner_info():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "error": "User not found"}), 404
    return jsonify({
        "owner_id": u.get("owner_id", ""),
        "owner_name": u.get("owner_name", ""),
        "owner_username": u.get("owner_username", "")
    })

@app.route("/api/update-user-owner-info", methods=["POST"])
def update_user_owner_info():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "error": "User not found"}), 404
    u["owner_id"] = data.get("owner_id", "")
    u["owner_name"] = data.get("owner_name", "")
    u["owner_username"] = data.get("owner_username", "")
    save_users(db)
    return jsonify({"success": True})

@app.route("/api/update-user-bot", methods=["POST"])
def update_user_bot():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "error": "User not found"}), 404
    
    new_token = data.get("token", "").strip()
    old_token = u.get("telegram_token", "")
    
    if new_token != old_token:
        if old_token:
            stop_bot_for_user(username)
        u["telegram_token"] = new_token
        if new_token and u.get("active", True):
            start_bot_for_user(username, new_token)
    
    if "admin_password" in data:
        u["admin_password"] = data.get("admin_password")
    if "max_users" in data:
        u["max_users"] = data.get("max_users")
    if "ff_uid" in data:
        u["ff_uid"] = data.get("ff_uid")
    if "ff_password" in data:
        u["ff_password"] = data.get("ff_password")
    
    save_users(db)
    return jsonify({"success": True})

@app.route("/api/toggle-user-bot", methods=["POST"])
def toggle_user_bot():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "error": "User not found"}), 404
    
    new_state = not u.get("active", True)
    u["active"] = new_state
    save_users(db)
    
    if not new_state:
        stop_bot_for_user(username)
    else:
        token = u.get("telegram_token", "")
        if token:
            start_bot_for_user(username, token)
    
    return jsonify({"success": True, "is_active": new_state})

@app.route("/api/admin/users", methods=["GET"])
def admin_users():
    db = load_users()
    users = []
    for u in db.get("users", []):
        users.append({
            "username": u.get("username"),
            "email": u.get("email", ""),
            "active": u.get("active", True),
            "is_pro": u.get("is_pro", False),
            "has_token": bool(u.get("telegram_token", "")),
            "expiry_date": u.get("expiry_date")
        })
    return jsonify({"success": True, "users": users})

@app.route("/api/check-auth", methods=["GET"])
def check_auth():
    if session.get("user"):
        u = session.get("user")
        return jsonify({
            "logged_in": True,
            "username": u.get("username"),
            "is_admin": u.get("is_admin", False),
            "is_master": u.get("is_master", False),
            "is_pro": u.get("is_pro", False)
        })
    return jsonify({"logged_in": False})

@app.route("/api/logout", methods=["POST"])
def api_logout():
    session.pop("user", None)
    return jsonify({"success": True})

@app.route("/api/get-bot-logs", methods=["GET"])
def get_bot_logs():
    if not session.get("user"):
        return jsonify({"error": "Unauthorized"}), 401
    
    username = request.args.get("user") or current_username()
    log_file = os.path.join(DATA_DIR, f"bot_logs_{username}.txt")
    logs = []
    if os.path.exists(log_file):
        try:
            with open(log_file, "r", encoding="utf-8") as f:
                for line in f.readlines()[-20:]:
                    line = line.strip()
                    if line:
                        parts = line.split("|", 2)
                        if len(parts) >= 2:
                            logs.append({"time": parts[0], "message": parts[1] if len(parts) == 2 else parts[1] + " | " + parts[2]})
                        else:
                            logs.append({"time": "●", "message": line})
        except:
            pass
    
    if not logs:
        logs = [{"time": "●", "message": "📋 تم تسجيل الدخول إلى النظام"}]
    
    return jsonify({"logs": logs})

@app.route("/api/add-bot-log", methods=["POST"])
def add_bot_log():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    message = data.get("message", "")
    
    if not username:
        return jsonify({"error": "Username required"}), 400
    
    log_file = os.path.join(DATA_DIR, f"bot_logs_{username}.txt")
    timestamp = datetime.now().strftime("%H:%M:%S")
    try:
        with open(log_file, "a", encoding="utf-8") as f:
            f.write(f"{timestamp}|{message}\n")
    except:
        pass
    
    return jsonify({"success": True})

@app.route("/api/get-user-info", methods=["POST"])
def get_user_info():
    """جلب معلومات مستخدم معين"""
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    
    if not username:
        return jsonify({"success": False, "error": "Username required"}), 400
    
    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "error": "User not found"}), 404
    
    return jsonify({
        "success": True,
        "username": u.get("username"),
        "is_pro": u.get("is_pro", False),
        "is_active": u.get("active", True),
        "expiry_date": u.get("expiry_date"),
        "owner_name": u.get("owner_name", ""),
        "owner_username": u.get("owner_username", ""),
        "telegram_token": bool(u.get("telegram_token", ""))
    })

@app.route("/api/admin/quickstats", methods=["GET", "POST"])
def admin_quickstats():
    """إحصائيات سريعة للمسؤول"""
    db = load_users()
    total_users = len(db.get("users", []))
    active_users = sum(1 for u in db.get("users", []) if u.get("active", True))
    premium_users = sum(1 for u in db.get("users", []) if u.get("is_pro", False))
    bots_running = len(active_bots)
    
    return jsonify({"success": True, "stats": {
        "users_total": total_users,
        "users_active": active_users,
        "users_premium": premium_users,
        "bots_running": bots_running,
        "ff_accounts": len(JWT_ToKeNs),
        "active_attacks": len([x for x in SpAm_RunNiNg.values() if x])
    }})

# ============================================================
# API إدارة مستخدمي البوت (لـ PRO فقط)
# ============================================================
@app.route("/api/get-bot-users", methods=["GET"])
def get_bot_users():
    username = request.args.get("username")
    if not username:
        return jsonify({"error": "Username required"}), 400
    
    db = load_users()
    u = find_user(db, username)
    if not u or not u.get("is_pro", False):
        return jsonify({"error": "PRO required"}), 403
    
    ban_file = os.path.join(DATA_DIR, f"banned_users_{username}.json")
    banned_users = []
    if os.path.exists(ban_file):
        try:
            with open(ban_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                banned_users = data.get("users", [])
        except:
            pass
    
    users = [
        {"user_id": "123456789", "username": "user1", "banned": "123456789" in banned_users},
        {"user_id": "987654321", "username": "user2", "banned": "987654321" in banned_users},
        {"user_id": "111111111", "username": "user3", "banned": "111111111" in banned_users}
    ]
    
    return jsonify({"success": True, "users": users})

@app.route("/api/search-bot-users", methods=["GET"])
def search_bot_users():
    username = request.args.get("username")
    query = request.args.get("query", "")
    
    db = load_users()
    u = find_user(db, username)
    if not u or not u.get("is_pro", False):
        return jsonify({"error": "PRO required"}), 403
    
    ban_file = os.path.join(DATA_DIR, f"banned_users_{username}.json")
    banned_users = []
    if os.path.exists(ban_file):
        try:
            with open(ban_file, "r", encoding="utf-8") as f:
                data = json.load(f)
                banned_users = data.get("users", [])
        except:
            pass
    
    users = [
        {"user_id": "123456789", "username": "user1", "banned": "123456789" in banned_users},
        {"user_id": "987654321", "username": "user2", "banned": "987654321" in banned_users}
    ]
    if query:
        users = [u for u in users if query in u["username"] or query in u["user_id"]]
    
    return jsonify({"success": True, "users": users})

@app.route("/api/ban-bot-user", methods=["POST"])
def ban_bot_user():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    user_id = data.get("user_id")
    
    if not username or not user_id:
        return jsonify({"error": "Missing data"}), 400
    
    db = load_users()
    u = find_user(db, username)
    if not u or not u.get("is_pro", False):
        return jsonify({"error": "PRO required"}), 403
    
    ban_file = os.path.join(DATA_DIR, f"banned_users_{username}.json")
    banned_data = {"users": []}
    if os.path.exists(ban_file):
        try:
            with open(ban_file, "r", encoding="utf-8") as f:
                banned_data = json.load(f)
        except:
            pass
    
    if str(user_id) not in banned_data["users"]:
        banned_data["users"].append(str(user_id))
    
    with open(ban_file, "w", encoding="utf-8") as f:
        json.dump(banned_data, f, indent=2)
    
    return jsonify({"success": True, "message": f"تم حظر المستخدم {user_id}"})

@app.route("/api/unban-bot-user", methods=["POST"])
def unban_bot_user():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    user_id = data.get("user_id")
    
    if not username or not user_id:
        return jsonify({"error": "Missing data"}), 400
    
    db = load_users()
    u = find_user(db, username)
    if not u or not u.get("is_pro", False):
        return jsonify({"error": "PRO required"}), 403
    
    ban_file = os.path.join(DATA_DIR, f"banned_users_{username}.json")
    if os.path.exists(ban_file):
        try:
            with open(ban_file, "r", encoding="utf-8") as f:
                banned_data = json.load(f)
            if str(user_id) in banned_data["users"]:
                banned_data["users"] = [u for u in banned_data["users"] if u != str(user_id)]
            with open(ban_file, "w", encoding="utf-8") as f:
                json.dump(banned_data, f, indent=2)
        except:
            pass
    
    return jsonify({"success": True, "message": f"تم الغاء حظر المستخدم {user_id}"})

# ============================================================
# API إدارة مجموعات البوت (لـ PRO فقط)
# ============================================================
@app.route("/api/get-bot-groups", methods=["GET"])
def get_bot_groups():
    username = request.args.get("username")
    
    if not username:
        return jsonify({"error": "Username required"}), 400
    
    db = load_users()
    u = find_user(db, username)
    if not u or not u.get("is_pro", False):
        return jsonify({"error": "PRO required"}), 403
    
    groups_file = os.path.join(DATA_DIR, f"active_groups_{username}.json")
    active_groups = {}
    if os.path.exists(groups_file):
        try:
            with open(groups_file, "r", encoding="utf-8") as f:
                active_groups = json.load(f)
        except:
            pass
    
    groups = [
        {"group_id": "-1001234567890", "group_name": "المجموعة 1", "active": active_groups.get("-1001234567890", True)},
        {"group_id": "-1009876543210", "group_name": "المجموعة 2", "active": active_groups.get("-1009876543210", True)}
    ]
    
    return jsonify({"success": True, "groups": groups})

@app.route("/api/search-bot-groups", methods=["GET"])
def search_bot_groups():
    username = request.args.get("username")
    query = request.args.get("query", "")
    
    db = load_users()
    u = find_user(db, username)
    if not u or not u.get("is_pro", False):
        return jsonify({"error": "PRO required"}), 403
    
    groups_file = os.path.join(DATA_DIR, f"active_groups_{username}.json")
    active_groups = {}
    if os.path.exists(groups_file):
        try:
            with open(groups_file, "r", encoding="utf-8") as f:
                active_groups = json.load(f)
        except:
            pass
    
    groups = [
        {"group_id": "-1001234567890", "group_name": "المجموعة 1", "active": active_groups.get("-1001234567890", True)},
        {"group_id": "-1009876543210", "group_name": "المجموعة 2", "active": active_groups.get("-1009876543210", True)}
    ]
    if query:
        groups = [g for g in groups if query in g["group_name"] or query in g["group_id"]]
    
    return jsonify({"success": True, "groups": groups})

@app.route("/api/toggle-bot-group", methods=["POST"])
def toggle_bot_group():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    group_id = data.get("group_id")
    active = data.get("active", True)
    
    if not username or not group_id:
        return jsonify({"error": "Missing data"}), 400
    
    db = load_users()
    u = find_user(db, username)
    if not u or not u.get("is_pro", False):
        return jsonify({"error": "PRO required"}), 403
    
    groups_file = os.path.join(DATA_DIR, f"active_groups_{username}.json")
    active_groups = {}
    if os.path.exists(groups_file):
        try:
            with open(groups_file, "r", encoding="utf-8") as f:
                active_groups = json.load(f)
        except:
            pass
    
    active_groups[str(group_id)] = active
    
    with open(groups_file, "w", encoding="utf-8") as f:
        json.dump(active_groups, f, indent=2)
    
    return jsonify({"success": True, "message": f"تم {'تفعيل' if active else 'تعطيل'} المجموعة {group_id}"})

# ============================================================
# API طلبات إعادة النظر في الحظر
# ============================================================
@app.route("/api/get-appeals", methods=["GET"])
def get_appeals():
    username = request.args.get("username")
    if not username:
        return jsonify({"error": "Username required"}), 400
    
    db = load_users()
    u = find_user(db, username)
    if not u or not u.get("is_pro", False):
        return jsonify({"error": "PRO required"}), 403
    
    appeals_file = os.path.join(DATA_DIR, f"appeals_{username}.json")
    appeals = []
    if os.path.exists(appeals_file):
        try:
            with open(appeals_file, "r", encoding="utf-8") as f:
                appeals = json.load(f)
        except:
            pass
    
    return jsonify({"success": True, "appeals": appeals})

@app.route("/api/process-appeal", methods=["POST"])
def process_appeal():
    data = request.get_json(silent=True) or {}
    username = data.get("username")
    user_id = data.get("user_id")
    action = data.get("action")
    
    if not username or not user_id or not action:
        return jsonify({"error": "Missing data"}), 400
    
    db = load_users()
    u = find_user(db, username)
    if not u or not u.get("is_pro", False):
        return jsonify({"error": "PRO required"}), 403
    
    appeals_file = os.path.join(DATA_DIR, f"appeals_{username}.json")
    if os.path.exists(appeals_file):
        try:
            with open(appeals_file, "r", encoding="utf-8") as f:
                appeals = json.load(f)
            
            for a in appeals:
                if a["user_id"] == user_id and a["status"] == "pending":
                    a["status"] = "approved" if action == "approve" else "rejected"
                    break
            
            with open(appeals_file, "w", encoding="utf-8") as f:
                json.dump(appeals, f, indent=2)
            
            if action == "approve":
                ban_file = os.path.join(DATA_DIR, f"banned_users_{username}.json")
                if os.path.exists(ban_file):
                    try:
                        with open(ban_file, "r", encoding="utf-8") as f:
                            banned = json.load(f)
                        if user_id in banned.get("users", []):
                            banned["users"] = [u for u in banned["users"] if u != user_id]
                        with open(ban_file, "w", encoding="utf-8") as f:
                            json.dump(banned, f, indent=2)
                    except:
                        pass
            
            return jsonify({"success": True, "message": f"تم { 'قبول' if action == 'approve' else 'رفض' } الطلب"})
        except:
            pass
    
    return jsonify({"error": "الطلب غير موجود"}), 404

# ============================================================
# API إنشاء حساب صالح للجميع (للمالك فقط)
# ============================================================
@app.route("/api/admin/create-public-account", methods=["POST"])
def admin_create_public_account():
    data = request.get_json(silent=True) or {}
    admin_key = data.get("admin_key", "")
    if admin_key != ADMIN_SECRET_CODE:
        return jsonify({"success": False, "error": "غير مصرح"}), 403
    
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    expiry_days = int(data.get("expiry_days", 30))
    
    if not username or len(username) < 3:
        return jsonify({"success": False, "error": "اسم المستخدم قصير جداً"}), 400
    if len(password) < 4:
        return jsonify({"success": False, "error": "كلمة السر قصيرة جداً"}), 400
    
    db = load_users()
    if find_user(db, username):
        return jsonify({"success": False, "error": "اسم المستخدم موجود مسبقاً"}), 409
    
    new_user = {
        "username": username,
        "password_hash": generate_password_hash(password),
        "active": True,
        "is_pro": True,
        "telegram_token": "",
        "admin_password": "X1R_RAGNAR",
        "max_users": 100,
        "active_users": 0,
        "owner_id": "",
        "owner_name": "حساب عام",
        "owner_username": "public_account",
        "ff_uid": "",
        "ff_password": "",
        "welcome_message": "",
        "help_message": "",
        "is_public": True,
        "expiry_date": (datetime.now() + timedelta(days=expiry_days)).isoformat()
    }
    db["users"].append(new_user)
    save_users(db)
    
    return jsonify({"success": True, "message": f"تم إنشاء الحساب العام {username} لمدة {expiry_days} يوم"})

# ============================================================
# API إدارة المستخدمين (للمالك فقط)
# ============================================================
@app.route("/api/admin/create-user", methods=["POST"])
def admin_create_user():
    data = request.get_json(silent=True) or {}
    admin_key = data.get("admin_key", "")
    if admin_key != ADMIN_SECRET_CODE:
        return jsonify({"success": False, "error": "غير مصرح"}), 403
    
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    expiry_days = int(data.get("expiry_days", 30))
    
    if not username or len(username) < 3:
        return jsonify({"success": False, "error": "اسم المستخدم قصير جداً"}), 400
    if len(password) < 4:
        return jsonify({"success": False, "error": "كلمة السر قصيرة جداً"}), 400
    
    db = load_users()
    if find_user(db, username):
        return jsonify({"success": False, "error": "اسم المستخدم موجود مسبقاً"}), 409
    
    new_user = {
        "username": username,
        "password_hash": generate_password_hash(password),
        "active": True,
        "is_pro": False,
        "telegram_token": "",
        "admin_password": "X1R_RAGNAR",
        "max_users": 100,
        "active_users": 0,
        "owner_id": "",
        "owner_name": "",
        "owner_username": "",
        "ff_uid": "",
        "ff_password": "",
        "welcome_message": "",
        "help_message": "",
        "expiry_date": (datetime.now() + timedelta(days=expiry_days)).isoformat()
    }
    db["users"].append(new_user)
    save_users(db)
    return jsonify({"success": True, "message": f"تم إنشاء المستخدم {username} لمدة {expiry_days} يوم"})

@app.route("/api/admin/toggle-user", methods=["POST"])
def admin_toggle_user():
    data = request.get_json(silent=True) or {}
    admin_key = data.get("admin_key", "")
    if admin_key != ADMIN_SECRET_CODE:
        return jsonify({"success": False, "error": "غير مصرح"}), 403
    
    username = data.get("username")
    active = data.get("active", True)
    
    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "error": "المستخدم غير موجود"}), 404
    
    u["active"] = active
    save_users(db)
    
    if not active:
        stop_bot_for_user(username)
    else:
        token = u.get("telegram_token", "")
        if token:
            start_bot_for_user(username, token)
    
    return jsonify({"success": True})

@app.route("/api/admin/delete-user", methods=["POST"])
def admin_delete_user():
    data = request.get_json(silent=True) or {}
    admin_key = data.get("admin_key", "")
    if admin_key != ADMIN_SECRET_CODE:
        return jsonify({"success": False, "error": "غير مصرح"}), 403
    
    username = data.get("username")
    
    db = load_users()
    user_list = db.get("users", [])
    new_list = [u for u in user_list if u.get("username") != username]
    
    if len(new_list) == len(user_list):
        return jsonify({"success": False, "error": "المستخدم غير موجود"}), 404
    
    db["users"] = new_list
    save_users(db)
    stop_bot_for_user(username)
    return jsonify({"success": True})

@app.route("/api/admin/toggle-premium", methods=["POST"])
def admin_toggle_premium():
    data = request.get_json(silent=True) or {}
    admin_key = data.get("admin_key", "")
    if admin_key != ADMIN_SECRET_CODE:
        return jsonify({"success": False, "error": "غير مصرح"}), 403
    
    username = data.get("username")
    premium = data.get("premium", True)
    
    db = load_users()
    u = find_user(db, username)
    if not u:
        return jsonify({"success": False, "error": "المستخدم غير موجود"}), 404
    
    u["is_pro"] = premium
    if premium:
        u["expiry_date"] = (datetime.now() + timedelta(days=30)).isoformat()
    save_users(db)
    return jsonify({"success": True})

# ============================================================
# API تنفيذ الأوامر من المقبرة
# ============================================================
spam_threads = {}

@app.route("/api/execute-spam", methods=["POST"])
def execute_spam():
    data = request.get_json(silent=True) or {}
    target = data.get("target")
    username = data.get("username")
    
    if not target:
        return jsonify({"success": False, "error": "الهدف مطلوب"}), 400
    
    with JWT_LOCK:
        if not JWT_ToKeNs:
            return jsonify({"success": False, "error": "لا توجد توكنات متاحة"}), 400
    
    bot_instance = active_bots.get(username)
    if not bot_instance:
        return jsonify({"success": False, "error": "البوت غير نشط"}), 400
    
    def spam_worker():
        success = 0
        failed = 0
        
        while True:
            with JWT_LOCK:
                accounts = list(JWT_ToKeNs.items())
            if not accounts:
                time.sleep(1)
                continue
            
            for uid, token in accounts:
                response = oTman_SendFriend(target, token)
                if response is None:
                    failed += 1
                elif response.status_code == 200:
                    success += 1
                else:
                    failed += 1
                time.sleep(0.15)
    
    thread = threading.Thread(target=spam_worker, daemon=True)
    thread.start()
    spam_threads[target] = thread
    
    return jsonify({"success": True, "message": f"بدأ السبام على {target}"})

@app.route("/api/stop-spam", methods=["POST"])
def stop_spam():
    for target, thread in list(spam_threads.items()):
        spam_threads.pop(target, None)
    return jsonify({"success": True, "message": "تم إيقاف السبام"})

@app.route("/api/execute-add", methods=["POST"])
def execute_add():
    data = request.get_json(silent=True) or {}
    target = data.get("target")
    username = data.get("username")
    
    if not target:
        return jsonify({"success": False, "error": "الهدف مطلوب"}), 400
    
    with JWT_LOCK:
        accounts = list(JWT_ToKeNs.items())
    
    if not accounts:
        return jsonify({"success": False, "error": "لا توجد توكنات متاحة"}), 400
    
    uid_source, token = accounts[0]
    response = oTman_SendFriend(target, token)
    
    if response and response.status_code == 200:
        status = "تم الإرسال بنجاح"
    elif response and "REQUEST ALREADY SENT" in response.text:
        status = "طلب موجود مسبقاً"
    else:
        status = "فشل الإرسال"
    
    return jsonify({"success": True, "status": status})

# ============================================================
# التشغيل الرئيسي
# ============================================================
if __name__ == "__main__":
    # تحميل الحسابات
    load_accounts_from_db()
    
    # تشغيل خيط تحديث التوكنات
    threading.Thread(target=oTman_UpdateJwt, daemon=True).start()
    print("🔥 JWT Updater Started!")
    
    # تشغيل البوتات من قاعدة البيانات
    start_all_bots_from_db()
    print(f"🤖 Total bots running: {len(active_bots)}")
    
    # تشغيل خادم Flask
    port = int(os.environ.get("PORT", 20219))
    print(f"🚀 Server running on port {port}")
    app.run(host="0.0.0.0", port=port, debug=False)