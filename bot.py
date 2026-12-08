from __future__ import annotations
import os, re, secrets, hashlib, threading, asyncio, logging
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import urlparse

from dotenv import load_dotenv
from flask import Flask, request, redirect, url_for, session, flash, jsonify, render_template, abort
from werkzeug.security import generate_password_hash, check_password_hash
from pymongo import MongoClient, DESCENDING
from bson import ObjectId

load_dotenv()
logging.basicConfig(level=os.getenv('LOG_LEVEL', 'INFO'))
log = logging.getLogger('drama-panel')

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', '') or secrets.token_hex(32)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax', SESSION_COOKIE_SECURE=os.getenv('COOKIE_SECURE','true').lower() == 'true', PERMANENT_SESSION_LIFETIME=timedelta(hours=12))

MONGO_URI = os.getenv('MONGODB_URI', '').strip()
DB_NAME = os.getenv('MONGODB_DATABASE', 'drama_keys').strip()
client = MongoClient(MONGO_URI, serverSelectionTimeoutMS=8000, tz_aware=True) if MONGO_URI else None
db = client[DB_NAME] if client else None
if db is not None:
    try:
        client.admin.command('ping')
        db.keys.create_index('key_hash', unique=True)
        db.keys.create_index('created_at')
        db.history.create_index('created_at')
        db.users.create_index('username', unique=True)
        db.login_requests.create_index('request_id', unique=True)
        db.login_requests.create_index('created_at')
    except Exception as exc:
        log.exception('MongoDB initialization failed')
        raise RuntimeError('MongoDB connection/index setup failed. Check MONGODB_URI and network access.') from exc


def require_db():
    if db is None:
        raise RuntimeError('MONGODB_URI is not configured.')


def utcnow(): return datetime.now(timezone.utc)
def key_hash(value: str) -> str: return hashlib.sha256(value.strip().upper().encode()).hexdigest()
def admin_ids(): return {x.strip() for x in os.getenv('DRAMA_ADMIN_IDS','').split(',') if x.strip()}
def owner_username(): return os.getenv('PANEL_USERNAME','').strip()
def owner_password(): return os.getenv('PANEL_PASSWORD','')


def parse_duration(value: str):
    value = (value or '').strip().lower()
    if value in {'life','lifetime','forever','permanent'}: return None
    m = re.fullmatch(r'(\d+)\s*(m|min|mins|h|hr|hrs|d|day|days|w|week|weeks|mo|month|months|y|yr|yrs)', value)
    if not m: raise ValueError('Use 30m, 2h, 4h, 6h, 1d, 7d, 1w, 1mo, 1y or lifetime.')
    n, unit = int(m.group(1)), m.group(2)
    if n < 1 or n > 525600: raise ValueError('Duration must be between 1 and 525600 units.')
    if unit in {'m','min','mins'}: return timedelta(minutes=n)
    if unit in {'h','hr','hrs'}: return timedelta(hours=n)
    if unit in {'d','day','days'}: return timedelta(days=n)
    if unit in {'w','week','weeks'}: return timedelta(weeks=n)
    if unit in {'mo','month','months'}: return timedelta(days=30*n)
    return timedelta(days=365*n)


def create_key(duration='2h', device_limit=1, label='', created_by='panel'):
    require_db()
    delta = parse_duration(duration)
    limit = int(device_limit)
    if limit < 0 or limit > 100000: raise ValueError('Device limit must be 0 (unlimited) or 1–100000.')
    raw = 'DRAMA-' + '-'.join(secrets.token_hex(3).upper() for _ in range(5))
    now = utcnow(); expiry = now + delta if delta else None
    db.keys.insert_one({'key_hash': key_hash(raw), 'preview': raw[:18] + '…', 'label': str(label or '')[:80], 'created_at': now, 'expires_at': expiry, 'status': 'active', 'device_limit': limit, 'devices': [], 'uses': 0, 'created_by': created_by})
    return raw, expiry


def ip_location(ip):
    if os.getenv('DRAMA_KEY_GEO_LOOKUP','false').lower() != 'true' or ip in {'127.0.0.1','::1','unknown'}: return ''
    try:
        import requests
        data = requests.get(f'http://ip-api.com/json/{ip}?fields=status,country,regionName,city', timeout=2).json()
        if data.get('status') == 'success': return ', '.join(x for x in (data.get('city'),data.get('regionName'),data.get('country')) if x)
    except Exception: pass
    return ''


def verify_key(payload, ip):
    require_db()
    raw = str(payload.get('key','')).strip().upper(); device_id = str(payload.get('device_id','')).strip(); device_name = str(payload.get('device_name','Unknown device')).strip()[:100]
    if not raw or not device_id or len(device_id) > 200: return {'ok':False,'message':'key and device_id are required'}, 400
    doc = db.keys.find_one({'key_hash':key_hash(raw)}); stamp=utcnow(); location=ip_location(ip)
    result, message = 'invalid_key', 'Invalid key'
    if doc:
        if doc.get('status') != 'active': result,message='revoked','Key is disabled'
        elif doc.get('expires_at') and doc['expires_at'] <= stamp: result,message='expired','Key expired'
        else:
            devices=doc.get('devices',[]); old=next((d for d in devices if d.get('device_id') == device_id),None); limit=int(doc.get('device_limit',1))
            if not old and limit != 0 and len(devices) >= limit: result,message='device_limit','Device limit reached'
            else:
                result,message='success','Key verified'
                if old:
                    db.keys.update_one({'_id':doc['_id'],'devices.device_id':device_id},{'$set':{'devices.$.device_name':device_name,'devices.$.last_seen':stamp,'devices.$.ip':ip,'devices.$.location':location}})
                else:
                    db.keys.update_one({'_id':doc['_id']},{'$push':{'devices':{'device_id':device_id,'device_name':device_name,'first_seen':stamp,'last_seen':stamp,'ip':ip,'location':location}}})
                db.keys.update_one({'_id':doc['_id']},{'$inc':{'uses':1}})
    db.history.insert_one({'key_hash':doc['key_hash'] if doc else key_hash(raw),'key_preview':doc.get('preview') if doc else raw[:18]+'…','device_id':device_id,'device_name':device_name,'ip':ip,'location':location,'result':result,'created_at':stamp,'app_version':str(payload.get('app_version',''))[:40]})
    return {'ok':result=='success','message':message,'expires_at':doc.get('expires_at').isoformat() if doc and doc.get('expires_at') else None,'device_limit':doc.get('device_limit') if doc else None}, (200 if result=='success' else 403)


def current_user():
    uid=session.get('uid')
    if uid == 'owner': return {'username':owner_username(),'role':'owner'}
    if uid and db is not None:
        try: return db.users.find_one({'_id':ObjectId(uid),'active':True})
        except Exception: return None
    return None


def login_required(fn):
    @wraps(fn)
    def wrapped(*args,**kwargs):
        if not current_user(): return redirect(url_for('login'))
        return fn(*args,**kwargs)
    return wrapped


def owner_required(fn):
    @wraps(fn)
    def wrapped(*args,**kwargs):
        user=current_user()
        if not user or user.get('role') != 'owner': abort(403)
        return fn(*args,**kwargs)
    return wrapped


def safe_time(value): return value.isoformat(timespec='seconds') if value else '—'
app.jinja_env.filters['dt'] = safe_time


@app.get('/')
@login_required
def dashboard():
    require_db(); now=utcnow()
    keys=list(db.keys.find().sort('created_at',DESCENDING).limit(150))
    for k in keys:
        k['id']=str(k.pop('_id')); k['expired']=bool(k.get('expires_at') and k['expires_at'] <= now)
    stats={'total':db.keys.count_documents({}),'active':db.keys.count_documents({'status':'active','$or':[{'expires_at':None},{'expires_at':{'$gt':now}}]}),'revoked':db.keys.count_documents({'status':'revoked'}),'uses':sum(int(k.get('uses',0)) for k in keys),'devices':sum(len(k.get('devices',[])) for k in keys)}
    history=list(db.history.find().sort('created_at',DESCENDING).limit(35))
    for h in history: h['id']=str(h.pop('_id'))
    requests=list(db.login_requests.find({'status':'pending'}).sort('created_at',DESCENDING)) if current_user().get('role')=='owner' else []
    for r in requests: r['id']=str(r.pop('_id'))
    return render_template('dashboard.html',keys=keys,stats=stats,history=history,requests=requests,user=current_user())


@app.route('/login',methods=['GET','POST'])
def login():
    if request.method=='POST':
        require_db(); username=request.form.get('username','').strip(); password=request.form.get('password','')
        if username == owner_username() and owner_username() and owner_password() and secrets.compare_digest(password,owner_password()):
            session.clear(); session['uid']='owner'; session.permanent=True; return redirect(url_for('dashboard'))
        user=db.users.find_one({'username':username,'active':True}) if username else None
        if user and check_password_hash(user['password_hash'],password):
            reqid=secrets.token_urlsafe(24); browser=session.get('browser_id') or secrets.token_urlsafe(24); session.clear(); session['browser_id']=browser; session['pending_login']=reqid
            ip=request.headers.get('X-Forwarded-For','').split(',')[0].strip() or request.remote_addr or 'unknown'
            db.login_requests.insert_one({'request_id':reqid,'user_id':user['_id'],'username':username,'status':'pending','ip':ip,'user_agent':request.headers.get('User-Agent','')[:220],'created_at':utcnow(),'browser_id_hash':hashlib.sha256(browser.encode()).hexdigest()})
            return render_template('pending.html',request_id=reqid,username=username)
        flash('Invalid username or password.','error')
    return render_template('login.html')


@app.get('/login-status/<request_id>')
def login_status(request_id):
    require_db()
    if not secrets.compare_digest(str(session.get('pending_login','')),request_id): return jsonify(status='invalid'),403
    req=db.login_requests.find_one({'request_id':request_id})
    if not req: return jsonify(status='expired'),404
    if req['status']=='approved':
        session.clear(); session['uid']=str(req['user_id']); session.permanent=True
        db.login_requests.update_one({'_id':req['_id']},{'$set':{'status':'used','used_at':utcnow()}})
        return jsonify(status='approved',redirect=url_for('dashboard'))
    if req['status']=='rejected': return jsonify(status='rejected')
    if req['created_at'] < utcnow()-timedelta(minutes=10):
        db.login_requests.update_one({'_id':req['_id']},{'$set':{'status':'expired'}}); return jsonify(status='expired')
    return jsonify(status='pending')


@app.get('/logout')
def logout(): session.clear(); return redirect(url_for('login'))


@app.post('/keys/create')
@login_required
def keys_create():
    try:
        raw,expiry=create_key(request.form.get('duration','2h'),request.form.get('device_limit','1'),request.form.get('label',''),current_user().get('username','panel'))
        return jsonify(ok=True,key=raw,expires=expiry.isoformat() if expiry else 'Lifetime')
    except Exception as e: return jsonify(ok=False,error=str(e)),400


@app.post('/keys/<key_id>/<action>')
@login_required
def keys_action(key_id,action):
    require_db()
    try: oid=ObjectId(key_id)
    except Exception: return jsonify(ok=False,error='Invalid key ID'),400
    if action=='revoke': update={'status':'revoked'}
    elif action=='activate': update={'status':'active'}
    elif action=='reset': update={'devices':[]}
    elif action=='delete':
        db.keys.delete_one({'_id':oid}); return jsonify(ok=True)
    else: return jsonify(ok=False,error='Unknown action'),400
    result=db.keys.update_one({'_id':oid},{'$set':update})
    return jsonify(ok=bool(result.matched_count))


@app.post('/devices/<key_id>/remove')
@login_required
def device_remove(key_id):
    require_db()
    try: oid=ObjectId(key_id)
    except Exception: return jsonify(ok=False,error='Invalid key ID'),400
    device_id=request.form.get('device_id','')
    db.keys.update_one({'_id':oid},{'$pull':{'devices':{'device_id':device_id}}})
    return jsonify(ok=True)


@app.get('/access')
@owner_required
def access_page():
    require_db(); users=list(db.users.find().sort('created_at',DESCENDING))
    for u in users: u['id']=str(u.pop('_id'))
    return render_template('access.html',users=users)


@app.post('/users/create')
@owner_required
def users_create():
    require_db(); username=request.form.get('username','').strip(); password=request.form.get('password','')
    if not re.fullmatch(r'[A-Za-z0-9_.-]{3,32}',username): return jsonify(ok=False,error='Username: 3–32 letters, digits, dot, underscore or hyphen.'),400
    if len(password)<10: return jsonify(ok=False,error='Password must be at least 10 characters.'),400
    try: db.users.insert_one({'username':username,'password_hash':generate_password_hash(password),'role':'admin','active':True,'created_at':utcnow()})
    except Exception: return jsonify(ok=False,error='Username already exists.'),409
    return jsonify(ok=True)


@app.post('/users/<user_id>/toggle')
@owner_required
def users_toggle(user_id):
    require_db()
    try: oid=ObjectId(user_id)
    except Exception: return jsonify(ok=False),400
    user=db.users.find_one({'_id':oid})
    if not user: return jsonify(ok=False),404
    db.users.update_one({'_id':oid},{'$set':{'active':not user.get('active',True)}})
    return jsonify(ok=True)


@app.get('/approvals/status')
@owner_required
def approval_status():
    require_db(); return jsonify(pending=db.login_requests.count_documents({'status':'pending'}))


@app.post('/approvals/<request_id>/<decision>')
@owner_required
def approval_action(request_id,decision):
    require_db()
    if decision not in {'approve','reject'}: return jsonify(ok=False),400
    status='approved' if decision=='approve' else 'rejected'
    result=db.login_requests.update_one({'request_id':request_id,'status':'pending'},{'$set':{'status':status,'reviewed_at':utcnow(),'reviewed_by':owner_username()}})
    return jsonify(ok=bool(result.modified_count))


@app.get('/keys/<key_id>/devices')
@login_required
def key_devices(key_id):
    require_db()
    try: doc=db.keys.find_one({'_id':ObjectId(key_id)})
    except Exception: doc=None
    if not doc: return jsonify(ok=False,error='Not found'),404
    return jsonify(ok=True,devices=doc.get('devices',[]))


@app.get('/api/keys')
@login_required
def api_keys():
    require_db(); docs=list(db.keys.find().sort('created_at',DESCENDING).limit(250))
    for d in docs: d['_id']=str(d['_id']); d.pop('key_hash',None)
    return jsonify(keys=docs)


@app.post('/api/v1/keys/verify')
def api_verify():
    try:
        payload=request.get_json(silent=True) or {}; ip=request.headers.get('X-Forwarded-For','').split(',')[0].strip() or request.remote_addr or 'unknown'
        body,status=verify_key(payload,ip); return jsonify(body),status
    except RuntimeError as e: return jsonify(ok=False,message=str(e)),503


@app.get('/health')
def health():
    try:
        require_db(); client.admin.command('ping'); return jsonify(ok=True,service='DRAMA KEY MANAGER')
    except Exception: return jsonify(ok=False),503


# Separate Telegram bot: long polling runs in a daemon thread. Use one Gunicorn worker.
async def telegram_main():
    from telegram import Update
    from telegram.ext import Application, CommandHandler, ContextTypes
    token=os.getenv('DRAMA_TELEGRAM_BOT_TOKEN','').strip()
    if not token: log.info('Telegram control bot disabled: no DRAMA_TELEGRAM_BOT_TOKEN'); return
    allowed=admin_ids()
    async def allowed_user(update):
        uid=str(update.effective_user.id) if update.effective_user else ''
        if uid not in allowed:
            if update.effective_message: await update.effective_message.reply_text('⛔ You are not authorized to manage DRAMA keys.')
            return False
        return True
    async def start(update:Update, context:ContextTypes.DEFAULT_TYPE):
        if await allowed_user(update): await update.effective_message.reply_text('⚡ DRAMA KEY MANAGER\n/newkey 2h 1\n/newkey 6h 0\n/keys\n/revoke KEY')
    async def newkey(update:Update, context:ContextTypes.DEFAULT_TYPE):
        if not await allowed_user(update): return
        if len(context.args)<2: await update.effective_message.reply_text('Usage: /newkey 2h 1\nDevice limit 0 = unlimited'); return
        try:
            label=' '.join(context.args[2:]); raw,expiry=create_key(context.args[0],context.args[1],label,'telegram:'+str(update.effective_user.id))
            await update.effective_message.reply_text('✅ KEY GENERATED\n`'+raw+'`\nExpiry: '+(expiry.isoformat() if expiry else 'Lifetime')+'\nDevice limit: '+context.args[1],parse_mode='Markdown')
        except Exception as e: await update.effective_message.reply_text('Error: '+str(e))
    async def keys_cmd(update:Update, context:ContextTypes.DEFAULT_TYPE):
        if not await allowed_user(update): return
        docs=list(db.keys.find().sort('created_at',DESCENDING).limit(20))
        if not docs: await update.effective_message.reply_text('No keys found.'); return
        lines=['🔐 Recent DRAMA keys']
        for d in docs: lines.append(f"{d.get('preview')} | {d.get('status')} | devices {len(d.get('devices',[]))}/{('∞' if d.get('device_limit')==0 else d.get('device_limit'))}")
        await update.effective_message.reply_text('\n'.join(lines))
    async def revoke(update:Update, context:ContextTypes.DEFAULT_TYPE):
        if not await allowed_user(update): return
        if not context.args: await update.effective_message.reply_text('Usage: /revoke DRAMA-...'); return
        db.keys.update_one({'key_hash':key_hash(context.args[0])},{'$set':{'status':'revoked'}})
        await update.effective_message.reply_text('Done. Key revoked if it existed.')
    tg=Application.builder().token(token).build()
    tg.add_handler(CommandHandler('start',start)); tg.add_handler(CommandHandler('newkey',newkey)); tg.add_handler(CommandHandler('keys',keys_cmd)); tg.add_handler(CommandHandler('revoke',revoke))
    await tg.initialize(); await tg.start(); await tg.updater.start_polling(drop_pending_updates=True)
    log.info('DRAMA Telegram control bot started')
    try:
        while True: await asyncio.sleep(3600)
    finally:
        await tg.updater.stop(); await tg.stop(); await tg.shutdown()


def start_telegram_thread():
    if not os.getenv('DRAMA_TELEGRAM_BOT_TOKEN','').strip(): return
    def runner():
        try: asyncio.run(telegram_main())
        except Exception: log.exception('Telegram bot stopped')
    threading.Thread(target=runner,name='drama-telegram-bot',daemon=True).start()

start_telegram_thread()

if __name__ == '__main__':
    app.run(host='0.0.0.0',port=int(os.getenv('PORT','5000')))
