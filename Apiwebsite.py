"""
AXP API MANAGER — Complete Single File
Made with ❤️ by AXPBLAZE
Python 3.14 | Flask | SQLAlchemy | SQLite

RUN:  pip install flask flask-sqlalchemy flask-wtf flask-limiter
      python apiwebsite.py

LOGIN: admin / admin123
"""
import os, csv, json, secrets
from io import StringIO
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import (Flask, render_template_string, request, redirect,
                   url_for, flash, session, jsonify, make_response)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import generate_password_hash, check_password_hash
from flask_wtf.csrf import CSRFProtect, generate_csrf
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import inspect, text

# ======================== DATABASE MODELS ========================
db = SQLAlchemy()

class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    api_keys = db.relationship('ApiKey', backref='owner', lazy='dynamic', cascade='all, delete-orphan')
    def set_password(self, pw): self.password_hash = generate_password_hash(pw, method='pbkdf2:sha256')
    def check_password(self, pw): return check_password_hash(self.password_hash, pw)
    def to_dict(self):
        return {'id':self.id,'username':self.username,
                'created_at':self.created_at.isoformat()if self.created_at else None,
                'total_keys':self.api_keys.count()}

class ApiKey(db.Model):
    __tablename__ = 'api_keys'
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(128), unique=True, nullable=False, index=True)
    label = db.Column(db.String(100), nullable=False, default='')
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    expires_at = db.Column(db.DateTime, nullable=True)
    last_used_at = db.Column(db.DateTime, nullable=True)
    request_count = db.Column(db.Integer, nullable=False, default=0)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    logs = db.relationship('ApiLog', backref='api_key_ref', lazy='dynamic', cascade='all, delete-orphan')
    @property
    def is_expired(self):
        if self.expires_at is None: return False
        return datetime.now(timezone.utc) > self.expires_at
    @property
    def status(self):
        if not self.is_active: return 'Deactivated'
        if self.is_expired: return 'Expired'
        return 'Active'
    def to_dict(self):
        return {'id':self.id,'key':self.key,'label':self.label,
                'is_active':self.is_active,'is_expired':self.is_expired,
                'status':self.status,
                'created_at':self.created_at.isoformat()if self.created_at else None,
                'expires_at':self.expires_at.isoformat()if self.expires_at else None,
                'last_used_at':self.last_used_at.isoformat()if self.last_used_at else None,
                'request_count':self.request_count}

class ApiLog(db.Model):
    __tablename__ = 'api_logs'
    id = db.Column(db.Integer, primary_key=True)
    api_key_id = db.Column(db.Integer, db.ForeignKey('api_keys.id'), nullable=False)
    endpoint = db.Column(db.String(256), nullable=False, default='')
    ip_address = db.Column(db.String(45), nullable=False, default='')
    method = db.Column(db.String(10), nullable=False, default='GET')
    timestamp = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
    response_code = db.Column(db.Integer, nullable=False, default=200)
    def to_dict(self):
        return {'id':self.id,'api_key_id':self.api_key_id,'endpoint':self.endpoint,
                'ip_address':self.ip_address,'method':self.method,
                'timestamp':self.timestamp.isoformat()if self.timestamp else None,
                'response_code':self.response_code}

# ======================== APP INIT ========================
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY','axp-secret-key-change-in-prod')
DB_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),'database','axp_api_manager.db')
os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', f'sqlite:///{DB_PATH}')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['WTF_CSRF_ENABLED'] = True
app.config['WTF_CSRF_TIME_LIMIT'] = 86400
db.init_app(app)
csrf = CSRFProtect(app)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day","50 per hour"], storage_uri="memory://")

# ======================== AUTO DB SETUP ========================
with app.app_context():
    db.create_all()
    for table, cols in [
        ('users', {'password_hash':'ALTER TABLE users ADD COLUMN password_hash VARCHAR(256) NOT NULL DEFAULT \'\'',
                   'created_at':'ALTER TABLE users ADD COLUMN created_at DATETIME'}),
        ('api_keys', {'label':'ALTER TABLE api_keys ADD COLUMN label VARCHAR(100) NOT NULL DEFAULT \'\'',
                      'is_active':'ALTER TABLE api_keys ADD COLUMN is_active BOOLEAN NOT NULL DEFAULT 1',
                      'expires_at':'ALTER TABLE api_keys ADD COLUMN expires_at DATETIME',
                      'last_used_at':'ALTER TABLE api_keys ADD COLUMN last_used_at DATETIME',
                      'request_count':'ALTER TABLE api_keys ADD COLUMN request_count INTEGER NOT NULL DEFAULT 0'}),
        ('api_logs', {'endpoint':'ALTER TABLE api_logs ADD COLUMN endpoint VARCHAR(256) NOT NULL DEFAULT \'\'',
                      'ip_address':'ALTER TABLE api_logs ADD COLUMN ip_address VARCHAR(45) NOT NULL DEFAULT \'\'',
                      'method':'ALTER TABLE api_logs ADD COLUMN method VARCHAR(10) NOT NULL DEFAULT \'GET\'',
                      'response_code':'ALTER TABLE api_logs ADD COLUMN response_code INTEGER NOT NULL DEFAULT 200'})
    ]:
        existing = [c['name'] for c in inspect(db.engine).get_columns(table)]
        for col, sql in cols.items():
            if col not in existing:
                try:
                    with db.engine.connect() as conn:
                        conn.execute(text(sql))
                        conn.commit()
                except: pass
    if not User.query.filter_by(username='admin').first():
        u = User(username='admin'); u.set_password('admin123')
        db.session.add(u); db.session.commit()
        print('[✓] Admin: admin / admin123')

# ======================== HELPERS ========================
def login_required(f):
    @wraps(f)
    def d(*a,**k):
        if 'user_id' not in session:
            flash('Please log in.','warning')
            return redirect(url_for('login'))
        return f(*a,**k)
    return d

def current_user():
    if 'user_id' not in session: return None
    return User.query.get(session['user_id'])

def gen_key():
    while True:
        k = 'axp_'+secrets.token_hex(32)
        if not ApiKey.query.filter_by(key=k).first(): return k

# ======================== TEMPLATES ========================
LOGIN_HTML = '''<!DOCTYPE html><html lang="en"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Login — AXP API MANAGER</title>
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{font-family:'Segoe UI',system-ui,sans-serif;background:#0B1120;color:#E2E8F0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.login-card{background:rgba(255,255,255,0.03);backdrop-filter:blur(24px);border:1px solid rgba(255,255,255,0.08);border-radius:20px;padding:48px 40px;width:100%;max-width:420px;box-shadow:0 24px 64px rgba(0,0,0,0.5)}
.logo{font-size:28px;font-weight:800;background:linear-gradient(135deg,#2563EB,#60A5FA);-webkit-background-clip:text;-webkit-text-fill-color:transparent;text-align:center;margin-bottom:4px}
.subtitle{text-align:center;color:#94A3B8;font-size:14px;margin-bottom:32px}
.form-group{margin-bottom:20px}
.form-group label{display:block;font-size:13px;color:#94A3B8;margin-bottom:6px;font-weight:500}
.form-group input{width:100%;padding:14px 16px;background:rgba(255,255,255,0.04);border:1px solid rgba(255,255,255,0.08);border-radius:12px;color:#E2E8F0;font-size:15px;outline:none;transition:all .2s}
.form-group input:focus{border-color:#2563EB;box-shadow:0 0 0 3px rgba(37,99,235,0.15)}
.btn{display:inline-flex;align-items:center;gap:8px;padding:14px 20px;border:none;border-radius:10px;font-size:16px;font-weight:600;cursor:pointer;justify-content:center;width:100%;background:linear-gradient(135deg,#2563EB,#3B82F6);color:#fff;transition:all .2s;margin-top:8px}
.btn:hover{transform:translateY(-1px);box-shadow:0 4px 20px rgba(37,99,235,0.4)}
.flash-msg{padding:12px 20px;border-radius:10px;margin-bottom:12px;font-size:14px;font-weight:500;border-left:4px solid}
.flash-msg.success{background:rgba(34,197,94,0.15);border-left-color:#22C55E;color:#22C55E}
.flash-msg.danger,.flash-msg.error{background:rgba(239,68,68,0.15);border-left-color:#EF4444;color:#EF4444}
.flash-msg.warning{background:rgba(245,158,11,0.15);border-left-color:#F59E0B;color:#F59E0B}
.flash-msg.info{background:rgba(37,99,235,0.15);border-left-color:#2563EB;color:#2563EB}
.footer{text-align:center;margin-top:16px;font-size:12px;color:#94A3B8}
</style></head><body>
<div class="login-card">
<div class="logo">AXPBLAZE</div>
<div class="subtitle">AXP API MANAGER — Secure Login</div>
{% with m=get_flashed_messages(with_categories=true) %}{% if m %}{% for c,msg in m %}<div class="flash-msg {{ c }}">{{ msg }}</div>{% endfor %}{% endif %}{% endwith %}
<form method="POST"><input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
<div class="form-group"><label><i class="fas fa-user"></i> Username</label><input type="text" name="username" placeholder="Enter username" required autofocus></div>
<div class="form-group"><label><i class="fas fa-lock"></i> Password</label><input type="password" name="password" placeholder="Enter password" required></div>
<button type="submit" class="btn"><i class="fas fa-sign-in-alt"></i> Sign In</button></form>
<div class="footer">Made with ❤️ by AXPBLAZE</div></div></body></html>'''

DASHBOARD_HTML = '''<!DOCTYPE html><html lang="en"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Dashboard — AXP API MANAGER</title>
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#0B1120;--card:rgba(255,255,255,0.04);--primary:#2563EB;--secondary:#3B82F6;--accent:#60A5FA;--text:#E2E8F0;--muted:#94A3B8;--border:rgba(255,255,255,0.08);--danger:#EF4444;--success:#22C55E;--warning:#F59E0B;--r:16px}
body{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);min-height:100vh;overflow-x:hidden}
::-webkit-scrollbar{width:6px}
::-webkit-scrollbar-track{background:transparent}
::-webkit-scrollbar-thumb{background:var(--primary);border-radius:3px}
.app{display:flex;min-height:100vh}
.sidebar{width:250px;background:rgba(255,255,255,0.03);backdrop-filter:blur(20px);border-right:1px solid var(--border);padding:24px 16px;position:fixed;top:0;left:0;height:100vh;z-index:100;transition:transform .3s;overflow-y:auto}
.logo{font-size:22px;font-weight:800;background:linear-gradient(135deg,var(--primary),var(--accent));-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:32px;display:flex;align-items:center;gap:10px}
.logo small{font-size:11px;background:var(--primary);color:#fff;padding:2px 8px;border-radius:6px;-webkit-text-fill-color:#fff}
.nav{display:flex;align-items:center;gap:12px;padding:12px 16px;border-radius:12px;color:var(--muted);text-decoration:none;margin-bottom:4px;transition:all .2s;font-size:14px;font-weight:500;cursor:pointer}
.nav:hover,.nav.active{background:rgba(37,99,235,0.15);color:var(--text)}
.nav.active{background:rgba(37,99,235,0.2);color:var(--primary)}
.nav i{width:20px;text-align:center}
.main{flex:1;margin-left:250px}
.topbar{background:rgba(255,255,255,0.03);backdrop-filter:blur(20px);border-bottom:1px solid var(--border);padding:16px 28px;display:flex;align-items:center;justify-content:space-between;position:sticky;top:0;z-index:50}
.topbar h1{font-size:20px;font-weight:600}
.badge{background:rgba(37,99,235,0.2);color:var(--primary);padding:6px 14px;border-radius:20px;font-size:13px;font-weight:600}
.btn-logout{background:rgba(239,68,68,0.15);color:var(--danger);border:none;padding:8px 16px;border-radius:10px;cursor:pointer;font-size:13px;font-weight:600}
.content{padding:24px 28px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:18px;margin-bottom:24px}
.card{background:var(--card);backdrop-filter:blur(20px);border:1px solid var(--border);border-radius:var(--r);padding:22px;box-shadow:0 8px 32px rgba(0,0,0,0.3)}
.card:hover{background:rgba(255,255,255,0.07);transform:translateY(-2px);transition:all .3s}
.card .icon{width:46px;height:46px;border-radius:12px;display:flex;align-items:center;justify-content:center;font-size:20px;margin-bottom:10px}
.card .val{font-size:30px;font-weight:700;margin-bottom:2px}
.card .lbl{color:var(--muted);font-size:13px}
.blue{background:rgba(37,99,235,0.2);color:var(--primary)}
.green{background:rgba(34,197,94,0.2);color:var(--success)}
.orange{background:rgba(245,158,11,0.2);color:var(--warning)}
.red{background:rgba(239,68,68,0.2);color:var(--danger)}
.chart-box{background:var(--card);backdrop-filter:blur(20px);border:1px solid var(--border);border-radius:var(--r);padding:22px;margin-bottom:24px}
.chart-box h3{font-size:15px;font-weight:600;margin-bottom:14px;color:var(--muted)}
.chart{height:180px;display:flex;align-items:flex-end;gap:10px;padding-top:12px}
.bar{flex:1;background:linear-gradient(180deg,var(--primary),var(--accent));border-radius:6px 6px 0 0;min-height:6px;opacity:0.8;transition:height .6s}
.bar:hover{opacity:1}
.bar-lbl{text-align:center;font-size:10px;color:var(--muted);margin-top:4px}
.bar-val{text-align:center;font-size:9px;color:var(--muted);margin-bottom:2px}
.abar{display:flex;gap:12px;flex-wrap:wrap;align-items:center;justify-content:space-between;margin-bottom:18px}
.abar .l{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.sbox{display:flex;align-items:center;background:rgba(255,255,255,0.04);border:1px solid var(--border);border-radius:10px;padding:0 12px}
.sbox:focus-within{border-color:var(--primary);box-shadow:0 0 0 3px rgba(37,99,235,0.15)}
.sbox input{background:transparent;border:none;padding:9px 6px;color:var(--text);font-size:14px;outline:none;width:180px}
.sbox input::placeholder{color:var(--muted)}
.sbox i{color:var(--muted)}
.sel{background:rgba(255,255,255,0.04);border:1px solid var(--border);color:var(--text);padding:9px 12px;border-radius:10px;font-size:13px;outline:none;cursor:pointer}
.sel option{background:#0B1120;color:var(--text)}
.btn{display:inline-flex;align-items:center;gap:6px;padding:9px 18px;border:none;border-radius:10px;font-size:13px;font-weight:600;cursor:pointer;transition:all .2s;text-decoration:none}
.btn-p{background:linear-gradient(135deg,var(--primary),var(--secondary));color:#fff}
.btn-p:hover{transform:translateY(-1px);box-shadow:0 4px 20px rgba(37,99,235,0.4)}
.btn-s{background:rgba(34,197,94,0.2);color:var(--success)}
.btn-d{background:rgba(239,68,68,0.2);color:var(--danger)}
.btn-w{background:rgba(245,158,11,0.2);color:var(--warning)}
.btn-g{background:transparent;color:var(--muted);border:1px solid var(--border)}
.btn-g:hover{background:rgba(255,255,255,0.05);color:var(--text)}
.btn-sm{padding:5px 10px;font-size:11px}
.tc{overflow-x:auto;background:var(--card);backdrop-filter:blur(20px);border:1px solid var(--border);border-radius:var(--r)}
table{width:100%;border-collapse:collapse}
thead{background:rgba(37,99,235,0.08)}
th{padding:12px 14px;text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);font-weight:600;border-bottom:1px solid var(--border)}
td{padding:12px 14px;font-size:13px;border-bottom:1px solid rgba(255,255,255,0.04)}
tr:hover td{background:rgba(255,255,255,0.02)}
.kd{font-family:'SF Mono','Consolas',monospace;font-size:12px;color:var(--accent);max-width:200px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;cursor:pointer}
.ka{display:flex;gap:4px;flex-wrap:wrap}
.sb{display:inline-block;padding:3px 8px;border-radius:20px;font-size:10px;font-weight:600}
.sb-active{background:rgba(34,197,94,0.2);color:var(--success)}
.sb-deactivated{background:rgba(239,68,68,0.2);color:var(--danger)}
.sb-expired{background:rgba(245,158,11,0.2);color:var(--warning)}
.eg{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.ebtn{background:rgba(255,255,255,0.04);border:1px solid var(--border);color:var(--text);padding:5px 10px;border-radius:7px;font-size:11px;cursor:pointer;transition:all .2s}
.ebtn.active,.ebtn:hover{border-color:var(--primary);background:rgba(37,99,235,0.15);color:var(--primary)}
.edate{background:rgba(255,255,255,0.04);border:1px solid var(--border);color:var(--text);padding:5px 8px;border-radius:7px;font-size:11px;outline:none}
.copy-btn{background:transparent;border:none;color:var(--primary);cursor:pointer;padding:3px 5px;border-radius:5px}
.copy-btn:hover{background:rgba(37,99,235,0.15)}
.hk{filter:blur(5px);cursor:pointer;transition:filter .2s}
.hk:hover{filter:blur(3px)}
.modal{display:none;position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,0.7);backdrop-filter:blur(4px);z-index:1000;align-items:center;justify-content:center}
.modal.show{display:flex}
.mc{background:#151D32;border:1px solid var(--border);border-radius:var(--r);padding:28px;width:90%;max-width:460px;box-shadow:0 24px 64px rgba(0,0,0,0.6);position:relative;animation:su .3s}
.mc h2{font-size:18px;margin-bottom:6px}
.mc p{color:var(--muted);font-size:13px;margin-bottom:18px}
.mc .fg{margin-bottom:14px}
.mc .fg label{display:block;font-size:12px;color:var(--muted);margin-bottom:5px;font-weight:500}
.mc .fg input,.mc .fg select{width:100%;padding:11px 12px;background:rgba(255,255,255,0.04);border:1px solid var(--border);border-radius:9px;color:var(--text);font-size:13px;outline:none}
.mc .fg input:focus{border-color:var(--primary);box-shadow:0 0 0 3px rgba(37,99,235,0.15)}
.ma{display:flex;gap:10px;justify-content:flex-end;margin-top:18px}
.mc-close{position:absolute;top:14px;right:14px;background:transparent;border:none;color:var(--muted);font-size:18px;cursor:pointer}
.toasts{position:fixed;top:24px;right:24px;z-index:9999;display:flex;flex-direction:column;gap:8px}
.toast{background:#151D32;border:1px solid var(--border);border-radius:10px;padding:12px 18px;min-width:280px;box-shadow:0 8px 32px rgba(0,0,0,0.5);display:flex;align-items:center;gap:10px;font-size:13px;border-left:4px solid;animation:si .3s}
.toast.s{border-left-color:var(--success);color:var(--success)}
.toast.e{border-left-color:var(--danger);color:var(--danger)}
.toast.w{border-left-color:var(--warning);color:var(--warning)}
.toast.i{border-left-color:var(--primary);color:var(--primary)}
.fmsg{position:fixed;top:80px;right:24px;z-index:999}
.fm{padding:10px 18px;border-radius:9px;margin-bottom:8px;font-size:13px;font-weight:500;border-left:4px solid;box-shadow:0 4px 20px rgba(0,0,0,0.3)}
.fm.s{background:rgba(34,197,94,0.15);border-left-color:var(--success);color:var(--success)}
.fm.d{background:rgba(239,68,68,0.15);border-left-color:var(--danger);color:var(--danger)}
.fm.w{background:rgba(245,158,11,0.15);border-left-color:var(--warning);color:var(--warning)}
.fm.i{background:rgba(37,99,235,0.15);border-left-color:var(--primary);color:var(--primary)}
footer{text-align:center;padding:20px;color:var(--muted);font-size:12px;border-top:1px solid var(--border);margin-top:28px}
@keyframes su{from{opacity:0;transform:translateY(20px)}to{opacity:1;transform:translateY(0)}}
@keyframes si{from{opacity:0;transform:translateX(20px)}to{opacity:1;transform:translateX(0)}}
@media(max-width:768px){
  .sidebar{transform:translateX(-100%)}
  .sidebar.open{transform:translateX(0)}
  .main{margin-left:0}
  .content{padding:14px}
  .topbar{padding:10px 14px}
  .grid{grid-template-columns:1fr 1fr}
  .abar{flex-direction:column;align-items:stretch}
  .sbox input{width:100%}
  .mob{display:flex!important;background:transparent;border:none;color:var(--text);font-size:18px;cursor:pointer;padding:4px}
}
@media(max-width:480px){.grid{grid-template-columns:1fr}}
.mob{display:none}
</style></head><body>
<div class="app">
<div class="sidebar"><div class="logo"><i class="fas fa-key"></i> AXPBLAZE <small>v1.0</small></div>
<div class="nav active"><i class="fas fa-chart-pie"></i> Dashboard</div>
<div class="nav" onclick="window.location.href='/logs'"><i class="fas fa-history"></i> Usage Logs</div>
<div class="nav" onclick="window.location.href='/export/csv'"><i class="fas fa-file-csv"></i> Export CSV</div>
<div class="nav" onclick="window.location.href='/export/json'"><i class="fas fa-file-code"></i> Export JSON</div>
<div style="flex:1"></div>
<div class="nav" style="color:var(--danger)" onclick="window.location.href='/logout'"><i class="fas fa-sign-out-alt"></i> Logout</div></div>
<div class="main">
<div class="topbar"><div style="display:flex;align-items:center;gap:10px">
<button class="mob" onclick="document.querySelector('.sidebar').classList.toggle('open')"><i class="fas fa-bars"></i></button>
<h1><i class="fas fa-chart-pie" style="color:#2563EB"></i> Welcome to AXP API Manager</h1></div>
<div style="display:flex;align-items:center;gap:12px">
<span class="badge"><i class="fas fa-user"></i> {{ u.username }}</span>
<a href="/logout" class="btn-logout"><i class="fas fa-sign-out-alt"></i> Logout</a></div></div>
{% with m=get_flashed_messages(with_categories=true) %}{% if m %}<div class="fmsg">{% for c,msg in m %}<div class="fm {{ c }}">{{ msg }}</div>{% endfor %}</div>{% endif %}{% endwith %}
<div class="content">
<input type="hidden" name="csrf_token" value="{{ csrf }}">
<div class="grid">
<div class="card"><div class="icon blue"><i class="fas fa-key"></i></div><div class="val">{{ tk }}</div><div class="lbl">Total API Keys</div></div>
<div class="card"><div class="icon green"><i class="fas fa-check-circle"></i></div><div class="val">{{ ak }}</div><div class="lbl">Active Keys</div></div>
<div class="card"><div class="icon orange"><i class="fas fa-clock"></i></div><div class="val">{{ ek }}</div><div class="lbl">Expired Keys</div></div>
<div class="card"><div class="icon red"><i class="fas fa-exchange-alt"></i></div><div class="val">{{ tr }}</div><div class="lbl">Total Requests</div></div>
</div>
<div class="chart-box"><h3><i class="fas fa-chart-bar" style="color:#2563EB"></i> API Requests (Last 7 Days)</h3>
<div class="chart">{% set md = cd|max or 1 %}{% for i in range(cl|length) %}<div style="flex:1;display:flex;flex-direction:column;align-items:center"><div class="bar-val">{{ cd[i] }}</div><div class="bar" style="height:{{ (cd[i]/md)*150+6 }}px"></div><div class="bar-lbl">{{ cl[i] }}</div></div>{% endfor %}</div></div>
<div class="abar"><div class="l"><div class="sbox"><i class="fas fa-search"></i><input type="text" id="s" placeholder="Search keys or labels..." autocomplete="off"></div>
<select class="sel" id="f"><option value="">All Status</option><option value="active">Active</option><option value="inactive">Deactivated</option><option value="expired">Expired</option></select></div>
<button class="btn btn-p" onclick="om('gm')"><i class="fas fa-plus"></i> Generate Key</button></div>
<div class="tc"><table><thead><tr><th>API Key</th><th>Label</th><th>Status</th><th>Created</th><th>Expires</th><th>Req</th><th>Last Used</th><th>Actions</th></tr></thead>
<tbody id="tb">{% for k in keys %}<tr>
<td><span id="k{{ k.id }}" class="kd hk" onclick="tk('k{{ k.id }}')">{{ k.key }}</span><button class="copy-btn" onclick="cp('{{ k.key }}')"><i class="fas fa-copy"></i></button></td>
<td>{{ k.label or '-' }}</td><td><span class="sb sb-{{ k.status.lower() }}">{{ k.status }}</span></td>
<td>{{ k.created_at.strftime('%Y-%m-%d') if k.created_at else '-' }}</td>
<td>{{ k.expires_at.strftime('%Y-%m-%d') if k.expires_at else 'Lifetime' }}</td>
<td>{{ k.request_count }}</td>
<td>{{ k.last_used_at.strftime('%Y-%m-%d') if k.last_used_at else 'Never' }}</td>
<td class="ka">
<button class="btn btn-sm btn-g" onclick="window.location.href='/logs?key_id={{ k.id }}'"><i class="fas fa-list"></i></button>
<button class="btn btn-sm btn-w" onclick="oem({{ k.id }})"><i class="fas fa-pen"></i></button>
<button class="btn btn-sm btn-p" onclick="rk({{ k.id }})"><i class="fas fa-sync"></i></button>
{% if k.is_active %}<button class="btn btn-sm btn-d" onclick="ta({{ k.id }},0)"><i class="fas fa-ban"></i></button>
{% else %}<button class="btn btn-sm btn-s" onclick="ta({{ k.id }},1)"><i class="fas fa-check"></i></button>{% endif %}
<button class="btn btn-sm btn-d" onclick="dk({{ k.id }})"><i class="fas fa-trash"></i></button>
</td></tr>{% else %}<tr><td colspan="8" style="text-align:center;padding:36px;color:#94A3B8"><i class="fas fa-key" style="font-size:28px;display:block;margin-bottom:10px;opacity:.4"></i>No API keys yet. Click "Generate Key" to create one.</td></tr>{% endfor %}</tbody></table></div>
{% if rl %}<div class="chart-box" style="margin-top:20px"><h3><i class="fas fa-history" style="color:#2563EB"></i> Recent Activity</h3>
<div style="overflow-x:auto"><table><thead><tr><th>Key ID</th><th>Endpoint</th><th>Method</th><th>IP</th><th>Code</th><th>Time</th></tr></thead><tbody>
{% for l in rl %}<tr><td>{{ l.api_key_id }}</td><td style="max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{{ l.endpoint }}</td>
<td><span class="sb sb-active">{{ l.method }}</span></td><td>{{ l.ip_address }}</td><td>{{ l.response_code }}</td>
<td>{{ l.timestamp.strftime('%Y-%m-%d %H:%M') if l.timestamp else '-' }}</td></tr>{% endfor %}
</tbody></table></div></div>{% endif %}
<footer>Made with ❤️ by AXPBLAZE &mdash; AXP API MANAGER v1.0</footer></div></div></div>
<!-- Generate Modal -->
<div class="modal" id="gm"><div class="mc"><button class="mc-close" onclick="cm('gm')">&times;</button>
<h2><i class="fas fa-plus-circle" style="color:#2563EB"></i> Generate API Key</h2><p>Create a new API key with optional label and expiry.</p>
<div class="fg"><label>Label (optional)</label><input type="text" id="gl" placeholder="e.g. Production Key" maxlength="100"></div>
<div class="fg"><label>Expiry</label><input type="hidden" name="eo" value="30">
<div class="eg"><button type="button" class="ebtn" data-v="1">1 Day</button><button type="button" class="ebtn" data-v="7">7 Days</button>
<button type="button" class="ebtn active" data-v="30">30 Days</button><button type="button" class="ebtn" data-v="90">90 Days</button>
<button type="button" class="ebtn" data-v="lifetime">Lifetime</button><button type="button" class="ebtn" data-v="custom">Custom</button>
<input type="date" class="edate" style="display:none"></div></div>
<div class="ma"><button class="btn btn-g" onclick="cm('gm')">Cancel</button>
<button class="btn btn-p" onclick="gk()"><i class="fas fa-wand-magic-sparkles"></i> Generate</button></div></div></div>
<!-- Edit Modal -->
<div class="modal" id="em"><div class="mc"><button class="mc-close" onclick="cm('em')">&times;</button>
<h2><i class="fas fa-pen" style="color:#F59E0B"></i> Rename Key</h2><p>Update the label for this API key.</p>
<input type="hidden" id="ei"><div class="fg"><label>Label</label><input type="text" id="el" placeholder="Enter new label" maxlength="100"></div>
<div class="ma"><button class="btn btn-g" onclick="cm('em')">Cancel</button>
<button class="btn btn-p" onclick="se()"><i class="fas fa-save"></i> Save</button></div></div></div>
<div class="toasts"></div>
<script>
function st(m,t){t=t||'i';var ic={s:'fa-check-circle',e:'fa-times-circle',w:'fa-exclamation-triangle',i:'fa-info-circle'};
var c=document.querySelector('.toasts')||function(){var x=document.createElement('div');x.className='toasts';document.body.appendChild(x);return x}();
var x=document.createElement('div');x.className='toast '+t;x.innerHTML='<i class="fas '+ic[t]+'"></i><span>'+m+'</span>';c.appendChild(x);
setTimeout(function(){x.style.opacity='0';x.style.transform='translateX(20px)';x.style.transition='all .3s';setTimeout(function(){x.remove()},300)},3000)}
function om(id){document.getElementById(id).classList.add('show')}
function cm(id){document.getElementById(id).classList.remove('show')}
document.querySelectorAll('.modal').forEach(function(m){m.addEventListener('click',function(e){if(e.target===this)this.classList.remove('show')})})
function cp(k){if(navigator.clipboard){navigator.clipboard.writeText(k).then(function(){st('API Key copied!','s')}).catch(function(){fc(k)})}else{fc(k)}}
function fc(t){var x=document.createElement('textarea');x.value=t;x.style.position='fixed';x.style.opacity='0';document.body.appendChild(x);x.select();document.execCommand('copy');document.body.removeChild(x);st('API Key copied!','s')}
function tk(id){document.getElementById(id).classList.toggle('hk')}
document.querySelectorAll('.ebtn').forEach(function(b){b.addEventListener('click',function(){
var g=this.closest('.eg');g.querySelectorAll('.ebtn').forEach(function(x){x.classList.remove('active')});
this.classList.add('active');var v=this.getAttribute('data-v');var di=g.querySelector('.edate');
if(di){if(v==='custom'){di.style.display='inline-block';di.focus()}else{di.style.display='none';di.value=''}}
var h=this.closest('.mc').querySelector('input[name="eo"]');if(h)h.value=v})})
var si=document.getElementById('s');var fi=document.getElementById('f');
if(si)si.addEventListener('input',fk);if(fi)fi.addEventListener('change',fk);
function fk(){var s=si?si.value:'';var f=fi?fi.value:'';fetch('/api/keys?'+new URLSearchParams({search:s,status:f})).then(function(r){return r.json()}).then(function(d){rk2(d.keys)}).catch(function(e){console.error(e)})}
function rk2(keys){var tb=document.getElementById('tb');if(!tb)return;
if(!keys||keys.length===0){tb.innerHTML='<tr><td colspan="8" style="text-align:center;padding:36px;color:#94A3B8">No API keys found.</td></tr>';return}
var h='';keys.forEach(function(k){var cr=k.created_at?new Date(k.created_at).toLocaleDateString():'-';
var ex=k.expires_at?new Date(k.expires_at).toLocaleDateString():'Lifetime';
var lu=k.last_used_at?new Date(k.last_used_at).toLocaleDateString():'Never';
var sc='sb-'+k.status.toLowerCase();h+='<tr><td><span id="k'+k.id+'" class="kd hk" onclick="tk(\'k'+k.id+'\')">'+eh(k.key)+'</span><button class="copy-btn" onclick="cp(\''+eh(k.key)+'\')"><i class="fas fa-copy"></i></button></td><td>'+eh(k.label||'-')+'</td><td><span class="sb '+sc+'">'+k.status+'</span></td><td>'+cr+'</td><td>'+ex+'</td><td>'+k.request_count+'</td><td>'+lu+'</td><td class="ka"><button class="btn btn-sm btn-g" onclick="window.location.href=\'/logs?key_id='+k.id+'\'"><i class="fas fa-list"></i></button><button class="btn btn-sm btn-w" onclick="oem('+k.id+')"><i class="fas fa-pen"></i></button><button class="btn btn-sm btn-p" onclick="rk('+k.id+')"><i class="fas fa-sync"></i></button>'+(k.is_active?'<button class="btn btn-sm btn-d" onclick="ta('+k.id+',0)"><i class="fas fa-ban"></i></button>':'<button class="btn btn-sm btn-s" onclick="ta('+k.id+',1)"><i class="fas fa-check"></i></button>')+'<button class="btn btn-sm btn-d" onclick="dk('+k.id+')"><i class="fas fa-trash"></i></button></td></tr>'});tb.innerHTML=h}
function eh(t){var d=document.createElement('div');d.textContent=t;return d.innerHTML}
function gk(){var lb=document.getElementById('gl')?document.getElementById('gl').value:'';var eo=document.querySelector('[name="eo"]')?document.querySelector('[name="eo"]').value:'30';var cd=document.querySelector('.edate')?document.querySelector('.edate').value:'';var cs=document.querySelector('[name="csrf_token"]')?document.querySelector('[name="csrf_token"]').value:'';
fetch('/api/keys/generate',{method:'POST',headers:{'Content-Type':'application/json','X-CSRFToken':cs},body:JSON.stringify({label:lb,expiry_option:eo,custom_date:cd})}).then(function(r){return r.json()}).then(function(d){if(d.success){st('Key generated!','s');if(document.getElementById('gl'))document.getElementById('gl').value='';cm('gm');fk()}else{st(d.error||'Failed','e')}}).catch(function(e){st('Network error','e')})}
function oem(id){fetch('/api/keys/'+id).then(function(r){return r.json()}).then(function(d){if(d.key){document.getElementById('ei').value=d.key.id;document.getElementById('el').value=d.key.label||'';om('em')}else{st('Key not found','e')}})}
function se(){var id=document.getElementById('ei').value;var lb=document.getElementById('el').value;var cs=document.querySelector('[name="csrf_token"]')?document.querySelector('[name="csrf_token"]').value:'';
fetch('/api/keys/'+id+'/rename',{method:'POST',headers:{'Content-Type':'application/json','X-CSRFToken':cs},body:JSON.stringify({label:lb})}).then(function(r){return r.json()}).then(function(d){if(d.success){st('Key renamed!','s');cm('em');fk()}else{st(d.error||'Failed','e')}}).catch(function(e){st('Error','e')})}
function rk(id){if(!confirm('Regenerate this key? Old key will stop working.'))return;var cs=document.querySelector('[name="csrf_token"]')?document.querySelector('[name="csrf_token"]').value:'';
fetch('/api/keys/'+id+'/regenerate',{method:'POST',headers:{'Content-Type':'application/json','X-CSRFToken':cs}}).then(function(r){return r.json()}).then(function(d){if(d.success){st('Key regenerated!','s');fk()}else{st(d.error||'Failed','e')}}).catch(function(e){st('Error','e')})}
function ta(id,a){var cs=document.querySelector('[name="csrf_token"]')?document.querySelector('[name="csrf_token"]').value:'';
fetch('/api/keys/'+id+'/toggle',{method:'POST',headers:{'Content-Type':'application/json','X-CSRFToken':cs},body:JSON.stringify({is_active:a})}).then(function(r){return r.json()}).then(function(d){if(d.success){st(a?'Key activated!':'Key deactivated!','s');fk()}else{st(d.error||'Failed','e')}}).catch(function(e){st('Error','e')})}
function dk(id){if(!confirm('Delete this key permanently? All logs will be deleted.'))return;var cs=document.querySelector('[name="csrf_token"]')?document.querySelector('[name="csrf_token"]').value:'';
fetch('/api/keys/'+id+'/delete',{method:'POST',headers:{'Content-Type':'application/json','X-CSRFToken':cs}}).then(function(r){return r.json()}).then(function(d){if(d.success){st('Key deleted.','s');fk()}else{st(d.error||'Failed','e')}}).catch(function(e){st('Error','e')})}
</script></body></html>'''

LOGS_HTML = '''<!DOCTYPE html><html lang="en"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Usage Logs — AXP API MANAGER</title>
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
<style>
*{margin:0;padding:0;box-sizing:border-box}
:root{--bg:#0B1120;--card:rgba(255,255,255,0.04);--primary:#2563EB;--text:#E2E8F0;--muted:#94A3B8;--border:rgba(255,255,255,0.08);--r:16px}
body{font-family:'Segoe UI',system-ui,sans-serif;background:var(--bg);color:var(--text);min-height:100vh}
::-webkit-scrollbar{width:6px}
::-webkit-scrollbar-thumb{background:var(--primary);border-radius:3px}
.app{display:flex;min-height:100vh}
.sidebar{width:250px;background:rgba(255,255,255,0.03);backdrop-filter:blur(20px);border-right:1px solid var(--border);padding:24px 16px;position:fixed;top:0;left:0;height:100vh;z-index:100;transition:transform .3s;overflow-y:auto}
.logo{font-size:22px;font-weight:800;background:linear-gradient(135deg,#2563EB,#60A5FA);-webkit-background-clip:text;-webkit-text-fill-color:transparent;margin-bottom:32px;display:flex;align-items:center;gap:10px}
.logo small{font-size:11px;background:#2563EB;color:#fff;padding:2px 8px;border-radius:6px;-webkit-text-fill-color:#fff}
.nav{display:flex;align-items:center;gap:12px;padding:12px 16px;border-radius:12px;color:#94A3B8;text-decoration:none;margin-bottom:4px;transition:all .2s;font-size:14px;font-weight:500;cursor:pointer}
.nav:hover,.nav.active{background:rgba(37,99,235,0.15);color:#E2E8F0}
.nav.active{background:rgba(37,99,235,0.2);color:#2563EB}
.nav i{width:20px;text-align:center}
.main{flex:1;margin-left:250px}
.topbar{background:rgba(255,255,255,0.03);backdrop-filter:blur(20px);border-bottom:1px solid var(--border);padding:16px 28px;display:flex;align-items:center;justify-content:space-between;position:sticky;top:0;z-index:50}
.topbar h1{font-size:20px;font-weight:600}
.badge{background:rgba(37,99,235,0.2);color:#2563EB;padding:6px 14px;border-radius:20px;font-size:13px;font-weight:600}
.btn-logout{background:rgba(239,68,68,0.15);color:#EF4444;border:none;padding:8px 16px;border-radius:10px;cursor:pointer;font-size:13px;font-weight:600}
.content{padding:24px 28px}
.lh{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;margin-bottom:18px}
.lh h2{font-size:17px;font-weight:600}
.btn{display:inline-flex;align-items:center;gap:6px;padding:6px 12px;border:none;border-radius:8px;font-size:12px;font-weight:500;cursor:pointer;text-decoration:none;color:#94A3B8;background:rgba(255,255,255,0.03);border:1px solid var(--border);transition:all .2s}
.btn:hover{background:rgba(37,99,235,0.15);color:#2563EB;border-color:#2563EB}
.btn.active{background:rgba(37,99,235,0.2);color:#2563EB;border-color:#2563EB}
.tc{overflow-x:auto;background:var(--card);backdrop-filter:blur(20px);border:1px solid var(--border);border-radius:var(--r)}
table{width:100%;border-collapse:collapse}
thead{background:rgba(37,99,235,0.08)}
th{padding:12px 14px;text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.5px;color:var(--muted);font-weight:600;border-bottom:1px solid var(--border)}
td{padding:12px 14px;font-size:13px;border-bottom:1px solid rgba(255,255,255,0.04)}
tr:hover td{background:rgba(255,255,255,0.02)}
.sb{display:inline-block;padding:3px 8px;border-radius:20px;font-size:10px;font-weight:600;background:rgba(34,197,94,0.2);color:#22C55E}
.pag{display:flex;gap:8px;align-items:center;justify-content:center;margin-top:18px}
.pag a,.pag span{padding:7px 12px;border-radius:7px;font-size:12px;text-decoration:none;color:#94A3B8;background:rgba(255,255,255,0.03);border:1px solid var(--border);transition:all .2s}
.pag a:hover{background:rgba(37,99,235,0.15);color:#2563EB;border-color:#2563EB}
.pag .cur{background:rgba(37,99,235,0.2);color:#2563EB;border-color:#2563EB}
.fmsg{position:fixed;top:80px;right:24px;z-index:999}
.fm{padding:10px 18px;border-radius:9px;margin-bottom:8px;font-size:13px;font-weight:500;border-left:4px solid;box-shadow:0 4px 20px rgba(0,0,0,0.3)}
.fm.s{background:rgba(34,197,94,0.15);border-left-color:#22C55E;color:#22C55E}
.fm.d{background:rgba(239,68,68,0.15);border-left-color:#EF4444;color:#EF4444}
footer{text-align:center;padding:20px;color:#94A3B8;font-size:12px;border-top:1px solid var(--border);margin-top:28px}
@media(max-width:768px){
  .sidebar{transform:translateX(-100%)}
  .sidebar.open{transform:translateX(0)}
  .main{margin-left:0}
  .content{padding:14px}
  .topbar{padding:10px 14px}
  .mob{display:flex!important;background:transparent;border:none;color:var(--text);font-size:18px;cursor:pointer;padding:4px}
}
.mob{display:none}
</style></head><body>
<div class="app">
<div class="sidebar"><div class="logo"><i class="fas fa-key"></i> AXPBLAZE <small>v1.0</small></div>
<div class="nav" onclick="window.location.href='/'"><i class="fas fa-chart-pie"></i> Dashboard</div>
<div class="nav active"><i class="fas fa-history"></i> Usage Logs</div>
<div class="nav" onclick="window.location.href='/export/csv'"><i class="fas fa-file-csv"></i> Export CSV</div>
<div class="nav" onclick="window.location.href='/export/json'"><i class="fas fa-file-code"></i> Export JSON</div>
<div style="flex:1"></div>
<div class="nav" style="color:#EF4444" onclick="window.location.href='/logout'"><i class="fas fa-sign-out-alt"></i> Logout</div></div>
<div class="main">
<div class="topbar"><div style="display:flex;align-items:center;gap:10px">
<button class="mob" onclick="document.querySelector('.sidebar').classList.toggle('open')"><i class="fas fa-bars"></i></button>
<h1><i class="fas fa-history" style="color:#2563EB"></i> API Usage Logs</h1></div>
<div style="display:flex;align-items:center;gap:12px"><span class="badge"><i class="fas fa-user"></i> {{ u.username }}</span>
<a href="/logout" class="btn-logout"><i class="fas fa-sign-out-alt"></i> Logout</a></div></div>
{% with m=get_flashed_messages(with_categories=true) %}{% if m %}<div class="fmsg">{% for c,msg in m %}<div class="fm {{ c }}">{{ msg }}</div>{% endfor %}</div>{% endif %}{% endwith %}
<div class="content">
<div class="lh"><h2><i class="fas fa-filter" style="color:#2563EB"></i> Filter by Key</h2>
<div><a href="/logs" class="btn {% if not sk %}active{% endif %}">All</a>{% for k in ks %}<a href="/logs?key_id={{ k.id }}" class="btn {% if sk==k.id %}active{% endif %}">{{ k.label or k.key[:18]+'...' }}</a>{% endfor %}</div></div>
<div class="tc"><table><thead><tr><th>ID</th><th>Key ID</th><th>Endpoint</th><th>Method</th><th>IP</th><th>Code</th><th>Timestamp</th></tr></thead>
<tbody>{% for l in logs %}<tr><td>{{ l.id }}</td><td>{{ l.api_key_id }}</td><td style="max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{{ l.endpoint }}</td>
<td><span class="sb">{{ l.method }}</span></td><td>{{ l.ip_address }}</td><td>{{ l.response_code }}</td>
<td>{{ l.timestamp.strftime('%Y-%m-%d %H:%M:%S') if l.timestamp else '-' }}</td></tr>{% else %}<tr>
<td colspan="7" style="text-align:center;padding:36px;color:#94A3B8"><i class="fas fa-inbox" style="font-size:28px;display:block;margin-bottom:10px;opacity:.4"></i>No usage logs yet.</td></tr>{% endfor %}</tbody></table></div>
{% if pg.pages>1 %}<div class="pag">{% if pg.has_prev %}<a href="/logs?page={{ pg.prev_num }}{% if sk %}&key_id={{ sk }}{% endif %}"><i class="fas fa-chevron-left"></i> Previous</a>{% endif %}
{% for p in pg.iter_pages(left_edge=1,right_edge=1,left_current=2,right_current=2) %}{% if p %}<a href="/logs?page={{ p }}{% if sk %}&key_id={{ sk }}{% endif %}" {% if p==pg.page %}class="cur"{% endif %}>{{ p }}</a>{% else %}<span>...</span>{% endif %}{% endfor %}
{% if pg.has_next %}<a href="/logs?page={{ pg.next_num }}{% if sk %}&key_id={{ sk }}{% endif %}">Next <i class="fas fa-chevron-right"></i></a>{% endif %}</div>{% endif %}
<footer>Made with ❤️ by AXPBLAZE &mdash; AXP API MANAGER v1.0</footer></div></div></div></body></html>'''

# ======================== ROUTES ========================
@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    if request.method == 'POST':
        u = request.form.get('username','').strip()
        p = request.form.get('password','')
        if not u or not p:
            flash('Enter username and password.','danger')
            return render_template_string(LOGIN_HTML)
        user = User.query.filter_by(username=u).first()
        if user and user.check_password(p):
            session.permanent = True
            session['user_id'] = user.id
            session['username'] = user.username
            flash(f'Welcome back, {user.username}!','success')
            return redirect(url_for('dashboard'))
        flash('Invalid credentials.','danger')
    return render_template_string(LOGIN_HTML)

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out.','info')
    return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    u = current_user()
    keys = u.api_keys.order_by(ApiKey.created_at.desc()).all()
    tk = len(keys); ak = sum(1 for k in keys if k.is_active and not k.is_expired)
    ek = sum(1 for k in keys if k.is_expired); tr = sum(k.request_count for k in keys)
    ts = datetime.now(timezone.utc).replace(hour=0,minute=0,second=0,microsecond=0)
    rl = ApiLog.query.order_by(ApiLog.timestamp.desc()).limit(10).all()
    cl = []; cd = []
    for i in range(6,-1,-1):
        d = datetime.now(timezone.utc)-timedelta(days=i)
        ds = d.replace(hour=0,minute=0,second=0,microsecond=0)
        de = ds+timedelta(days=1)
        c = ApiLog.query.filter(ApiLog.timestamp>=ds,ApiLog.timestamp<de).count()
        cl.append(d.strftime('%a')); cd.append(c)
    return render_template_string(DASHBOARD_HTML, u=u, keys=keys, tk=tk, ak=ak, ek=ek, tr=tr, rl=rl, cl=cl, cd=cd, csrf=generate_csrf())

@app.route('/logs')
@login_required
def logs():
    u = current_user()
    page = request.args.get('page',1,type=int)
    kid = request.args.get('key_id',type=int)
    q = ApiLog.query
    if kid:
        k = ApiKey.query.filter_by(id=kid,user_id=u.id).first()
        if k: q = q.filter_by(api_key_id=kid)
    pg = q.order_by(ApiLog.timestamp.desc()).paginate(page=page,per_page=20,error_out=False)
    ks = u.api_keys.order_by(ApiKey.label).all()
    return render_template_string(LOGS_HTML, u=u, logs=pg.items, pg=pg, ks=ks, sk=kid)

@app.route('/api/keys')
@login_required
def list_keys():
    u = current_user(); q = u.api_keys
    s = request.args.get('search','').strip(); st = request.args.get('status','').strip()
    if s: q = q.filter(ApiKey.label.ilike(f'%{s}%')|ApiKey.key.ilike(f'%{s}%'))
    if st=='active': q = q.filter(ApiKey.is_active==True)
    elif st=='inactive': q = q.filter(ApiKey.is_active==False)
    elif st=='expired':
        n = datetime.now(timezone.utc)
        q = q.filter(ApiKey.expires_at!=None,ApiKey.expires_at<n)
    return jsonify({'keys':[k.to_dict() for k in q.order_by(ApiKey.created_at.desc()).all()]})

@app.route('/api/keys/<int:kid>')
@login_required
def get_key(kid):
    k = ApiKey.query.filter_by(id=kid,user_id=current_user().id).first()
    if not k: return jsonify({'error':'Not found'}),404
    return jsonify({'key':k.to_dict()})

@app.route('/api/keys/generate', methods=['POST'])
@login_required
@limiter.limit("30 per minute")
def generate_key():
    u = current_user(); d = request.get_json(silent=True) or {}
    lb = d.get('label','').strip()[:100]; eo = d.get('expiry_option','30'); cd = d.get('custom_date','')
    n = datetime.now(timezone.utc); ex = None
    if eo=='1': ex = n+timedelta(days=1)
    elif eo=='7': ex = n+timedelta(days=7)
    elif eo=='30': ex = n+timedelta(days=30)
    elif eo=='90': ex = n+timedelta(days=90)
    elif eo=='custom' and cd:
        try:
            ex = datetime.strptime(cd,'%Y-%m-%d').replace(tzinfo=timezone.utc)
        except: return jsonify({'error':'Invalid date'}),400
    k = ApiKey(key=gen_key(),label=lb,is_active=True,expires_at=ex,user_id=u.id)
    db.session.add(k); db.session.commit()
    return jsonify({'success':True,'key':k.to_dict()})

@app.route('/api/keys/<int:kid>/rename', methods=['POST'])
@login_required
def rename_key(kid):
    k = ApiKey.query.filter_by(id=kid,user_id=current_user().id).first()
    if not k: return jsonify({'error':'Not found'}),404
    k.label = (request.get_json(silent=True) or {}).get('label','').strip()[:100]
    db.session.commit()
    return jsonify({'success':True,'key':k.to_dict()})

@app.route('/api/keys/<int:kid>/regenerate', methods=['POST'])
@login_required
def regenerate_key(kid):
    k = ApiKey.query.filter_by(id=kid,user_id=current_user().id).first()
    if not k: return jsonify({'error':'Not found'}),404
    k.key = gen_key(); db.session.commit()
    return jsonify({'success':True,'key':k.to_dict()})

@app.route('/api/keys/<int:kid>/toggle', methods=['POST'])
@login_required
def toggle_key(kid):
    k = ApiKey.query.filter_by(id=kid,user_id=current_user().id).first()
    if not k: return jsonify({'error':'Not found'}),404
    k.is_active = (request.get_json(silent=True) or {}).get('is_active',not k.is_active)
    db.session.commit()
    return jsonify({'success':True,'key':k.to_dict()})

@app.route('/api/keys/<int:kid>/delete', methods=['POST'])
@login_required
def delete_key(kid):
    k = ApiKey.query.filter_by(id=kid,user_id=current_user().id).first()
    if not k: return jsonify({'error':'Not found'}),404
    db.session.delete(k); db.session.commit()
    return jsonify({'success':True})

@app.route('/api/validate', methods=['GET','POST'])
@limiter.limit("60 per minute")
def validate():
    ak = request.args.get('key','') if request.method=='GET' else (request.get_json(silent=True) or {}).get('key','')
    if not ak: return jsonify({'valid':False,'error':'No key'}),400
    k = ApiKey.query.filter_by(key=ak).first()
    if not k: return jsonify({'valid':False,'error':'Invalid key'}),401
    if not k.is_active: return jsonify({'valid':False,'error':'Deactivated'}),403
    if k.is_expired: return jsonify({'valid':False,'error':'Expired'}),403
    k.last_used_at = datetime.now(timezone.utc); k.request_count += 1
    l = ApiLog(api_key_id=k.id,endpoint=request.path,ip_address=request.remote_addr or '0.0.0.0',method=request.method,response_code=200)
    db.session.add(l); db.session.commit()
    return jsonify({'valid':True,'key_id':k.id,'label':k.label,'owner':k.owner.username if k.owner else None})

@app.route('/api/v1/resource', methods=['GET','POST','PUT','DELETE'])
@limiter.limit("30 per minute")
def resource():
    ak = request.headers.get('X-API-Key','') or request.args.get('key','')
    if not ak: return jsonify({'error':'Missing key'}),401
    k = ApiKey.query.filter_by(key=ak).first()
    if not k: return jsonify({'error':'Invalid key'}),401
    if not k.is_active: return jsonify({'error':'Deactivated'}),403
    if k.is_expired: return jsonify({'error':'Expired'}),403
    k.last_used_at = datetime.now(timezone.utc); k.request_count += 1
    l = ApiLog(api_key_id=k.id,endpoint=request.path,ip_address=request.remote_addr or '0.0.0.0',method=request.method,response_code=200)
    db.session.add(l); db.session.commit()
    return jsonify({'success':True,'message':'Resource accessed','key_id':k.id})

@app.route('/export/csv')
@login_required
def export_csv():
    u = current_user()
    si = StringIO(); cw = csv.writer(si)
    cw.writerow(['ID','API Key','Label','Status','Created','Expires','Last Used','Requests'])
    for k in u.api_keys.order_by(ApiKey.created_at.desc()).all():
        cw.writerow([k.id,k.key,k.label,k.status,
                     k.created_at.strftime('%Y-%m-%d %H:%M')if k.created_at else '',
                     k.expires_at.strftime('%Y-%m-%d %H:%M')if k.expires_at else 'Lifetime',
                     k.last_used_at.strftime('%Y-%m-%d %H:%M')if k.last_used_at else 'Never',
                     k.request_count])
    o = make_response(si.getvalue())
    o.headers['Content-Type']='text/csv'
    o.headers['Content-Disposition']='attachment; filename=axp_api_keys.csv'
    return o

@app.route('/export/json')
@login_required
def export_json():
    u = current_user()
    keys = [k.to_dict() for k in u.api_keys.order_by(ApiKey.created_at.desc()).all()]
    o = make_response(json.dumps({'keys':keys},indent=2))
    o.headers['Content-Type']='application/json'
    o.headers['Content-Disposition']='attachment; filename=axp_api_keys.json'
    return o

@app.route('/health')
def health():
    return jsonify({'status':'ok','app':'AXP API MANAGER','version':'1.0.0'})

@app.errorhandler(404)
def nf(e):
    if request.path.startswith('/api/'): return jsonify({'error':'Not found'}),404
    return redirect(url_for('dashboard'))

@app.errorhandler(429)
def rl_error(e):
    return jsonify({'error':'Rate limit exceeded'}),429

@app.errorhandler(500)
def se(e):
    return jsonify({'error':'Server error'}),500

# ======================== MAIN ========================
if __name__ == '__main__':
    port = int(os.environ.get('PORT',5000))
    print('╔══════════════════════════════════════╗')
    print('║  🔥 AXP API MANAGER v1.0            ║')
    print('║  Made with ❤️ by AXPBLAZE            ║')
    print(f'║  URL: http://localhost:{port}         ║')
    print('║  Admin: admin / admin123             ║')
    print('╚══════════════════════════════════════╝')
    app.run(host='0.0.0.0',port=port,debug=True)