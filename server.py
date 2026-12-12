import os, json, sqlite3, secrets, hashlib, hmac, re, time, math, mimetypes, threading
from collections import defaultdict, deque
from pathlib import Path
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from urllib.parse import urlsplit
from contextlib import contextmanager
ROOT=Path(__file__).resolve().parent; DB=os.getenv('QUEST_DB',str(ROOT/'quest.db')); PORT=int(os.getenv('PORT','8000')); HOST=os.getenv('HOST','127.0.0.1'); SECURE=os.getenv('COOKIE_SECURE')=='1'; ADMIN=os.getenv('QUEST_ADMIN_TOKEN',''); TTL=7*86400; INVITE=os.getenv('QUEST_BETA_INVITE','')
LIMITS=defaultdict(deque); LIMIT_LOCK=threading.Lock()
def rate(key,maximum,window):
 with LIMIT_LOCK:
  now=time.monotonic(); q=LIMITS[key]
  while q and q[0]<now-window: q.popleft()
  if len(q)>=maximum: raise ApiError(429,'요청이 많아요. 잠시 후 다시 시도해요.')
  q.append(now)
  if len(LIMITS)>10000:
   for k,v in list(LIMITS.items()):
    if not v or v[-1]<now-3600: LIMITS.pop(k,None)
TEMPLATES={'explore':('탐험','공공장소의 안내판이나 풍경을 관찰하고, 새로 알게 된 사실을 기록해요. 이동 없이 온라인 자료로도 가능해요.'),'art':('창작','도시에서 영감을 얻은 그림이나 짧은 글을 만들어 제목과 아이디어를 기록해요.'),'quiz':('퀴즈','지역의 역사나 문화에 관한 사실을 두 가지 찾아 정리해요.'),'daily':('일상','안전한 일상 속에서 감사한 일이나 배운 점을 두 가지 기록해요.'),'eco':('환경','주변 환경을 보호하는 방법 두 가지를 알아보고 실천 계획을 기록해요.')}
ZONES=[('서울 시청 일대',37.565,126.975),('서울숲 일대',37.545,127.045),('여의도 공원 일대',37.525,126.925),('광화문 일대',37.575,126.975),('올림픽공원 일대',37.525,127.125),('부산 시민공원 일대',35.165,129.055),('인천 송도 공원 일대',37.395,126.645)]
@contextmanager
def db():
 c=sqlite3.connect(DB,timeout=10); c.row_factory=sqlite3.Row; c.execute('PRAGMA foreign_keys=ON')
 try:
  yield c; c.commit()
 except: c.rollback(); raise
 finally: c.close()
def init():
 with db() as c:
  c.executescript('''CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE, salt TEXT, pw TEXT, code TEXT UNIQUE, xp INTEGER DEFAULT 0, avatar TEXT DEFAULT '🟢');
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INTEGER REFERENCES users(id), expires INTEGER);
CREATE TABLE IF NOT EXISTS quests(id INTEGER PRIMARY KEY, owner INTEGER REFERENCES users(id), title TEXT, category TEXT, zone INTEGER, xp INTEGER, status TEXT DEFAULT 'pending', party INTEGER DEFAULT 0, created INTEGER);
CREATE TABLE IF NOT EXISTS runs(qid INTEGER REFERENCES quests(id), uid INTEGER REFERENCES users(id), state TEXT, proof TEXT DEFAULT '', rating INTEGER DEFAULT 0, PRIMARY KEY(qid,uid));
CREATE TABLE IF NOT EXISTS friends(a INTEGER REFERENCES users(id), b INTEGER REFERENCES users(id), state TEXT, PRIMARY KEY(a,b));
CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, qid INTEGER REFERENCES quests(id), uid INTEGER REFERENCES users(id), reason TEXT, state TEXT DEFAULT 'open', UNIQUE(qid,uid));''')
  if not c.execute('SELECT 1 FROM quests LIMIT 1').fetchone():
   for title,cat,z,xp,p in [('도시의 색을 찾아서','art',1,150,0),('광화문 역사 탐정','quiz',3,200,1),('초록 도시 연구소','eco',2,100,1),('도심 속 작은 발견','explore',0,150,0),('공원의 이야기','daily',4,100,0),('부산 문화 탐험','quiz',5,150,1)]:
    c.execute('INSERT INTO quests(owner,title,category,zone,xp,status,party,created) VALUES(NULL,?,?,?,?,?,?,?)',(title,cat,z,xp,'approved',p,int(time.time())))
def pw_hash(p,s): return hashlib.scrypt(p.encode(),salt=bytes.fromhex(s),n=2**14,r=8,p=1).hex()
def token_hash(s): return hashlib.sha256(s.encode()).hexdigest()
def user(c,uid): return dict(c.execute('SELECT id,name,code,xp,avatar FROM users WHERE id=?',(uid,)).fetchone())
def require(cond,msg='요청을 처리할 수 없어요.',status=400):
 if not cond: raise ApiError(status,msg)
class ApiError(Exception):
 def __init__(self,status,msg): self.status=status; self.msg=msg

def clean(v,n=40): return isinstance(v,str) and 1<=len(v.strip())<=n and not re.search(r'[\x00-\x1f\x7f]',v)
def title_ok(v): return clean(v,36) and bool(re.fullmatch(r'[가-힣A-Za-z0-9 _!?·.,-]+',v)) and not re.search(r'\d{4,}|https|카톡|전화|만나|주소|비밀|DM|텔레그램|인스타',v,re.I)
class Handler(BaseHTTPRequestHandler):
 def log_message(self,fmt,*args): pass
 def reply(self,obj,status=200,cookie=None):
  data=json.dumps(obj,ensure_ascii=False).encode(); self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Content-Length',str(len(data)))
  if cookie is not None: self.send_header('Set-Cookie',f'qc={cookie}; Path=/; HttpOnly; SameSite=Strict; Max-Age={TTL if cookie else 0}'+('; Secure' if SECURE else ''))
  self.end_headers(); self.wfile.write(data)
 def session(self,c):
  try:
   ck=SimpleCookie(self.headers.get('Cookie','')); t=ck['qc'].value; row=c.execute('SELECT uid FROM sessions WHERE token=? AND expires>?',(token_hash(t),int(time.time()))).fetchone(); return (row['uid'],t) if row else (None,None)
  except (KeyError,ValueError): return None,None
 def do_GET(self):
  path=urlsplit(self.path).path
  if path.startswith('/api/'): return self.api('GET',path)
  files={'/':'index.html','/index.html':'index.html','/app.js':'app.js','/style.css':'style.css','/manifest.webmanifest':'manifest.webmanifest','/sw.js':'sw.js','/icon-192.png':'icon-192.png','/icon-512.png':'icon-512.png'}
  if path not in files: self.send_error(404); return
  p=ROOT/'public'/files[path]; data=p.read_bytes(); self.send_response(200); self.send_header('Content-Type',mimetypes.guess_type(str(p))[0] or 'application/octet-stream'); self.send_header('Content-Length',str(len(data))); self.send_header('Cache-Control','no-cache'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','strict-origin-when-cross-origin'); self.send_header('X-Frame-Options','DENY'); self.send_header('Permissions-Policy','geolocation=(self), camera=(), microphone=()'); self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self' https://unpkg.com; style-src 'self' 'unsafe-inline' https://unpkg.com; img-src 'self' data: https://unpkg.com https://tile.openstreetmap.org; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"); self.end_headers(); self.wfile.write(data)
 def do_POST(self): self.api('POST',urlsplit(self.path).path)
 def api(self,method,path):
  try:
   body={}
   if method=='POST':
    origin=self.headers.get('Origin'); host=self.headers.get('Host'); require(not origin or origin in ('http://'+host,'https://'+host), '잘못된 출처',403); require(self.headers.get('Sec-Fetch-Site') not in ('cross-site','same-site'),'잘못된 출처',403)
    require(self.headers.get('Content-Type','').split(';')[0]=='application/json','JSON required',415); n=int(self.headers.get('Content-Length','0')); require(0<n<=12000,'요청 크기 오류',413); body=json.loads(self.rfile.read(n)); require(isinstance(body,dict))
   with db() as c:
    uid,t=self.session(c)
    if path in ('/api/register','/api/login') and method=='POST':
     rate(('auth',self.client_address[0]),20,300); name=body.get('name',''); pw=body.get('password',''); require(isinstance(name,str) and isinstance(pw,str) and len(pw)<=128,'입력 오류'); name=name.strip(); require(re.fullmatch(r'[가-힣A-Za-z0-9_]{3,16}',name) and not re.search(r'\d{5,}',name),'닉네임은 3~16자의 한글, 영문, 숫자, 밑줄'); require(len(pw)>=8,'비밀번호는 8자 이상')
     if path.endswith('register'):
      if SECURE:
       code=body.get('invite',''); require(bool(INVITE) and isinstance(code,str) and hmac.compare_digest(code.encode(),INVITE.encode()),'테스트 초대 코드를 확인해요.',403)
      require(not c.execute('SELECT 1 FROM users WHERE name=?',(name,)).fetchone(),'이미 사용 중인 닉네임',409); salt=secrets.token_hex(16); uid=c.execute('INSERT INTO users(name,salt,pw,code) VALUES(?,?,?,?)',(name,salt,pw_hash(pw,salt),secrets.token_hex(5).upper())).lastrowid
     else:
      row=c.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone(); candidate=pw_hash(pw,row['salt'] if row else '0'*32); require(row and hmac.compare_digest(candidate,row['pw']),'닉네임 또는 비밀번호가 맞지 않아요.',401); uid=row['id']
     tok=secrets.token_urlsafe(32); c.execute('DELETE FROM sessions WHERE expires<=? OR token=?',(int(time.time()),token_hash(t) if t else '')); c.execute('INSERT INTO sessions VALUES(?,?,?)',(token_hash(tok),uid,int(time.time())+TTL)); c.commit(); return self.reply({'user':user(c,uid)},cookie=tok)
    if path=='/api/me' and method=='GET': return self.reply({'user':user(c,uid) if uid else None})
    if path=='/api/admin' and method=='POST':
     require(bool(ADMIN) and hmac.compare_digest(self.headers.get('X-Admin-Token',''),ADMIN),'관리자 권한 필요',403); action=body.get('action'); qid=body.get('id');
     if action in ('approve','reject'): c.execute('UPDATE quests SET status=? WHERE id=? AND status=\'pending\'',('approved' if action=='approve' else 'rejected',qid))
     elif action=='hide': c.execute("UPDATE quests SET status='rejected' WHERE id=?",(qid,)); c.execute("UPDATE reports SET state='closed' WHERE qid=?",(qid,))
     elif action=='dismiss': c.execute("UPDATE reports SET state='closed' WHERE qid=?",(qid,))
     elif action!='list': raise ApiError(400,'Unknown action')
     c.commit(); return self.reply({'pending':[dict(r) for r in c.execute("SELECT id,title,category,zone FROM quests WHERE status='pending'")], 'reports':[dict(r) for r in c.execute("SELECT reports.qid,quests.title,reports.reason,COUNT(*) n FROM reports JOIN quests ON quests.id=reports.qid WHERE reports.state='open' GROUP BY reports.qid,reports.reason")]})
    require(uid,'로그인이 필요해요.',401)
    if path=='/api/state' and method=='GET':
     quests=[]
     for r in c.execute('''SELECT q.*,COALESCE(u.name,'CITY SYSTEM') creator,r.state run_state,r.rating, (SELECT COUNT(*) FROM runs rr WHERE rr.qid=q.id AND rr.state='done') completed, (SELECT ROUND(AVG(rr.rating),1) FROM runs rr WHERE rr.qid=q.id AND rr.rating>0) avg_rating FROM quests q LEFT JOIN users u ON u.id=q.owner LEFT JOIN runs r ON r.qid=q.id AND r.uid=? WHERE q.status='approved' OR q.owner=? ORDER BY q.id DESC''',(uid,uid)):
      q=dict(r); z=ZONES[q['zone']]; q.update(zone_name=z[0],lat=z[1],lon=z[2],category_name=TEMPLATES[q['category']][0],description=TEMPLATES[q['category']][1]); quests.append(q)
     friends=[dict(r) for r in c.execute('''SELECT f.a,f.b,f.state,u.id,u.name,u.avatar,u.xp FROM friends f JOIN users u ON u.id=CASE WHEN f.a=? THEN f.b ELSE f.a END WHERE f.a=? OR f.b=?''',(uid,uid,uid))]
     leaderboard=[dict(r) for r in c.execute('SELECT name,avatar,xp FROM users WHERE xp>0 ORDER BY xp DESC,id LIMIT 20')]; return self.reply({'user':user(c,uid),'quests':quests,'friends':friends,'leaderboard':leaderboard,'zones':[{'id':i,'name':z[0],'lat':z[1],'lon':z[2]} for i,z in enumerate(ZONES)],'templates':TEMPLATES,'done':c.execute("SELECT COUNT(*) n FROM runs WHERE uid=? AND state='done'",(uid,)).fetchone()['n']})
    require(method=='POST','Not found',404)
    rate(('write',uid),60,60)
    if path=='/api/logout': c.execute('DELETE FROM sessions WHERE token=?',(token_hash(t),)); c.commit(); return self.reply({'ok':True},cookie='')
    if path=='/api/create':
     title=body.get('title'); cat=body.get('category'); zone=body.get('zone'); xp=body.get('xp'); party=body.get('party',False); require(title_ok(title),'제목은 개인정보나 만남 요청 없이 1~36자의 일반 문구로 입력해요.'); require(isinstance(cat,str) and cat in TEMPLATES and type(zone) is int and 0<=zone<len(ZONES) and type(xp) is int and xp in (50,100,150,200,250) and type(party) is bool,'퀘스트 설정 오류'); require(c.execute("SELECT COUNT(*) FROM quests WHERE owner=? AND status='pending'",(uid,)).fetchone()[0]<10,'검토 대기 퀘스트가 많아요.'); c.execute('INSERT INTO quests(owner,title,category,zone,xp,party,created) VALUES(?,?,?,?,?,?,?)',(uid,title.strip(),cat,zone,xp,int(party),int(time.time())))
    elif path in ('/api/accept','/api/complete','/api/cancel','/api/rate','/api/report'):
     qid=body.get('id'); require(type(qid) is int); q=c.execute('SELECT * FROM quests WHERE id=? AND status=\'approved\'',(qid,)).fetchone(); require(q,'공개 퀘스트가 아니에요.',404); r=c.execute('SELECT * FROM runs WHERE qid=? AND uid=?',(qid,uid)).fetchone()
     if path.endswith('accept'): require(q['owner']!=uid and not r,'이미 수락했거나 본인 퀘스트예요.'); c.execute('INSERT INTO runs(qid,uid,state) VALUES(?,?,\'active\')',(qid,uid))
     elif path.endswith('complete'):
      proof=body.get('proof',''); require(r and r['state']=='active','진행 중인 퀘스트만 완료할 수 있어요.'); require(isinstance(proof,str) and 10<=len(proof.strip())<=300,'10~300자의 개인 기록을 입력해요.'); require(not re.search(r'https?://|\d{4,}|@',proof),'개인정보나 링크를 빼고 작성해요.'); result=c.execute("UPDATE runs SET state='done',proof=? WHERE qid=? AND uid=? AND state='active'",('self-attested',qid,uid)); require(result.rowcount==1,'이미 완료했어요.'); c.execute('UPDATE users SET xp=xp+? WHERE id=?',(q['xp'],uid))
     elif path.endswith('cancel'): require(r and r['state']=='active'); c.execute('DELETE FROM runs WHERE qid=? AND uid=?',(qid,uid))
     elif path.endswith('rate'): rating=body.get('rating'); require(r and r['state']=='done' and type(rating) is int and 1<=rating<=5); c.execute('UPDATE runs SET rating=? WHERE qid=? AND uid=?',(rating,qid,uid))
     else:
      reason=body.get('reason'); require(reason in ('위험한 활동','개인정보 노출','부적절한 콘텐츠','기타')); c.execute('INSERT OR IGNORE INTO reports(qid,uid,reason) VALUES(?,?,?)',(qid,uid,reason))
    elif path=='/api/friend':
     code=body.get('code',''); require(isinstance(code,str)); other=c.execute('SELECT id FROM users WHERE code=?',(code.strip().upper(),)).fetchone(); require(other and other['id']!=uid,'친구 코드를 확인해요.'); oid=other['id']; require(not c.execute('SELECT 1 FROM friends WHERE (a=? AND b=?) OR (a=? AND b=?)',(uid,oid,oid,uid)).fetchone(),'이미 친구이거나 요청 중이에요.'); c.execute("INSERT INTO friends VALUES(?,?,'pending')",(uid,oid))
    elif path=='/api/friend-response':
     oid=body.get('id'); action=body.get('action'); require(type(oid) is int and action in ('accept','remove'))
     if action=='accept': require(c.execute("UPDATE friends SET state='accepted' WHERE a=? AND b=? AND state='pending'",(oid,uid)).rowcount==1,'받은 요청이 없어요.')
     else: c.execute('DELETE FROM friends WHERE (a=? AND b=?) OR (a=? AND b=?)',(uid,oid,oid,uid))
    elif path=='/api/avatar':
     avatar=body.get('avatar'); require(avatar in ('🟢','🌙','⚡','🦊','🎮','🌊','⭐')); c.execute('UPDATE users SET avatar=? WHERE id=?',(avatar,uid))
    else: raise ApiError(404,'Not found')
    c.commit(); return self.reply({'ok':True})
  except ApiError as e: return self.reply({'error':e.msg},e.status)
  except (ValueError,TypeError,KeyError,json.JSONDecodeError): return self.reply({'error':'잘못된 입력'},400)
  except sqlite3.IntegrityError: return self.reply({'error':'이미 처리된 요청이에요.'},409)
  except Exception as e: print(type(e).__name__,str(e),flush=True); return self.reply({'error':'서버 오류'},500)
if __name__=='__main__':
 init(); print(f'QUEST CITY: http://{HOST}:{PORT}',flush=True); ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()
