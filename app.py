import os,json,sqlite3,hashlib,hmac,secrets,time,re
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from http.cookies import SimpleCookie
ROOT=Path(__file__).parent
DB=os.getenv('DB_PATH',str(ROOT/'data.db'))
def db():
 c=sqlite3.connect(DB);c.executescript('CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE,salt TEXT,pw TEXT);CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,uid INTEGER,expires INTEGER);CREATE TABLE IF NOT EXISTS states(uid INTEGER PRIMARY KEY,data TEXT);CREATE TABLE IF NOT EXISTS feedback(id INTEGER PRIMARY KEY,uid INTEGER,rating INTEGER,comment TEXT,created INTEGER);');return c
def digest(p,s):return hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(s),300000).hex()
class Handler(BaseHTTPRequestHandler):
 def sendj(self,v,status=200,cookie=None):
  b=json.dumps(v,ensure_ascii=False).encode();self.send_response(status);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(b)))
  if cookie:self.send_header('Set-Cookie',cookie)
  self.end_headers();self.wfile.write(b)
 def uid(self):
  try:
   c=SimpleCookie(self.headers.get('Cookie',''));t=c['session'].value
   with db() as d:r=d.execute('SELECT uid FROM sessions WHERE token=? AND expires>?',(t,int(time.time()))).fetchone()
   return r[0] if r else None
  except (KeyError,ValueError):return None
 def do_GET(self):
  if self.path.split('?',1)[0] in ('/','/planner.js'):
   b=(ROOT/('planner.js' if self.path.split('?',1)[0]=='/planner.js' else 'index.html')).read_bytes();self.send_response(200);self.send_header('Content-Type','application/javascript; charset=utf-8' if self.path.split('?',1)[0]=='/planner.js' else 'text/html; charset=utf-8');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b);return
  u=self.uid()
  if self.path.split('?',1)[0]=='/auth':return self.sendj({'authenticated':bool(u)})
  if self.path.split('?',1)[0]=='/state' and u:
   with db() as c:r=c.execute('SELECT data FROM states WHERE uid=?',(u,)).fetchone()
   return self.sendj(json.loads(r[0]) if r else None)
  self.sendj({'error':'Unauthorized'},401)
 def do_POST(self):
  try:
   n=int(self.headers.get('Content-Length','0'));assert 0<n<=12000000;d=json.loads(self.rfile.read(n));assert isinstance(d,dict)
  except Exception:return self.sendj({'error':'Invalid request'},400)
  if self.path.split('?',1)[0] in ('/register','/login'):
   e=str(d.get('email','')).strip().lower();p=str(d.get('password',''))
   if '@' not in e or not 8<=len(p)<=256:return self.sendj({'error':'Email or password invalid (8+ characters)'},400)
   with db() as c:
    if self.path.split('?',1)[0]=='/register':
     s=secrets.token_hex(16)
     try:u=c.execute('INSERT INTO users(email,salt,pw) VALUES(?,?,?)',(e,s,digest(p,s))).lastrowid
     except sqlite3.IntegrityError:return self.sendj({'error':'Account already exists'},409)
    else:
     r=c.execute('SELECT id,salt,pw FROM users WHERE email=?',(e,)).fetchone()
     if not r or not hmac.compare_digest(digest(p,r[1]),r[2]):return self.sendj({'error':'Invalid credentials'},401)
     u=r[0]
    t=secrets.token_urlsafe(32);c.execute('INSERT INTO sessions VALUES(?,?,?)',(t,u,int(time.time())+604800))
   return self.sendj({'ok':True},cookie='session='+t+'; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800; Secure')
  u=self.uid()
  if not u:return self.sendj({'error':'Unauthorized'},401)
  if self.path.split('?',1)[0]=='/logout':
   with db() as c:c.execute('DELETE FROM sessions WHERE token=?',(SimpleCookie(self.headers['Cookie'])['session'].value,))
   return self.sendj({'ok':True},cookie='session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict; Secure')
  if self.path.split('?',1)[0]=='/feedback':
   rating=d.get('rating');comment=d.get('comment')
   if type(rating) is not int or not 1<=rating<=5 or not isinstance(comment,str) or not 1<=len(comment.strip())<=2000:return self.sendj({'error':'Invalid feedback'},400)
   with db() as c:c.execute('INSERT INTO feedback(uid,rating,comment,created) VALUES(?,?,?,?)',(u,rating,comment.strip(),int(time.time())))
   return self.sendj({'ok':True})
  if self.path.split('?',1)[0]=='/state':
   with db() as c:c.execute('INSERT OR REPLACE INTO states VALUES(?,?)',(u,json.dumps(d,ensure_ascii=False)))
   return self.sendj({'ok':True})
  if self.path.split('?',1)[0]=='/ai':return self.sendj({'error':'AI API key required'},503)
  return self.sendj({'error':'Not found'},404)
if __name__=='__main__':ThreadingHTTPServer(('0.0.0.0',int(os.getenv('PORT','8000'))),Handler).serve_forever()
