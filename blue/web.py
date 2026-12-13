import os,hmac,secrets
from fastapi import FastAPI,Depends,HTTPException,Request
from fastapi.security import HTTPBasic
from fastapi.responses import HTMLResponse,RedirectResponse,JSONResponse
from jinja2 import Environment,FileSystemLoader
from .store import Store
from .lab import identities
if os.getenv('MODE','fixture')!='fixture':raise RuntimeError('Only fixture drivers enabled')
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
db=Store()
secret=os.environ.get('BLUE_SECRET') or secrets.token_hex(32)
page=Environment(loader=FileSystemLoader('blue'),autoescape=True).get_template('index.html')
def password(role):return hmac.digest(secret.encode(),role.encode(),'sha256').hex()[:24]
def allow(*roles):
 def check(c=Depends(HTTPBasic())):
  if c.username not in identities[1:] or not hmac.compare_digest(password(c.username),c.password):raise HTTPException(401,headers={'WWW-Authenticate':'Basic'})
  if c.username not in roles:raise HTTPException(403)
  return c.username
 return check
@app.get('/admin')
def admin(actor=Depends(allow('admin'))):
 with db.transaction():return {'audit':len(db.all('audit'))}
@app.get('/',response_class=HTMLResponse)
@app.get('/queue',response_class=HTMLResponse)
@app.get('/alert/{key}',response_class=HTMLResponse)
def inbox(request:Request,key:str='',actor=Depends(allow('analyst','approver'))):
 with db.transaction():
  alerts=db.all('alerts')
  if request.url.path=='/queue':alerts=[a for a in alerts if a['state']=='approval']
  return page.render(actor=actor,alerts=alerts,detail=db.get('alerts',key),outbox=db.all('outbox'),csrf=password('csrf'+actor))

