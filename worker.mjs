const enc=s=>new TextEncoder().encode(s),hex=b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('')
const random=()=>hex(crypto.getRandomValues(new Uint8Array(24)))
const hash=async s=>hex(await crypto.subtle.digest('SHA-256',enc(s)))
async function derive(p,s){
 const key=await crypto.subtle.importKey('raw',enc(p),'PBKDF2',false,['deriveBits'])
 return hex(await crypto.subtle.deriveBits({name:'PBKDF2',salt:enc(s),iterations:100000,hash:'SHA-256'},key,256))
}
export default {async fetch(r,{DB}){
 const u=new URL(r.url),headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Content-Security-Policy':"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"}
 const reply=(data={},status=200)=>Response.json(data,{headers,status})
 const fail=(error='帳號、密碼或啟用碼有誤，或帳號已停用')=>reply({error},403)
 if(r.method==='GET'&&u.pathname==='/')return new Response(html,{headers:{...headers,'Content-Type':'text/html;charset=utf-8'}})
 if(u.pathname!='/api'||r.method!='POST'||r.headers.get('Origin')!==u.origin||r.headers.get('Content-Type')!=='application/json'||Number(r.headers.get('Content-Length'))>4096)return fail()
 try{
 const {a,name='',p='',code='',old='',id}=await r.json()
 const q=(sql,...args)=>DB.prepare(sql).bind(...args)
 const log=(actor,action,target='',category='operation')=>q("INSERT INTO audit_events(actor,category,page,action,target) VALUES(?,?,'帳號管理',?,?)",actor,category,action,target)
 const valid=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x)
 const token=await hash(r.headers.get('Cookie')?.match(/(?:^|; *)__Host-op=([a-f0-9]{48})(?:;|$)/)?.[1]||'')
 const cookie=t=>headers['Set-Cookie']='__Host-op='+t+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+(t?1800:0)
 const limit=async(k,max)=>{let row=await q('INSERT INTO throttle VALUES(?,1,unixepoch()+600) ON CONFLICT(k) DO UPDATE SET n=CASE WHEN until_time<=unixepoch() THEN 1 ELSE n+1 END,until_time=CASE WHEN until_time<=unixepoch() THEN unixepoch()+600 ELSE until_time END RETURNING n',k).first();return row.n>max}
 if(a==='login'||a==='activate'){
 if(!valid(p)||typeof name!=='string'||!/^[a-zA-Z0-9_.-]{2,40}$/.test(name)||typeof code!=='string')return fail()
 const ip=r.headers.get('CF-Connecting-IP')||'local'
 if(await limit('ip:'+ip,50)||await limit(ip+':'+name.toLowerCase(),10))return fail('嘗試次數過多，請 10 分鐘後再試')
 const m=await q('SELECT * FROM project_members WHERE username=? AND enabled=1',name).first()
 if(a==='activate'){
 const h=await hash(code)
 if(!m||m.invite!==h)return fail()
 const salt=random(),v=await derive(p,salt)
 const changed=await q('UPDATE project_members SET salt=?,verifier=?,invite=NULL,deadline=NULL WHERE id=? AND invite=? AND deadline>unixepoch() AND enabled=1 RETURNING id',salt,v,m.id,h).first()
 if(!changed)return fail()
 await log(m.username,'完成密碼設定').run();return reply()
 }
 const v=await derive(p,m?.salt||random())
 if(!m?.verifier||v!==m.verifier){if(m)await log(m.username,'登入失敗','','login').run();return fail()}
 const t=random()
 const row=await q('INSERT INTO sessions SELECT ?,id,unixepoch()+1800 FROM project_members WHERE id=? AND verifier=? AND enabled=1 RETURNING uid',await hash(t),m.id,v).first()
 if(!row)return fail()
 await DB.batch([log(m.username,'登入','','login'),q('DELETE FROM sessions WHERE expires<=unixepoch()'),q('DELETE FROM throttle WHERE until_time<=unixepoch() OR k=?',ip+':'+name.toLowerCase())])
 cookie(t);return reply()
 }
 const me=await q('SELECT m.* FROM sessions s JOIN project_members m ON m.id=s.uid WHERE s.token=? AND s.expires>unixepoch() AND m.enabled=1 AND m.verifier IS NOT NULL',token).first()
 if(!me)return reply({error:'請重新登入'},401)
 const admin=me.role==='owner'||me.role==='admin'
 if(a==='me')return reply({username:me.username,role:me.role})
 if(a==='logout'){await DB.batch([q('DELETE FROM sessions WHERE token=?',token),log(me.username,'登出','','logout')]);cookie('');return reply()}
 if(a==='change'){
 if(!valid(old)||!valid(p)||p===old)return fail('請輸入不同的新密碼')
 if(await limit('change:'+me.id,10)||await derive(old,me.salt)!==me.verifier)return fail()
 const salt=random(),v=await derive(p,salt)
 const res=await DB.batch([q('UPDATE project_members SET salt=?,verifier=? WHERE id=? AND verifier=? AND enabled=1',salt,v,me.id,me.verifier),q('DELETE FROM sessions WHERE uid=?',me.id),log(me.username,'變更密碼')])
 cookie('');return res[0].meta.changes?reply():fail()
 }
 if(!admin)return fail()
 if(a==='members')return reply((await q('SELECT id,username,role,enabled,verifier IS NOT NULL AS ready FROM project_members ORDER BY id').all()).results)
 if(a==='logs')return reply((await q('SELECT occurred_at,actor,category,action,target FROM audit_events ORDER BY id DESC LIMIT 300').all()).results)
 const c=random(),h=await hash(c)
 if(a==='add'){
 if(typeof name!=='string'||!/^[a-zA-Z0-9_.-]{2,40}$/.test(name))return fail('帳號限 2–40 個英數字或 . _ -')
 if(!await q("INSERT OR IGNORE INTO project_members(username,role,invite,deadline) VALUES(?,'member',?,unixepoch()+86400) RETURNING id",name,h).first())return fail('帳號已存在')
 await log(me.username,'新增成員',name).run();return reply({code:c})
 }
 const m=await q('SELECT * FROM project_members WHERE id=?',id).first()
 if(!m||m.id===me.id||m.role==='owner'||(me.role!=='owner'&&m.role!=='member'))return fail()
 const actions={reset:['verifier=NULL,salt=NULL,invite=?,deadline=unixepoch()+86400','重設密碼'],toggle:['enabled=1-enabled','切換啟用狀態'],promote:["role='admin'",'升為管理員'],demote:["role='member'",'改為一般成員']}
 if(!Object.hasOwn(actions,a)||(['promote','demote'].includes(a)&&(me.role!=='owner'||m.username==='HSI')))return fail()
 const [set,label]=actions[a]
 const res=await DB.batch([q('UPDATE project_members SET '+set+' WHERE id=? AND role=? AND EXISTS(SELECT 1 FROM active_permissions WHERE id=? AND role=?)',...(a==='reset'?[h]:[]),m.id,m.role,me.id,me.role),q('DELETE FROM sessions WHERE uid=?',m.id),log(me.username,label,m.username)])
 return res[0].meta.changes?reply(a==='reset'?{code:c}:{}):fail()
 }catch{return reply({error:'請求未完成，請重新整理後再試'},400)}
}}
const html="<!doctype html><html lang=\"zh-Hant\"><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>OP Data Universe · 帳號管理</title>\n<style>\n*{box-sizing:border-box}body{margin:0;background:#f5f8fc;color:#192b45;font:15px/1.6 system-ui}header{padding:18px 5%;background:white;border-bottom:1px solid #e2e8f0;font-weight:700;font-size:18px}main{margin:6vh auto;width:min(94%,1020px)}section{background:white;border:1px solid #dee7f3;border-radius:18px;padding:clamp(16px,4vw,36px);overflow:auto;box-shadow:0 10px 40px #16376608}#gate{max-width:430px;margin:auto}input,select,button{font:inherit;padding:9px 13px;border:1px solid #d5e1ef;border-radius:9px;background:white;color:inherit;max-width:100%}form input{width:100%;margin:6px 0 18px}button{cursor:pointer;margin:3px;color:#2357ad}button:hover{background:#eef5ff}form button,.on{background:#215dc8!important;color:white}form button{width:100%;margin:4px 0}h2{margin:8px 0 16px}small,p{color:#637892}nav{margin:12px 0 22px}table{width:100%;border-collapse:collapse;white-space:nowrap;margin-top:16px}td,th{text-align:left;padding:10px;border-bottom:1px solid #e6edf5}th{background:#f2f6fb}#msg{color:#a14516;text-align:center;overflow-wrap:anywhere}dialog{border:1px solid #ddd;border-radius:12px;width:min(90%,510px)}dialog input{width:100%}dialog::backdrop{background:#18345155}\n</style>\n<header>🛸　OP Data Universe</header><main><section id=gate></section><div role=status id=msg></div></main>\n<dialog id=popup><h3>一次性啟用碼</h3><p>24 小時內有效。請複製後私下交給本人，關閉後無法再查看。</p><input readonly onclick=\"this.select()\"><button onclick=\"this.parentNode.close()\">關閉</button></dialog>\n<script>\nconst $=s=>document.querySelector(s),box=$('section'),note=$('#msg'),roles={owner:'最高管理者',admin:'第二管理者',member:'一般成員'}\nlet user,mode\nasync function api(a,data={}){\n note.textContent=''\n const r=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({a,...data})})\n const v=await r.json()\n if(r.status===401)gate()\n if(!r.ok)throw Error(v.error)\n return v\n}\nwindow.onunhandledrejection=e=>note.textContent=e.reason.message\nasync function proof(name,password){\n const e=new TextEncoder(),key=await crypto.subtle.importKey('raw',e.encode(password),'PBKDF2',false,['deriveBits'])\n const bytes=await crypto.subtle.deriveBits({name:'PBKDF2',salt:e.encode('op-data-universe:v1:'+name.toLowerCase()),iterations:600000,hash:'SHA-256'},key,256)\n return Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('')\n}\nfunction gate(m='login'){\n mode=m;note.textContent='';box.id='gate'\n const login=m==='login',change=m==='change',title=login?'登入':change?'變更密碼':'啟用帳號'\n box.innerHTML='<small>OP 數據宇宙　/　成員專區</small><h2>'+title+'</h2><form><label>帳號<input id=name autocomplete=username required maxlength=40></label>'+\n (change?'<label>目前密碼<input type=password id=old required autocomplete=current-password></label>':'')+\n (m==='activate'?'<label>一次性啟用碼<input id=code required autocomplete=off></label>':'')+\n '<label>'+(login?'密碼':'新密碼（至少 1 碼，限英文字母或數字）')+'<input id=p type=password required maxlength=128 autocomplete='+(login?'current-password':'new-password pattern=\"[A-Za-z0-9]+\" title=\"請輸入英文字母或數字\"')+'></label>'+\n (login?'':'<label>再次輸入新密碼<input id=again type=password required autocomplete=new-password></label>')+\n '<button>'+title+'</button></form><button id=back>'+(login?'首次登入或重設密碼':change?'返回':'返回登入')+'</button>'\n if(change){$('#name').value=user.username;$('#name').readOnly=true}\n $('#back').onclick=()=>change?home():gate(login?'activate':'login')\n $('form').onsubmit=async e=>{\n e.preventDefault();const name=$('#name').value.trim(),pw=$('#p').value,code=$('#code')?.value.trim(),old=$('#old')?.value,b=e.target.querySelector('button')\n if(!login&&!/^[A-Za-z0-9]+$/.test(pw))throw Error(\"新密碼只能使用英文字母或數字\")\n if(!login&&pw!==$('#again').value)throw Error('兩次密碼不一致')\n b.disabled=true\n try{await api(m,{name,p:await proof(name,pw),code,old:change?await proof(name,old):undefined})\n if(login)await home();else{gate();note.textContent='密碼已設定，請重新登入'}}finally{b.disabled=false}\n }\n}\nfunction button(parent,label,fn){const b=document.createElement('button');b.textContent=label;b.onclick=fn;parent.append(b);return b}\nasync function home(){\n user=await api('me');box.id='panel';box.innerHTML='<small></small><nav></nav><article></article>'\n $('small').textContent=user.username+'　·　'+roles[user.role]+'　·　登入有效時間 30 分鐘'\n if(user.role!=='member'){button($('nav'),'權限管理',members);button($('nav'),'操作紀錄',logs)}\n button($('nav'),'變更密碼',()=>gate('change'));button($('nav'),'登出',async()=>{await api('logout');gate()})\n if(user.role!=='member')await members();else $('article').textContent='登入成功'\n}\nfunction row(t,values){const tr=t.insertRow();for(const v of values)tr.insertCell().textContent=v;return tr}\nfunction page(title,labels){\n for(const b of document.querySelectorAll('nav button'))b.className=b.textContent===title?'on':''\n $('article').innerHTML='<h2>'+title+'</h2><div id=filters></div><table><thead><tr>'+labels.map(x=>'<th>'+x+'</th>').join('')+'</tr></thead><tbody></tbody></table>'\n return $('tbody')\n}\nasync function act(a,m={}){\n const name=a==='add'?prompt('新增一般成員帳號'):undefined\n if(a==='add'?!name:!confirm('確認對 '+m.username+' 執行本次帳號操作？現有登入將失效。'))return\n const v=await api(a,{id:m.id,name})\n if(v.code){$('dialog input').value=v.code;$('dialog').showModal()}\n await members()\n}\n$('dialog').onclose=()=>$('dialog input').value=''\nasync function members(){\n const t=page('權限管理',['帳號','權限','狀態','管理']);button($('#filters'),'＋ 新增成員',()=>act('add'))\n for(const m of await api('members')){\n const cell=row(t,[m.username,roles[m.role],!m.enabled?'停用':m.ready?'已啟用':'待設定密碼']).insertCell()\n if(m.username===user.username||m.role==='owner'||(user.role!=='owner'&&m.role!=='member'))continue\n button(cell,m.enabled?'停用':'啟用',()=>act('toggle',m));button(cell,'重設密碼',()=>act('reset',m))\n if(user.role==='owner'&&m.username!=='HSI')button(cell,m.role==='admin'?'改為成員':'升為管理員',()=>act(m.role==='admin'?'demote':'promote',m))\n }\n}\nasync function logs(){\n const t=page('操作紀錄',['時間（台灣）','人員','動作','對象']),f=$('#filters')\n f.innerHTML='<select><option value=\"\">全部類型</option><option value=login>登入</option><option value=logout>登出</option><option value=operation>操作</option></select> <input placeholder=\"搜尋人員或對象\"> <input type=date> 至 <input type=date><p>最近 300 筆紀錄</p>'\n const [cat,who,start,end]=f.children,data=await api('logs')\n f.oninput=()=>{t.innerHTML='';for(const x of data){\n const time=new Date(Date.parse(x.occurred_at.replace(' ','T')+'Z')+28800000).toISOString().slice(0,19).replace('T',' '),d=time.slice(0,10)\n if((cat.value&&cat.value!==x.category)||!(x.actor+' '+x.target).toLowerCase().includes(who.value.toLowerCase())||d<start.value||(end.value&&d>end.value))continue\n row(t,[time,x.actor,x.action,x.target])}}\n f.oninput()\n}\ngate();home().catch(()=>{note.textContent=''})\n</script></html>\n"
