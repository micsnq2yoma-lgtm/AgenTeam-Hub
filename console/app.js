const $ = s => document.querySelector(s)
const main = $('main'), login = $('#login'), editor = $('#editor'), dialog = $('dialog')
let session, page, cache = {}, generation = 0
const el = (tag,text) => {const n=document.createElement(tag); if(text!=null)n.textContent=text;return n}
const button=(name,action)=>{const b=el('button',name);b.type='button';b.onclick=action;return b}
function message(text){$('#notice').textContent=text; if(dialog.open)editor.querySelector('output').textContent=text}
window.onunhandledrejection=e=>message(e.reason.message || '操作失败')
async function api(path, method='GET', data){
 const file=data instanceof File
 const r=await fetch('/api/'+path,{method,headers:{'X-Console-CSRF':session?.csrf||'login','Content-Type':file?data.type||'application/octet-stream':'application/json'},body:file?data:JSON.stringify(data)})
 if(!r.ok){
  if(r.status===401 && session)location.reload()
  throw Error(({400:'请检查填写内容',401:'账号或验证信息有误',403:'请重新登录',404:'未找到资源',409:'记录已变化',413:'文件过大',415:'仅支持 PNG、JPEG、WebP',429:'请求过多，请稍后重试'})[r.status]||'操作失败')
 }
 return r.status===204?null:r.json()
}
async function enter(passkey){
 const form=new FormData(login)
 const data={username:form.get('username'),password:form.get('password')}
 if(passkey){
  const start=await api('passkey/start','POST',{username:data.username})
  const publicKey=PublicKeyCredential.parseRequestOptionsFromJSON(start.publicKey)
  data.assertion=(await navigator.credentials.get({publicKey})).toJSON()
  data.password=''
 }
 await api('login','POST',data); location.reload()
}
login.onsubmit=e=>{e.preventDefault();return enter(false)}
$('#pass').onclick=()=>enter(true)
async function enroll(){
 const start=await api('passkey/register','POST',null)
 const publicKey=PublicKeyCredential.parseCreationOptionsFromJSON(start.publicKey)
 await api('passkey/register','POST',(await navigator.credentials.create({publicKey})).toJSON())
 message('已添加通行密钥')
}
const names={bills:'机构账单',teams:'组织图标',members:'成员',endpoints:'上游接入',credentials:'密钥',routes:'路由',grants:'白名单',models:'模型',bindings:'模型绑定',budgets:'预算',fx:'月汇率',pending:'待对账'}
const fields={
 endpoints:'vendor base_url protocol region compliance enabled',
 credentials:'endpoint_id key enabled',
 routes:'endpoint_id credential_id group_key enabled',
 grants:'team_id route_id is_exclusive_override enabled',
 models:'public_model_id upstream_model_id display_name supports_thinking group_key context_window max_output_tokens cost_version billing_version currency cost_rates billing_rates enabled',
 bindings:'team_id route_id model group_key enabled',
 budgets:'team_id scope subject period cap_micro',
 fx:'month_start currency cny_micro_per_unit',
 members:'member_note', pending:'input output read write'
}
const labels={team_id:'机构',name:'名称',role:'角色',member_note:'成员备注',vendor:'厂商',base_url:'接入地址',protocol:'协议',region:'地区',compliance:'合规标记',enabled:'启用',key:'新密钥',key_hint:'密钥提示',endpoint_id:'接入点',credential_id:'密钥',route_id:'路由',group_key:'分组',is_exclusive_override:'专属优先',public_model_id:'公开模型名',upstream_model_id:'上游模型名',display_name:'显示名',supports_thinking:'推理',model:'模型',context_window:'上下文',max_output_tokens:'输出上限',cost_version:'采购版本',billing_version:'结算版本',currency:'原币',cost_rates:'采购单价',billing_rates:'结算单价',scope:'范围',subject:'对象',period:'周期',cap_micro:'限额（微元）',month_start:'月初',cny_micro_per_unit:'每单位原币折合微元',usage_day:'准入日',model_id:'模型',reserved_micro:'预占（微元）',input:'输入',output:'输出',read:'缓存读取',write:'缓存写入',requests:'请求数',billing_micro_cny:'结算（元）',icon_mode:'图标',icon_preset:'预设'}
const refs={team_id:'teams',endpoint_id:'endpoints',credential_id:'credentials',route_id:'routes',model:'models'}
const choices={protocol:['anthropic_messages'],scope:['org','group','model','member'],period:['day','month'],group_key:['domestic_default','overseas_premium']}
const words={none:'无',preset:'预设',uploaded:'自定义',org:'机构',group:'分组',model:'模型',member:'成员',day:'日',month:'月',domestic_default:'国内',overseas_premium:'海外高级',owner:'所有者',admin:'管理员'}
const uuid=/^[a-f0-9]{8}-[a-f0-9-]{27}$/i
function title(r){
 if(!r)return '—'
 if(r.route_id===undefined && r.credential_id)return show('endpoint_id',r.endpoint_id)+' · '+show('credential_id',r.credential_id)+' · '+show('group_key',r.group_key)
 return r.name||r.display_name||r.key_hint||r.vendor+' · '+r.region
}
function show(k,v){
 if(typeof v==='boolean')return v?'已启用':'未启用'
 if(k==='billing_micro_cny')return (v/1e6).toFixed(6)
 if(k==='subject'&&uuid.test(v))return cache.members?.find(x=>x.user_id===v)?.member_note||'未备注成员'
 if(refs[k]&&uuid.test(v))return title(cache[refs[k]]?.find(x=>x.id===v))
 return Object.hasOwn(words,v)?words[v]:v??'—'
}
function select(pairs){
 const s=el('select');for(const [key,text] of pairs)s.add(new Option(text,key));return s
}
function table(rows,cols,actions){
 if(!rows.length){main.append(el('p','暂无记录'));return}
 const t=el('table'),head=t.insertRow()
 for(const k of cols)head.append(el('th',labels[k]))
 if(actions)head.append(el('th','操作'))
 for(const r of rows){
  const line=t.insertRow()
  for(const k of cols)line.insertCell().textContent=show(k,r[k])
  if(actions)actions(r,line.insertCell())
 }
 main.append(t)
}
function field(k,n){const l=el('label',labels[k]||k);l.append(n);editor.append(l);return n}
function edit(row){
 const section=page
 editor.replaceChildren(el('h1',names[section]))
 const values={...row},controls={}
 for(const k of fields[section].split(' ')){
  let n=el('input')
  if(refs[k])n=select(cache[refs[k]].map(r=>[r.id,title(r)]))
  else if(choices[k])n=select(choices[k].map(x=>[x,show(k,x)]))
  else if(['enabled','is_exclusive_override','supports_thinking'].includes(k)){n.type='checkbox';n.checked=!!row?.[k]}
  else if(k==='key')n.type='password'
  else if(k==='month_start')n.type='date'
  else if(k.endsWith('_rates'))n.placeholder='输入,缓存读,缓存写,输出（微单位/百万）'
  else if(['input','output','read','write','context_window','max_output_tokens','cost_version','billing_version','cap_micro','cny_micro_per_unit'].includes(k)){n.type='number';n.min=0;n.value=0}
  if(row?.[k]!=null)n.value=row[k]
  n.required=n.type!=='checkbox' && k!=='subject' && k!=='member_note' && !(row&&k==='key')
  controls[k]=field(k,n)
 }
 if(section==='budgets'){
  const refresh=()=>{
   const s=controls.scope.value
   const opts=s==='member'?cache.members.filter(m=>m.team_id===controls.team_id.value).map(m=>[m.user_id,m.member_note||m.display_name||'未备注成员']):s==='model'?cache.models.map(m=>[m.public_model_id,m.display_name]):s==='group'?choices.group_key.map(x=>[x,show('group_key',x)]):[['','全部']]
   const n=select(opts);n.required=s!=='org';if(row&&row.scope===s)n.value=row.subject
   controls.subject.replaceWith(n);controls.subject=n
  }
  controls.scope.onchange=controls.team_id.onchange=refresh;refresh()
 }
 if(row)for(const k of ({bindings:['team_id','model','route_id'],budgets:['team_id','scope','subject','period'],grants:['team_id','route_id']})[section]||[])controls[k].disabled=true
 finish(async()=>{
  for(const [k,n] of Object.entries(controls)){
   values[k]=n.type==='checkbox'?n.checked:n.type==='number'?Number(n.value):k.endsWith('_rates')?n.value.split(',').map(Number):n.value
  }
  if(section==='pending'&&!confirm('按填写用量核销？'))return false
  await api('admin/'+section,'PUT',values)
 })
}
function finish(save){
 editor.append(el('output'),el('button','保存'),button('取消',()=>dialog.close()))
 editor.onsubmit=async e=>{e.preventDefault();if(await save()===false)return;dialog.close();await openPage(page)}
 dialog.showModal()
}
function icon(r){
 const path='admin/icons/'+r.id
 editor.replaceChildren(el('h1',r.name))
 if(r.icon_mode==='uploaded'){const img=el('img');img.src='/api/'+path;editor.append(img)}
 const preset=field('图标',select(Object.entries({none:'无',building:'楼宇',hospital:'医院',flask:'实验室',graduation:'学校',briefcase:'公文包',shield:'盾牌',globe:'地球',cpu:'芯片',stethoscope:'听诊器',sparkles:'星光',uploaded:'上传图片'})))
 preset.value=r.icon_preset||r.icon_mode
 const f=field('PNG / JPEG / WebP',el('input'));f.type='file';f.accept='image/png,image/jpeg,image/webp'
 f.onchange=()=>{preset.value='uploaded'}
 finish(async()=>{
  if(preset.value==='uploaded'&&!f.files.length)throw Error('请选择图片')
  await api(path,'PUT',preset.value==='uploaded'?f.files[0]:preset.value==='none'?{icon_mode:'none'}:{icon_mode:'preset',icon_preset:preset.value})
 })
}
async function bills(){
 const bar=el('div');bar.className='bar';main.append(bar)
 const org=select(session.team_id?[[session.team_id,'本机构']]:cache.teams.map(t=>[t.id,t.name]))
 const month=el('input');month.type='month';month.value=new Date(Date.now()+8*3600000).toISOString().slice(0,7)
 const period=select([['month','月汇总'],['day','日明细']])
 const url=()=>'/bills/'+org.value+'?month='+month.value+'&period='+period.value
 let version=0
 async function load(){
  const v=++version
  main.querySelectorAll('p,table').forEach(n=>n.remove())
  if(!org.value||!month.value)return
  const rows=await api(url().slice(1))
  if(v!==version||!bar.isConnected)return
  main.append(el('p','合计 ¥ '+(rows.reduce((a,r)=>a+r.billing_micro_cny,0)/1e6).toFixed(6)))
  table(rows,['period','member_note','model','requests','billing_micro_cny'])
 }
 bar.append(org,month,period)
 bar.onchange=load
 for(const fmt of ['xlsx','csv'])bar.append(button('导出 '+fmt.toUpperCase(),()=>location.assign('/api'+url()+'&format='+fmt)))
 await load()
}
async function openPage(k){
 const v=++generation;page=k;message('')
 for(const b of $('nav').children)b.classList.toggle('active',b.textContent===names[k])
 main.replaceChildren(el('h1',names[k]))
 if(!session.team_id){
  const data=await Promise.all(['teams','members','endpoints','credentials','routes','models',k].filter((x,i,l)=>x!=='bills'&&l.indexOf(x)===i).map(async x=>[x,await api('admin/'+x)]))
  if(v!==generation)return
  cache=Object.fromEntries(data)
 }
 if(k==='bills')return bills()
 if(!['teams','members','pending'].includes(k))main.append(button('新增',()=>edit(null)))
 const cols=Object.keys(cache[k][0]||{}).filter(s=>labels[s])
 table(cache[k],cols,(r,cell)=>{
  if(k==='teams'){cell.append(button('设置图标',()=>icon(r)));return}
  if(k==='fx')return
  cell.append(button(k==='pending'?'核销':'编辑',()=>edit(r)))
  if(k==='members'&&!r.enabled){cell.append(button('恢复',async()=>{await api('admin/members','PUT',{team_id:r.team_id,user_id:r.user_id,restore:true});await openPage(k)}));return}
  const action=k==='pending'?'释放预占':k==='members'?'停用网关':'删除'
  cell.append(button(action,async()=>{
   if(!confirm('确认'+action+'？'))return
   await api('admin/'+k,k==='pending'?'PUT':'DELETE',k==='pending'?{id:r.id,release:true}:r)
   await openPage(k)
  }))
 })
}
async function init(){
 const capabilities=await api('features')
 const keys=capabilities.passkeys && window.PublicKeyCredential?.parseRequestOptionsFromJSON && window.PublicKeyCredential?.parseCreationOptionsFromJSON
 $('#pass').hidden=!keys
 try{session=await api('session')}catch{login.hidden=false;return}
 login.hidden=true;$('#layout').hidden=false
 if(keys)$('#account').append(button('添加通行密钥',enroll))
 $('#account').append(button('退出',async()=>{await api('session','DELETE');location.reload()}))
 for(const k of session.team_id?['bills']:Object.keys(names))$('nav').append(button(names[k],()=>openPage(k)))
 await openPage('bills')
}
init()
