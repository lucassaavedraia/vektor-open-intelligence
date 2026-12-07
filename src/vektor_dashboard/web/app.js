/* VEKTOR — dependency-free, CSP-compatible UI. Data is never interpolated into HTML. */
const API = '/api/vektor/v1';
const tr=window.VektorI18n?.t||((x)=>x);
window.VektorI18n?.init();
const $ = id => document.getElementById(id);
const status = {view:'command',range:'7d',timezone:'UTC',mode:'disabled',role:null,csrf:null,
  paused:false,loading:false,refreshHandle:null,eventsCursor:null,inventoryCursor:null,eventsPage:0,inventoryPage:0,listRange:null,
  eventFilters:{ip:'',kind:''},inventoryQuery:'',lastOverview:null, lastHealth:null, lastSeries:null, lastCategories:null};
const titles = {
  geo:[tr("Inteligencia geográfica"),'Geographic','Intelligence',tr("Explora la procedencia aproximada de las IP observadas y su cobertura.")],
  command:['Command Center','Cyber Defense','Command Center',tr("Observabilidad basada en eventos registrados, fuentes verificadas y límites explícitos. Configura fuentes con vektor init.")],
  events:[tr("Eventos"),'Security Event','Explorer',tr("Histórico indexado, filtros exactos y rutas sanitizadas.")],
  inventory:[tr("Inventario IP"),'Historical IP','Inventory',tr("Estado local acumulado. No se ha reconciliado contra el firewall remoto.")],
  trends:[tr("Tendencias"),'Signal','Analytics',tr("Explora tendencias temporales y categorías sin confundir eventos con ataques.")],
  operations:[tr("Operación"),'Service','Observability',tr("Estado del daemon, scans inferidos y temporizadores conocidos.")],
  notifications:[tr("Notificaciones"),'Notification','Policy',tr("Solo lectura: política efectiva, horarios y discrepancias documentadas.")],
  quality:[tr("Calidad de datos"),'Data Quality','& Provenance',tr("Frescura, integridad, cobertura y límites de los datos observados.")]
};
const fmtNumber = n => n === null || n === undefined ? '—' : new Intl.NumberFormat(window.VektorI18n?.locale||'es-CL').format(n);
function fmtTime(iso,format='short'){
  if(!iso) return tr("No disponible");
  const d=new Date(iso); if(Number.isNaN(d.getTime())) return tr("No verificable");
  return new Intl.DateTimeFormat(window.VektorI18n?.locale||'es-CL',{
    timeZone:status.timezone,day:'2-digit',month:'2-digit',...(format==='full'?{year:'numeric'}:{}),
    hour:'2-digit',minute:'2-digit',hourCycle:'h23'
  }).format(d);
}
function relativeTime(iso){
  if(!iso) return '—';
  const n=Date.now()-new Date(iso).getTime();
  if(!Number.isFinite(n))return '—';
  if(n<0)return fmtTime(iso);
  const min=Math.floor(n/60_000);
  if(min<1)return '<1 min'; if(min<60)return `${min} min`;
  const hrs=Math.floor(min/60);if(hrs<24)return `${hrs} h`;return `${Math.floor(hrs/24)} d`;
}
function setText(id,text){const el=$(id);if(el)el.textContent=text??'—'}
function setOrb(id,level){const el=$(id);if(el)el.className=`status-orb ${level}`}
function el(tag,cls,text){const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n}
function clear(element){element.replaceChildren()}
function empty(element,message){clear(element);element.append(el('div','empty-chart',message))}
function toast(message){const t=$('toast');t.textContent=message;t.hidden=false;window.clearTimeout(toast.timer);toast.timer=window.setTimeout(()=>t.hidden=true,4400)}
function showNotice(message){const e=$('global-notice');e.textContent=message;e.hidden=!message}
async function api(path,params={}){
  const url=new URL(API+path,window.location.origin);
  for(const [key,value] of Object.entries(params))if(value!==null && value!==undefined && value!=='')url.searchParams.set(key,String(value));
  let result;
  try{result=await fetch(url,{credentials:'same-origin',headers:{Accept:'application/json'},cache:'no-store'})}
  catch{throw new Error(tr("No hay conexión con el backend privado"))}
  const json=await result.json().catch(()=>({}));
  if(result.status===401){showLogin();throw new Error(tr("La sesión ha caducado"))}
  if(!result.ok)throw new Error(json.error?.message||`Respuesta HTTP ${result.status}`);
  return json;
}
function showLogin(){ if(status.role){status.role=null;stopStream();stopPolling();window.location.reload();return} stopStream(); $('login-screen').hidden=false; $('shell').setAttribute('aria-hidden','true'); $('shell').inert=true; $('login-password').focus(); stopPolling() }
function hideLogin(){ if(status.role==='viewer'){document.querySelectorAll('[data-view]').forEach(b=>{if(!['command','trends','quality'].includes(b.dataset.view))b.hidden=true});$('quick-search').hidden=true;} $('login-screen').hidden=true; $('shell').removeAttribute('aria-hidden'); $('shell').inert=false; startPolling();startStream() }
async function sessionCheck(){
  const res=await api('/auth/session');
  status.mode=res.mode;status.role=res.role;status.csrf=res.csrf;
  $('demo-ribbon').hidden=res.mode!=='demo';
  if(res.authenticated){hideLogin();return true}showLogin();
  if(!res.configured)setText('login-error',tr("El administrador aún no configuró una contraseña del servidor."));
  return false;
}
$('login-form').addEventListener('submit',async event=>{
  event.preventDefault();setText('login-error',tr("Validando acceso..."));
  const input=$('login-password');
  try{
    const result=await fetch(API+'/auth/login',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:input.value,username:$('login-username')?.value||'admin'})});
    const data=await result.json();
    if(!result.ok)throw Error(data.error?.message||'Acceso denegado');
    input.value='';status.csrf=data.csrf;status.role=data.role;hideLogin();setText('login-error','');await loadDashboard(true);
  }catch(error){setText('login-error',error.message)}
});
$('logout').addEventListener('click',async()=>{
  try{const result=await fetch(API+'/auth/logout',{method:'POST',credentials:'same-origin',headers:{'X-VEKTOR-CSRF':status.csrf||''}});if(!result.ok&&result.status!==401)throw Error('Logout failed');showLogin();status.csrf=null;}catch{toast(tr("No se pudo cerrar la sesión; reintenta."));}
});
function stopPolling(){clearInterval(status.refreshHandle);status.refreshHandle=null}
function startPolling(){stopPolling();status.refreshHandle=setInterval(()=>{if(!status.paused && $('login-screen').hidden)refreshCurrent(false)},45_000)}
function timeRange(){
  const hours={ '24h':24,'7d':168,'30d':720 }[status.range]||168;
  const to=new Date();const from=new Date(to.getTime()-hours*3_600_000);
  return {'from':from.toISOString(),'to':to.toISOString(),'tz':status.timezone};
}
function switchView(view){
  if(!titles[view]||(status.role==='viewer'&&!['command','trends','quality'].includes(view)))return;
  geoInit(); geoStop();
  if(view==='geo')$('geo-detail-host').append(...$('geo-command-host').children);
  else if(view==='command')$('geo-command-host').append(...$('geo-detail-host').children);
  status.view=view;document.querySelectorAll('.view').forEach(v=>v.classList.toggle('active',v.id===`view-${view}`));
  document.querySelectorAll('[data-view]').forEach(btn=>{
    const active=btn.dataset.view===view;btn.classList.toggle('active',active);
    if(active)btn.setAttribute('aria-current','page');else btn.removeAttribute('aria-current');
  });
  const t=titles[view];setText('breadcrumb-view',t[0]);setText('heading-scope',t[0].toUpperCase());
  const h=$('page-title');clear(h);h.append(document.createTextNode(t[1]+' '),el('em','',t[2]));
  setText('heading-caption',t[3]);window.location.hash=view==='command'?'':view;
  closeMobileMenu();$('main').focus({preventScroll:true});
  window.scrollTo({top:0,behavior:'instant'});
  refreshCurrent(true);
}
document.querySelectorAll('[data-view]').forEach(btn=>btn.addEventListener('click',()=>switchView(btn.dataset.view)));
document.querySelectorAll('[data-view-link]').forEach(btn=>btn.addEventListener('click',()=>switchView(btn.dataset.viewLink)));
function closeMobileMenu(){ $('sidebar').classList.remove('is-open'); $('backdrop').hidden=true; $('menu-button').setAttribute('aria-expanded','false') }
$('menu-button').addEventListener('click',()=>{const open=$('sidebar').classList.toggle('is-open');$('backdrop').hidden=!open;$('menu-button').setAttribute('aria-expanded',String(open))});
$('backdrop').addEventListener('click',closeMobileMenu);
$('refresh').addEventListener('click',()=>{toast('Consultando fuentes locales...');refreshCurrent(true)});
$('quick-search').addEventListener('click',()=>{switchView('events');$('event-ip').focus()});
$('density').addEventListener('click',()=>{const compact=document.body.classList.toggle('compact');$('density').setAttribute('aria-pressed',String(compact));toast(compact?'Densidad compacta':tr("Densidad cómoda"))});
$('fullscreen').addEventListener('click',async()=>{try{if(!document.fullscreenElement)await document.documentElement.requestFullscreen();else await document.exitFullscreen()}catch{toast(tr("Pantalla completa no disponible"))}});
$('timezone').addEventListener('change',event=>{if(geoUI.mapReady)geoStop();status.timezone=event.target.value;setText('footer-time',`Zona: ${status.timezone}`);refreshCurrent(true)});
document.querySelectorAll('[data-range]').forEach(btn=>btn.addEventListener('click',()=>{
  if(geoUI.mapReady)geoStop();status.range=btn.dataset.range;document.querySelectorAll('[data-range]').forEach(b=>{const active=b===btn;b.classList.toggle('selected',active);b.setAttribute('aria-pressed',String(active))});
  status.eventsCursor=null;status.eventsPage=0;refreshCurrent(true)
}));
$('pause-feed').addEventListener('click',()=>{status.paused=!status.paused;$('pause-feed').textContent=status.paused?'▶ Reanudar':tr("Ⅱ Pausar");$('pause-feed').setAttribute('aria-pressed',String(status.paused));toast(status.paused?tr("Actualización visual pausada"):tr("Actualización visual reanudada"));if(status.paused)clearMotion();else{dual.pending=0;refreshCurrent(true)}});
$('close-dialog').addEventListener('click',()=>$('event-dialog').close());
document.addEventListener('keydown',event=>{if(event.key==='Escape')closeMobileMenu()});
function updateClock(){const now=new Date();setText('clock',new Intl.DateTimeFormat(window.VektorI18n?.locale||'es-CL',{timeZone:status.timezone,day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).format(now)+' '+status.timezone)}
updateClock();setInterval(updateClock,30_000);
function change(id,value,cls=''){$(id).textContent=value??'—';$(id).className=cls}
function delta(n,prev){if(prev===0)return n===0?tr("= Sin cambio"):tr("Nuevo periodo");const pct=Math.round((n-prev)*100/prev);return `${pct>0?'↑':pct<0?'↓':'='} ${Math.abs(pct)}%`}
function applyOverview(result){
  const data=result.data;status.lastOverview=data;
  setText('kpi-operations',fmtNumber(data.period.operations));setText('kpi-unique',fmtNumber(data.period.unique_ips));
  setText('kpi-inventory',fmtNumber(data.historical_inventory_ips));
  const period=data.period,prev=data.previous_equal_period;
  change('delta-operations',delta(period.operations,prev.operations),period.operations>prev.operations?'delta-up':period.operations<prev.operations?'delta-down':'');
  change('delta-unique',delta(period.unique_ips,prev.unique_ips),period.unique_ips>prev.unique_ips?'delta-up':period.unique_ips<prev.unique_ips?'delta-down':'');
  setText('kpi-cycle',data.last_cycle_inferred_at?relativeTime(data.last_cycle_inferred_at):tr("No verificable"));
  setText('kpi-cycle-caption',data.last_cycle_inferred_at?fmtTime(data.last_cycle_inferred_at):tr("Log no disponible"));
  const uptime=data.uptime?.seconds;
  const isActive=data.service?.available && data.service.status==='active';
  const uptimeText=Number.isFinite(uptime)?(uptime>=86400?`${Math.floor(uptime/86400)}d ${Math.floor((uptime%86400)/3600)}h`:uptime>=3600?`${Math.floor(uptime/3600)}h ${Math.floor((uptime%3600)/60)}m`:`${Math.floor(uptime/60)}m`):tr("No verificable");
  setText('kpi-uptime',uptimeText);
  setText('kpi-uptime-caption',isActive?tr("Uptime del proceso según systemd"):tr("Estado systemd no confirmado"));
  const level=!data.service?.available?'neutral':isActive?'good':'bad';
  setOrb('daemon-orb',level);setOrb('side-orb',level);
  setText('daemon-label',!data.service?.available?tr("Sin verificar"):isActive?tr("Daemon activo"):'Daemon '+data.service.status);
  setText('sidebar-status',!data.service?.available?tr("Sin verificar"):isActive?tr("Servicio activo"):'Servicio '+data.service.status);
  setText('health-daemon',!data.service?.available?tr("No verificable"):data.service.status);
  $('health-daemon').className=level==='good'?'ok':level==='bad'?'bad':'';
  setText('health-scan',data.last_success_inferred_at?relativeTime(data.last_success_inferred_at):tr("No verificable"));
  setText('health-jsonl',tr("Disponible"));$('health-jsonl').className='ok';
  setText('health-daily',tr("Consultar operación"));
  const sq=data.scan_quality?.status;
  const scanMessage=sq==='recent'?tr("Último ciclo inferido reciente; verificación limitada"):
    sq==='stale'?tr("Último ciclo registrado demasiado antiguo"):sq==='degraded'?tr("Error después del último ciclo exitoso"):
    tr("Frescura de los scans no verificable");
  setText('health-summary',scanMessage);
  setOrb('health-indicator',sq==='recent'?'good':sq==='degraded'?'bad':sq==='stale'?'warn':'neutral');
  setText('hero-date-range',`${fmtTime(data.range.from)} — ${fmtTime(data.range.to)}`);
  setText('trend-total',fmtNumber(period.operations));
  if(result.warnings?.length)showNotice(result.warnings.filter(x=>!x.startsWith('DEMO')&&!x.startsWith(tr("Operaciones registradas"))).join(' • '));
}
function applyHealth(result){
  const h=result.data.index;status.lastHealth=h;
  setText('health-index',h.complete?`${fmtNumber(h.rows_indexed)} filas · al día`:`${fmtNumber(h.rows_indexed)} filas · parcial`);
  $('health-index').className=h.complete?'ok':'warning';
}
function svgNode(tag,attrs={},text){const n=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [key,val] of Object.entries(attrs))n.setAttribute(key,String(val));if(text!==undefined)n.textContent=String(text);return n}
function renderChart(target,items){
  const host=typeof target==='string'?$(target):target;
  if(!Array.isArray(items)||!items.length){empty(host,tr("Sin operaciones indexadas para este intervalo (verificar cobertura antes de interpretarlo como ausencia de actividad)."));return}
  clear(host);
  const w=900,h=250,left=36,right=13,top=22,bottom=43;
  const width=w-left-right,height=h-top-bottom;
  const points=items.map((d,i)=>({x:left+(items.length===1?width/2:i*width/(items.length-1)),y:top+height-(d.operations/Math.max(1,...items.map(v=>v.operations)))*height,value:d.operations,label:d.label}));
  const max=Math.max(1,...items.map(v=>v.operations));
  const svg=svgNode('svg',{viewBox:`0 0 ${w} ${h}`,preserveAspectRatio:'none',role:'img','aria-label':`Serie temporal: ${items.length} intervalos con operaciones registradas`});
  const defs=svgNode('defs');const gradient=svgNode('linearGradient',{id:`gradient-${host.id}`,x1:'0',y1:'0',x2:'0',y2:'1'});
  gradient.append(svgNode('stop',{offset:'0%','stop-color':'#00e5ff','stop-opacity':'.25'}),svgNode('stop',{offset:'100%','stop-color':'#00e5ff','stop-opacity':'0'}));defs.append(gradient);svg.append(defs);
  for(let i=0;i<=4;i++){
    const y=top+height*i/4;
    svg.append(svgNode('line',{x1:left,x2:w-right,y1:y,y2:y,stroke:'#2c465d','stroke-width':'1','stroke-dasharray':i===4?'0':'4 6',opacity:'.82'}));
    svg.append(svgNode('text',{x:left-9,y:y+4,'text-anchor':'end',fill:'#66829d','font-size':11},fmtNumber(Math.round(max*(1-i/4)))));
  }
  const ticks=Array.from(new Set([0,Math.floor((items.length-1)/4),Math.floor((items.length-1)/2),Math.floor(3*(items.length-1)/4),items.length-1]));
  ticks.forEach(i=>{const p=points[i];const label=p.label.length>13?p.label.slice(0,13):p.label;svg.append(svgNode('text',{x:p.x,y:h-13,'text-anchor':i===0?'start':i===items.length-1?'end':'middle',fill:'#7895b0','font-size':11},label))});
  const coords=points.map((p,i)=>`${i===0?'M':'L'}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(' ');
  const fill=coords+` L${points.at(-1).x.toFixed(1)},${top+height} L${points[0].x.toFixed(1)},${top+height} Z`;
  svg.append(svgNode('path',{d:fill,fill:`url(#gradient-${host.id})`}));
  svg.append(svgNode('path',{d:coords,stroke:'#00e5ff',fill:'none','stroke-width':2.8,'stroke-linejoin':'round','stroke-linecap':'round'}));
  const last=points.at(-1);svg.append(svgNode('circle',{cx:last.x,cy:last.y,r:4.6,fill:'#00e5ff',stroke:'#0c1826','stroke-width':3}));
  host.append(svg);
  const summary=el('div','visually-hidden',`Pico ${fmtNumber(max)} operaciones. ${items.length} intervalos observados.`);host.append(summary);
}
function renderCategories(target,items,interactive=false){
  const host=typeof target==='string'?$(target):target;clear(host);
  if(!items?.length){empty(host,tr("Sin categorías"));return}
  const max=Math.max(1,...items.map(i=>i.operations));
  for(const item of [...items].sort((a,b)=>b.operations-a.operations)){
    const row=el('div','category-row'+(interactive?' actionable':''));
    const label=el('span','category-label',item.kind);
    const bar=el('div','bar-track');const fill=el('div','bar-fill');fill.style.width=(item.operations*100/max).toFixed(1)+'%';bar.append(fill);
    row.append(label,bar,el('span','category-count',fmtNumber(item.operations)));
    row.setAttribute('aria-label',`${item.kind}: ${fmtNumber(item.operations)} operaciones`);
    if(interactive){row.setAttribute('tabindex','0');row.setAttribute('role','button');
      const action=()=>{status.eventFilters={ip:'',kind:item.kind};$('event-kind').value=item.kind;$('event-ip').value='';switchView('events')};
      row.addEventListener('click',action);row.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();action()}})}
    host.append(row);
  }
}
function makeTags(kinds){const box=el('div','kind-wrap');for(const k of kinds)box.append(el('span','kind-tag',k));return box}
function openEvent(item){
  const body=$('dialog-body');clear(body);
  for(const [label,text] of [[tr("Identificador local de evento"),item.id],['Procesado en',fmtTime(item.ts,'full')+` (${status.timezone})`],
      [tr("IP de origen"),item.ip],[tr("Categorías"),item.kinds.join(', ')],['Hallazgos en ventana',String(item.count)],['Ruta sanitizada (solo texto)',item.sample_path]]){
    const row=el('div','dialog-field');row.append(el('label','',label),el('p','mono',text));body.append(row)
  }
  $('event-dialog').showModal();
}
function eventTable(target,items){
  const tbody=$(target);clear(tbody);
  if(!items.length){const tr=el('tr');const td=el('td','empty-row',tr("Sin registros indexados para estos filtros."));td.colSpan=6;tr.append(td);tbody.append(tr);return}
  for(const item of items){
    const tr=el('tr');const t=el('td','mono',fmtTime(item.ts,'full'));
    const ip=el('td','mono ip-text',item.ip);const types=el('td');types.append(makeTags(item.kinds));
    const count=el('td','align-right mono',fmtNumber(item.count));const path=el('td');path.append(el('span','path-text',item.sample_path));
    const action=el('td');const btn=el('button','row-detail','Detalle');btn.type='button';btn.setAttribute('aria-label',`Ver detalle de ${item.ip}, ${fmtTime(item.ts)}`);btn.addEventListener('click',()=>openEvent(item));action.append(btn);
    tr.append(t,ip,types,count,path,action);tbody.append(tr)
  }
}
async function loadDashboard(force){
  if(status.loading)return;status.loading=true;
  if(status.role!=='viewer'){geoInit();loadGeo();}else empty($('geo-command-host'),'Geographic details require analyst access / Requiere rol analista');
  try{
    const range=timeRange();
    const [overview,health,series,categories,events,services] = await Promise.allSettled([
      api('/overview',range),api('/health'),api('/series',{...range,bucket:status.range==='24h'?'hour':'day'}),
      api('/categories',range),status.role==='viewer'?Promise.resolve(null):api('/events',{...range,limit:8}),status.role==='viewer'?Promise.resolve(null):api('/services')]);
    const all=[overview,health,series,categories,events,services];
    const error=all.find(x=>x.status==='rejected');if(error)showNotice(error.reason.message);
    if(overview.status==='fulfilled')applyOverview(overview.value);
    if(health.status==='fulfilled')applyHealth(health.value);
    if(series.status==='fulfilled'){
      status.lastSeries=series.value.data.items;renderChart('hero-chart',status.lastSeries);renderChart('trend-chart',status.lastSeries);
      setText('hero-chart-total',`${fmtNumber(status.lastSeries.length)} buckets`);
      setText('hero-granularity',status.range==='24h'?tr("EVENTOS / HORA"):tr("EVENTOS / DÍA"));
    }
    if(categories.status==='fulfilled'){status.lastCategories=categories.value.data.items;renderCategories('category-bars',status.lastCategories,true)}
    if(events.status==='fulfilled'&&events.value){eventTable('feed-rows',events.value.data.items);setText('feed-count',`${events.value.data.items.length} últimos mostrados`);setText('observed-at',`Observado: ${fmtTime(events.value.observed_at)}`)}
    if(services.status==='fulfilled'&&services.value){const daily=services.value.data.units['vektor-daily-report.timer'];
      setText('health-daily',daily.available?daily.status:tr("No verificable"));$('health-daily').className=daily.available&&daily.status==='active'?'ok':'';
    }
  }catch(error){showNotice(error.message)}finally{status.loading=false}
}
async function loadEvents(reset=false){
  if(reset){status.eventsCursor=null;status.eventsPage=0;status.listRange=timeRange()}
  const p={...(status.listRange||timeRange()),...status.eventFilters,limit:25,cursor:status.eventsCursor};
  try{const result=await api('/events',p);status.eventsCursor=result.data.next_cursor;status.eventsPage+=result.data.items.length;
    if(reset||status.eventsPage===result.data.items.length)eventTable('events-rows',result.data.items);
    else appendEvents(result.data.items);
    setText('events-page-label',`${fmtNumber(status.eventsPage)} eventos cargados · orden estable por timestamp e ID`);
    $('events-more').disabled=!status.eventsCursor;
  }catch(error){if(reset)eventTable('events-rows',[]);toast(error.message)}
}
function appendEvents(items){const buffer=el('tbody');
  // Share the exact same safe row renderer by using the temporary host.
  const actual=$('events-rows');const prior=Array.from(actual.children);
  eventTable('events-rows',items);const added=Array.from(actual.children);actual.replaceChildren(...prior,...added);
}
$('apply-event-filters').addEventListener('click',()=>{
  status.eventFilters={ip:$('event-ip').value.trim(),kind:$('event-kind').value};loadEvents(true)
});
$('reset-event-filters').addEventListener('click',()=>{$('event-ip').value='';$('event-kind').value='';status.eventFilters={ip:'',kind:''};loadEvents(true)});
$('event-ip').addEventListener('keydown',e=>{if(e.key==='Enter')$('apply-event-filters').click()});
$('events-more').addEventListener('click',()=>loadEvents(false));
function inventoryTable(items,append){
  const tbody=$('inventory-rows');if(!append)clear(tbody);
  if(!items.length&&!append){const r=el('tr'),cell=el('td','empty-row',tr("Sin IPs para esta búsqueda"));cell.colSpan=5;r.append(cell);tbody.append(r);return}
  for(const item of items){const row=el('tr');
    row.append(el('td','mono ip-text',item.ip),el('td','mono',fmtTime(item.first_seen_indexed_at)),
      el('td','mono',fmtTime(item.last_seen_indexed_at)),el('td','align-right mono',fmtNumber(item.operations_indexed)),
      el('td','',item.firewall_reconciled?'Verificado':tr("No reconciliado")));
    tbody.append(row)
  }
}
async function loadInventory(reset=false){
  if(reset){status.inventoryCursor=null;status.inventoryPage=0}
  try{const result=await api('/blocked-ips',{q:status.inventoryQuery,limit:25,cursor:status.inventoryCursor});
    inventoryTable(result.data.items,Boolean(!reset&&status.inventoryPage));status.inventoryCursor=result.data.next_cursor;
    status.inventoryPage+=result.data.items.length;
    setText('inventory-page-label',`${fmtNumber(status.inventoryPage)} de ${fmtNumber(result.data.total_matching)} IPs coincidentes`);
    $('inventory-more').disabled=!result.data.next_cursor;
  }catch(e){toast(e.message);if(reset)inventoryTable([],false)}
}
$('inventory-apply').addEventListener('click',()=>{status.inventoryQuery=$('inventory-search').value.trim();loadInventory(true)});
$('inventory-search').addEventListener('keydown',e=>{if(e.key==='Enter')$('inventory-apply').click()});
$('inventory-more').addEventListener('click',()=>loadInventory(false));
async function loadTrends(){
  try{
    const range=timeRange();const [series,categories,overview]=await Promise.all([
      api('/series',{...range,bucket:$('trend-bucket').value}),api('/categories',range),api('/overview',range)]);
    renderChart('detail-chart',series.data.items);renderCategories('detail-categories',categories.data.items,true);
    const host=$('top-ip-list');clear(host);
    for(const item of overview.data.top_ips){const row=el('div','top-ip-row');row.append(el('span','mono',item.ip),el('strong','',`${fmtNumber(item.operations)} ops`));host.append(row)}
    if(!overview.data.top_ips.length)empty(host,tr("No hay orígenes en este intervalo"));
  }catch(error){toast(error.message)}
}
$('trend-bucket').addEventListener('change',loadTrends);
function panel(label,headline,note,level='neutral'){
  const p=el('article','panel');p.append(el('div','panel-overline',label),el('div','signal-status '+(level==='good'?'good':level==='bad'?'bad':level==='warn'?'warn':''),headline),el('div','signal-sub',note));return p
}
async function loadOperations(){
  try{
    const result=await api('/services');const d=result.data;const host=$('operation-cards');clear(host);
    for(const [key,label] of [['vektor.service',tr("Daemon VEKTOR")],['vektor-daily-report.timer',tr("Timer diario")],
      ['vektor-hourly-report.timer','Timer horario'],['vektor-daily-report.service',tr("Servicio de reporte")]]){
      const unit=d.units[key];const labelStatus=unit.available?unit.status:tr("No verificable");
      const level=unit.available?unit.status==='active'?'good':'warn':'neutral';
      host.append(panel(label.toUpperCase(),labelStatus,
        unit.available?`Subestado: ${unit.substate||'—'} · resultado: ${unit.result||'—'}`:tr("No existe consulta systemd verificada en este entorno"),level))
    }
    host.append(panel('LAST SUCCESS / INFERRED',relativeTime(d.last_success_inferred_at),
      d.last_success_inferred_at?fmtTime(d.last_success_inferred_at,'full'):tr("El último scan exitoso no se puede determinar sin logs"),'warn'));
    host.append(panel('RECENT SCAN ERRORS',d.scan_errors_in_recent_log_sample===null?'Desconocido':fmtNumber(d.scan_errors_in_recent_log_sample),
      tr("Solo mensajes reconocidos dentro de una muestra reciente; no es conteo histórico.")));
    const list=$('diagnostic-list');clear(list);
    if(!['operator','administrator'].includes(status.role)){empty(list,tr("Este detalle requiere rol operador."));return}
    const logs=await api('/diagnostics',{limit:30});
    for(const item of logs.data.items){const row=el('div','diagnostic-item');
      row.append(el('time','mono',fmtTime(item.ts,'full')),el('span','',item.message));list.append(row)}
    if(!logs.data.items.length)empty(list,tr("No hay eventos de ciclo reconocidos en el extracto de log."));
  }catch(error){toast(error.message)}
}
async function loadNotifications(){
  try{const res=await api('/notification-policy');const d=res.data;const host=$('policy-cards');clear(host);
    const real=d.realtime.verified?(d.realtime.enabled?'Habilitado':'Deshabilitado'):tr("No verificado");
    host.append(panel('REAL-TIME ALERTS',real,d.realtime.verified?'Valor de drop-in configurado; puede diferir del entorno de un proceso ya iniciado.':tr("No existe una política de notificación configurada."),real==='Deshabilitado'?'good':'warn'));
    host.append(panel('HOURLY REPORT',d.hourly.verified?(d.hourly.active?tr("Activo"):'Inactivo'):tr("No verificado"),
      tr("No hay temporizador configurado en la edición universal."),d.hourly.verified?'good':'warn'));
    host.append(panel('DAILY REPORT',d.daily.verified?(d.daily.active?tr("Activo"):'Inactivo'):tr("No verificado"),
      tr("No se configura un temporizador de informes en la edición universal."),d.daily.verified?'good':'warn'));
    setText('policy-drift',d.historical_policy_drift.description+' Observación histórica documentada al '+d.documented_as_of+'. No se ha ejecutado envío ni verificado su recepción.');
  }catch(error){toast(error.message)}
}
async function loadQuality(){
  try{const res=await api('/quality');const d=res.data;const host=$('quality-cards');clear(host);
    host.append(panel('INDEX / TOTAL',fmtNumber(d.rows_indexed),tr("Operaciones indexadas localmente (todas las generaciones).")));
    host.append(panel('INDEX COMPLETENESS',d.fully_indexed?tr("Completo"):tr("Parcial"),
      `${fmtNumber(d.offset_bytes)} de ${fmtNumber(d.file_bytes_at_sync)} bytes consumidos`,d.fully_indexed?'good':'warn'));
    host.append(panel('INVALID JSONL ROWS',fmtNumber(d.invalid_rows),tr("Líneas completas descartadas por validación."),d.invalid_rows?'warn':'good'));
    host.append(panel('PENDING PARTIAL LINE',`${fmtNumber(d.partial_line_bytes)} bytes`,tr("Cola incompleta conservada hasta próximo ciclo.")));
    host.append(panel('HISTORICAL STATE',d.historical_inventory_available?tr("Disponible"):tr("No disponible"),
      tr("Archivo state.json de VEKTOR sin reconciliación con firewall."),d.historical_inventory_available?'good':'warn'));
    host.append(panel('GEOLOCATION', d.geolocation.available?tr("Base local"):tr("No verificada"),d.geolocation.reason,d.geolocation.available?'good':'warn'));
  }catch(error){toast(error.message)}
}
async function refreshCurrent(force){
  if(!$('login-screen').hidden || status.loading)return;
  switch(status.view){case 'command':return loadDashboard(force);case 'geo':geoInit();return loadGeo();case 'events':return loadEvents(true);
    case 'inventory':return loadInventory(true);case 'trends':return loadTrends();case 'operations':return loadOperations();
    case 'notifications':return loadNotifications();case 'quality':return loadQuality();}
}
/* Local canvas map: vector Natural Earth, no remote tiles or external requests. */
const geoUI={data:null,world:null,layer:'arcs',metric:'operations',zoom:1,dx:0,dy:0,hit:[],seq:0,interval:null,replay:false,baseRange:null,frames:[],filter:'',mapReady:false,drag:null,low:false,gpu:null};
async function populateGeoSelectors(){
 for(const [id,endpoint] of [['geo-source','/sources'],['geo-target','/targets']]){
  try{const {data}=await api(endpoint),sel=$(id),prev=sel.value;sel.replaceChildren(new Option(tr("Todos / All"),''));for(const x of data.items)sel.add(new Option(x.label||x.id,x.id));if([...sel.options].some(x=>x.value===prev))sel.value=prev;}catch{}
 }
}
function geoInit(){
 if(geoUI.mapReady)return;geoUI.mapReady=true;
 $('geo-command-host').append($('geo-template').content.cloneNode(true));
 const c=$('geo-canvas');
 installDualEngine();
 $('geo-low').onclick=()=>{geoUI.low=!geoUI.low;$('geo-low').setAttribute('aria-pressed',String(geoUI.low));geoDraw()};
 $('geo-gl').addEventListener('webglcontextlost',e=>{e.preventDefault();geoUI.gpu=false;geoDraw()});$('geo-gl').addEventListener('webglcontextrestored',()=>{geoUI.gpu=null;geoDraw()});
 fetch('/assets/world.geojson').then(r=>r.json()).then(w=>{geoUI.world=w;geoDraw()}).catch(()=>setText('geo-map-note',tr("Cartografía local no disponible. Utilice rankings y tabla.")));
 new ResizeObserver(()=>geoDraw()).observe($('map-stage'));
 document.querySelectorAll('[data-layer]').forEach(b=>b.onclick=()=>{geoUI.layer=b.dataset.layer;document.querySelectorAll('[data-layer]').forEach(x=>{x.classList.toggle('selected',x===b);x.setAttribute('aria-pressed',String(x===b))});geoRender()});
 $('geo-metric').onchange=()=>{geoUI.metric=$('geo-metric').value;geoRender()};
 for(const id of ['geo-country','geo-kind','geo-source','geo-target'])$(id).onchange=()=>{geoStop();loadGeo()};
 $('geo-clear').onclick=()=>{$('geo-country').value='';$('geo-kind').value='';$('geo-source').value='';$('geo-target').value='';geoStop();loadGeo()};
 const zoom=delta=>{geoUI.zoom=Math.max(1,Math.min(16,geoUI.zoom*delta));geoDraw();loadGeo(true)};
 $('geo-target-focus').onclick=()=>{const t=geoUI.data?.target;if(!VektorGlobe.valid(t)){toast(tr("Destino no configurado"));return}if(dual.mode==='globe'&&dual.globe){dual.globe.yaw=t.longitude*Math.PI/180;dual.globe.pitch=t.latitude*Math.PI/180;dual.globe.zoom=1;geoDraw()}else{const c=$('geo-canvas');const k=Math.min(c.clientWidth/360,c.clientHeight/165)*geoUI.zoom;geoUI.dx=-t.longitude*k;geoUI.dy=(t.latitude-7)*k;geoDraw();loadGeo(true)}};
 $('geo-in').onclick=()=>zoom(1.5);$('geo-out').onclick=()=>zoom(1/1.5);$('geo-reset').onclick=()=>{geoUI.zoom=1;geoUI.dx=0;geoUI.dy=0;geoDraw();loadGeo(true)};
 c.onwheel=e=>{if(!e.ctrlKey)return;e.preventDefault();zoom(e.deltaY<0?1.3:1/1.3)};
 c.onpointerdown=e=>{geoUI.drag={x:e.clientX,y:e.clientY,dx:geoUI.dx,dy:geoUI.dy,moved:false};c.setPointerCapture(e.pointerId)};
 c.onpointermove=e=>{let d=geoUI.drag;if(d){const x=e.clientX-d.x,y=e.clientY-d.y;if(Math.abs(x)+Math.abs(y)>4)d.moved=true;if(d.moved){geoUI.dx=d.dx+x;geoUI.dy=d.dy+y;geoDraw();return}} const p=geoPick(e);const t=$('geo-tooltip');t.hidden=!p;if(p){t.textContent=`${p.ip||p.country_code||'Agrupación'} · ${fmtNumber(p.operations)} operaciones · ${fmtNumber(p.unique_ips)} IP`;t.style.left=Math.min(e.offsetX+12,c.clientWidth-170)+'px';t.style.top=Math.max(35,e.offsetY-34)+'px'}};
 c.onpointerup=e=>{let d=geoUI.drag;geoUI.drag=null;if(!d?.moved){const p=geoPick(e);if(p?.ip)geoDetail(p.ip);else if(p?.country_code)geoFilter(p.country_code)}else loadGeo(true)};c.onpointercancel=()=>geoUI.drag=null;c.onpointerleave=()=>$('geo-tooltip').hidden=true;
 c.onkeydown=e=>{if(['+','-','ArrowLeft','ArrowRight','ArrowUp','ArrowDown'].includes(e.key)){e.preventDefault();if(e.key==='+')zoom(1.5);else if(e.key==='-')zoom(1/1.5);else{geoUI.dx+=e.key==='ArrowLeft'?35:e.key==='ArrowRight'?-35:0;geoUI.dy+=e.key==='ArrowUp'?35:e.key==='ArrowDown'?-35:0;geoDraw()}}};
 $('geo-wall').onclick=async()=>{if(document.fullscreenElement){await document.exitFullscreen();return}try{await $('geo-map-panel').requestFullscreen()}catch{toast(tr("Pantalla completa no disponible"))}};
 $('geo-play').onclick=()=>{if(geoUI.interval){clearInterval(geoUI.interval);geoUI.interval=null;setText('geo-play',tr("▷ Reproducir"));return}if(!geoUI.frames.length)return;if(!geoUI.replay){geoUI.baseRange=timeRange();geoUI.replay=true;$('geo-timeline').value=0;geoFrame(0)}setText('geo-play',tr("Ⅱ Pausar"));geoUI.interval=setInterval(()=>{if(document.hidden)return;let n=Number($('geo-timeline').value)+1;if(n>=geoUI.frames.length){clearInterval(geoUI.interval);geoUI.interval=null;setText('geo-play',tr("▷ Reproducir"));return}$('geo-timeline').value=n;geoFrame(n)},Number($('geo-speed').value))};
 $('geo-timeline').oninput=()=>{if(!geoUI.replay){geoUI.replay=true;geoUI.baseRange=timeRange()}geoFrame(Number($('geo-timeline').value))};$('geo-exit-replay').onclick=()=>{geoStop();loadGeo()};
 $('geo-close').onclick=()=>$('geo-dialog').close();
}
function geoStop(){clearInterval(geoUI.interval);geoUI.interval=null;geoUI.replay=false;geoUI.baseRange=null;setText('geo-play',tr("▷ Reproducir"));clearMotion()}
function geoFrame(n){const f=geoUI.frames[n];if(!f)return;clearMotion();setText('geo-time-label','REPRODUCCIÓN HISTÓRICA · '+fmtTime(f.bucket,'full')+' · 1 hora UTC');loadGeo(false,{'from':new Date(Math.max(new Date(f.bucket).getTime(),new Date(geoUI.baseRange.from).getTime())).toISOString(),'to':new Date(Math.min(new Date(f.bucket).getTime()+3600000,new Date(geoUI.baseRange.to).getTime())).toISOString(),'tz':status.timezone})}
function geoFilter(code){const s=$('geo-country');if(!Array.from(s.options).some(x=>x.value===code)){const o=el('option','',code);o.value=code;s.append(o)}s.value=code;geoStop();loadGeo()}
function geoPick(e){const r=$('geo-canvas').getBoundingClientRect(),x=e.clientX-r.left,y=e.clientY-r.top;let p=geoUI.hit.findLast(h=>Math.hypot(h.x-x,h.y-y)<h.r+8);if(p)return p.data;if(geoUI.layer==='country'&&geoUI.countryPaths){const ctx=$('geo-canvas').getContext('2d');for(const a of geoUI.countryPaths){if(ctx.isPointInPath(a.path,x*geoUI.dpr,y*geoUI.dpr,'evenodd'))return a.data}}return null}
function geoGPU(w,h,dpr,points){
 const canvas=$('geo-gl');if(!canvas)return false;
 if(geoUI.low||geoUI.gpu===false){canvas.hidden=true;return false}
 try{if(!geoUI.gpu){const gl=canvas.getContext('webgl',{alpha:true,premultipliedAlpha:false,antialias:false});if(!gl)throw Error(tr("WebGL no disponible"));
 const shader=(type,source)=>{const sh=gl.createShader(type);gl.shaderSource(sh,source);gl.compileShader(sh);if(!gl.getShaderParameter(sh,gl.COMPILE_STATUS))throw Error('shader');return sh};
 const vs=shader(gl.VERTEX_SHADER,'attribute vec3 p; void main(){gl_Position=vec4(p.xy,0.0,1.0);gl_PointSize=p.z;}');
 const fs=shader(gl.FRAGMENT_SHADER,'precision mediump float; uniform float heat; void main(){float d=length(gl_PointCoord-vec2(0.5))*2.0;float a=max(0.0,1.0-d);a=a*a;vec3 col=mix(vec3(0.0,0.83,1.0),vec3(0.55,0.36,0.96),heat);gl_FragColor=vec4(col,a*0.75);}');
 const program=gl.createProgram();gl.attachShader(program,vs);gl.attachShader(program,fs);gl.linkProgram(program);if(!gl.getProgramParameter(program,gl.LINK_STATUS))throw Error('link');gl.deleteShader(vs);gl.deleteShader(fs);geoUI.gpu={gl,program,buffer:gl.createBuffer(),attr:gl.getAttribLocation(program,'p'),heat:gl.getUniformLocation(program,'heat')};}
 const {gl,program,buffer,attr,heat}=geoUI.gpu;if(gl.isContextLost())throw Error('context lost');canvas.hidden=false;const cw=Math.round(w*dpr),ch=Math.round(h*dpr);if(canvas.width!==cw||canvas.height!==ch){canvas.width=cw;canvas.height=ch}gl.viewport(0,0,cw,ch);gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT);gl.enable(gl.BLEND);gl.blendFunc(gl.SRC_ALPHA,gl.ONE_MINUS_SRC_ALPHA);gl.useProgram(program);gl.uniform1f(heat,geoUI.layer==='heat'?1:0);gl.bindBuffer(gl.ARRAY_BUFFER,buffer);gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(points.flatMap(p=>[2*p.x/w-1,1-2*p.y/h,p.r*dpr*2])),gl.DYNAMIC_DRAW);gl.enableVertexAttribArray(attr);gl.vertexAttribPointer(attr,3,gl.FLOAT,false,0,0);gl.drawArrays(gl.POINTS,0,points.length);return true;
 }catch(e){canvas.hidden=true;geoUI.gpu=false;return false}}
// The same quadratic geometry drives static arcs and live particles.
function tacticalCurves(ax,ay,bx,by,worldWidth,height){
 if(![ax,ay,bx,by,worldWidth,height].every(Number.isFinite)||worldWidth<=0)return [];
 // Shortest longitudinal wrap; translated copies are clipped to the canonical map.
 const dx=((bx-ax+worldWidth/2)%worldWidth+worldWidth)%worldWidth-worldWidth/2;
 const tx=ax+dx,dy=by-ay,dist=Math.hypot(dx,dy);if(dist<1e-8)return [];
 const lift=Math.min(height*.28,Math.max(12,dist*.18));
 const c={ax,ay,bx:tx,by,cx:(ax+tx)/2+Math.sign(dx||1)*Math.min(24,Math.abs(dy)*.08),cy:Math.min(ay,by)-lift};
 return [-worldWidth,0,worldWidth].map(o=>({...c,ax:c.ax+o,bx:c.bx+o,cx:c.cx+o}));
}
function tacticalPoint(c,t){const u=1-t;return [u*u*c.ax+2*u*t*c.cx+t*t*c.bx,u*u*c.ay+2*u*t*c.cy+t*t*c.by]}
function drawTacticalArc(ctx,ax,ay,bx,by,width,height,color,low){for(const c of tacticalCurves(ax,ay,bx,by,width,height)){ctx.save();ctx.lineCap='round';ctx.lineJoin='round';ctx.globalCompositeOperation='screen';ctx.strokeStyle=color;ctx.beginPath();ctx.moveTo(c.ax,c.ay);ctx.quadraticCurveTo(c.cx,c.cy,c.bx,c.by);for(const [alpha,line] of (low?[[.25,2],[.9,1]]:[[.12,7],[.30,3.5],[.9,1.2]])){ctx.globalAlpha=alpha;ctx.lineWidth=line;ctx.stroke()}ctx.restore()}}
function geoDraw2D(){
 const c=$('geo-canvas');if(!c||!c.clientWidth||!geoUI.world)return;const w=c.clientWidth,h=c.clientHeight,dpr=Math.min(devicePixelRatio||1,2);geoUI.dpr=dpr;c.width=Math.round(w*dpr);c.height=Math.round(h*dpr);const ctx=c.getContext('2d');ctx.scale(dpr,dpr);const zoom=geoUI.zoom, scale=Math.min(w/360,h/165)*zoom;
 const xy=(lon,lat)=>[w/2+lon*scale+geoUI.dx,h/2-(lat-7)*scale+geoUI.dy];
 ctx.fillStyle='#050a13';ctx.fillRect(0,0,w,h);const grad=ctx.createRadialGradient(w*.5,h*.45,0,w*.5,h*.45,w*.65);grad.addColorStop(0,'#0c2032');grad.addColorStop(1,'#050a13');ctx.fillStyle=grad;ctx.fillRect(0,0,w,h);
 ctx.strokeStyle='#152b3d';ctx.lineWidth=.6;for(let lon=-180;lon<=180;lon+=30){let a=xy(lon,-80),b=xy(lon,85);ctx.beginPath();ctx.moveTo(...a);ctx.lineTo(...b);ctx.stroke()}for(let lat=-60;lat<=90;lat+=30){let a=xy(-180,lat),b=xy(180,lat);ctx.beginPath();ctx.moveTo(...a);ctx.lineTo(...b);ctx.stroke()}
 const d=geoUI.data,metric=geoUI.metric,counts=new Map((d?.countries||[]).map(x=>[x.country_code,x]));const max=Math.max(1,...Array.from(counts.values(),x=>x[metric]));geoUI.countryPaths=[];
 for(const f of geoUI.world.features){if(f.properties.name==='Antarctica')continue;const path=new Path2D();const polys=f.geometry.type==='Polygon'?[f.geometry.coordinates]:f.geometry.coordinates;for(const poly of polys)for(const ring of poly){ring.forEach((p,i)=>{const v=xy(...p);i?path.lineTo(...v):path.moveTo(...v)});path.closePath()}const val=counts.get(f.properties.iso2);let fill='#152a3b';if(geoUI.layer==='country'&&val){const t=Math.sqrt(val[metric]/max);fill=`rgb(${Math.round(19+5*t)},${Math.round(52+135*t)},${Math.round(73+139*t)})`}ctx.fillStyle=fill;ctx.strokeStyle=$('geo-country').value&&f.properties.iso2===$('geo-country').value?'#00e5ff':'#355069';ctx.lineWidth=.55;ctx.fill(path,'evenodd');ctx.stroke(path);if(val)geoUI.countryPaths.push({path,data:val})}
 geoUI.hit=[];const pts=d?.points||[];const peak=Math.max(1,...pts.map(p=>p[metric]));const target=d?.target;
 if(geoUI.layer==='arcs'&&VektorGlobe.valid(target)){ctx.save();ctx.beginPath();ctx.rect(xy(-180,0)[0],0,360*scale,h);ctx.clip();const t=xy(target.longitude,target.latitude);for(const [i,p] of pts.slice(0,140).entries()){if(!VektorGlobe.valid(p))continue;const [sx,sy]=xy(p.longitude,p.latitude);const color=i%3===0?'#f044d4':i%3===1?'#00e5ff':'#8b5cf6';drawTacticalArc(ctx,sx,sy,t[0],t[1],360*scale,h,color,geoUI.low)}ctx.restore();ctx.strokeStyle='#37e6a0';ctx.lineWidth=1.5;ctx.beginPath();ctx.arc(...t,9,0,Math.PI*2);ctx.stroke();ctx.fillStyle='#c0faff';ctx.beginPath();ctx.arc(...t,3,0,Math.PI*2);ctx.fill();ctx.font='11px system-ui';ctx.fillText(target.label,t[0]+13,t[1]+4)}
 const glowPoints=geoUI.layer==='country'?[]:pts.map(p=>{const [x,y]=xy(p.longitude,p.latitude);return {x,y,r:(3+7*Math.sqrt(p[metric]/peak))*(geoUI.layer==='heat'?4:2.6)}});const gpu=geoGPU(w,h,dpr,glowPoints);
 if(geoUI.layer!=='country')for(const p of pts){const [x,y]=xy(p.longitude,p.latitude);if(x<0||y<0||x>w||y>h)continue;const r=3+7*Math.sqrt(p[metric]/peak);const radius=geoUI.layer==='heat'?r*4:r*2.6;const g=ctx.createRadialGradient(x,y,0,x,y,radius);g.addColorStop(0,geoUI.layer==='heat'?'#8b5cf6c0':'#00e5ffbb');g.addColorStop(.4,'#00b9ff4a');g.addColorStop(1,'#00b9ff00');if(!gpu&&!geoUI.low){ctx.fillStyle=g;ctx.beginPath();ctx.arc(x,y,radius,0,Math.PI*2);ctx.fill()}else if(geoUI.low&&geoUI.layer==='heat'){ctx.fillStyle='#00b9ff44';ctx.beginPath();ctx.arc(x,y,radius,0,Math.PI*2);ctx.fill()}if(geoUI.layer!=='heat'){ctx.strokeStyle='#00e5ffaa';ctx.lineWidth=1;ctx.beginPath();ctx.arc(x,y,r,0,Math.PI*2);ctx.stroke();ctx.fillStyle='#d0faff';ctx.beginPath();ctx.arc(x,y,2.5,0,Math.PI*2);ctx.fill()}geoUI.hit.push({x,y,r,data:p})}
 setText('geo-scale',zoom.toFixed(1)+'×');$('geo-canvas').dataset.renderer=gpu?'webgl-glow':'canvas';setText('geo-legend-text',geoUI.layer==='country'?'Países · '+(metric==='operations'?tr("operaciones"):tr("IP únicas")): 'Intensidad · '+(metric==='operations'?tr("operaciones"):tr("IP únicas")));}
function geoRanking(id,items,label,action){const host=$(id);if(!host)return;host.replaceChildren();if(!items.length){host.append(el('p','geo-note',tr("Sin resolución disponible")));return}const max=Math.max(1,...items.map(x=>x[geoUI.metric]??x.operations));for(const x of [...items].sort((a,b)=>(b[geoUI.metric]??b.operations)-(a[geoUI.metric]??a.operations)).slice(0,8)){const b=el('button','geo-rank-row');b.type='button';const top=el('span','geo-rank-top');top.append(el('span','',label(x)),el('strong','',fmtNumber(x[geoUI.metric]??x.operations)));const track=el('span','geo-rank-track'),fill=el('span','geo-rank-fill');fill.style.width=(100*(x[geoUI.metric]??x.operations)/max)+'%';track.append(fill);b.append(top,track);if(action)b.onclick=()=>action(x);else b.disabled=true;host.append(b)}}
function geoRender(){const d=geoUI.data;if(!d)return;const s=d.summary;setText('geo-countries',fmtNumber(s.countries));setText('geo-coverage',s.coverage_pct==null?'—':s.coverage_pct+'%');setText('geo-operations',fmtNumber(s.operations));setText('geo-ips',fmtNumber(s.unique_ips));setText('geo-status',({demo:tr("DEMO SINTÉTICA"),geoip_not_configured:tr("GEOIP NO CONFIGURADO"),enrichment_pending:'ENRIQUECIENDO',available:'BASE LOCAL',partial:'COBERTURA PARCIAL',degraded:'DEGRADADO',empty:tr("SIN EVENTOS")})[d.geo_status]||d.geo_status);setText('geo-target-label',d.target?(d.source==='synthetic'?tr("DESTINO DE PRUEBA"):'DESTINO · '+d.target.label):tr("Destino no configurado"));setText('geo-quality',`${fmtNumber(s.located_ips)} / ${fmtNumber(s.unique_ips)} IP con país · ${fmtNumber(s.pending_ips)} pendientes · ${fmtNumber(s.coordinate_ips)} con coordenadas · ${fmtNumber(s.asn_ips)} con ASN · versión ${d.version}${d.warnings.length?' · '+d.warnings.join(' · '):''}`);setText('geo-map-note',(d.source==='synthetic'?tr("Ubicaciones y ASN ficticios de prueba. "):d.geo_status==='geoip_not_configured'?tr("Falta base GeoIP autorizada; no se infieren orígenes. "):tr("Ubicaciones aproximadas de IP, no atribución. "))+(geoUI.layer==='arcs'?(d.target?tr("Arcos conceptuales, no rutas reales. "):tr("Destino no configurado; sin arcos. ")):'')+(d.points_capped||d.points.length>(dual.mode==='globe'?180:140)?tr("Representación limitada por presupuesto gráfico. "):'')+'Cartografía: Natural Earth. '+(d.source==='synthetic'?'':'GeoLite Data created by MaxMind, www.maxmind.com.'));
 const sel=$('geo-country');if(!sel.value){sel.replaceChildren(new Option(tr("Todos"),''));for(const x of d.countries)sel.add(new Option(x.country_name||x.country_code,x.country_code))}geoRanking('geo-ranking',d.countries,x=>x.country_name||x.country_code,x=>geoFilter(x.country_code));geoRanking('geo-asn',d.asn,x=>'AS'+x.asn+' · '+(x.asn_organization||'—'));
 const feed=$('geo-feed');feed.replaceChildren();for(const e of d.events){const tr=el('tr');const ip=el('button','row-detail',e.ip);ip.onclick=()=>geoDetail(e.ip);const ipCell=el('td');ipCell.append(ip);const kinds=el('td');kinds.append(makeTags(e.kinds));tr.append(el('td','mono',fmtTime(e.ts)),ipCell,el('td','', [e.country_name,e.city].filter(Boolean).join(' / ')||'Sin resolución'),el('td','mono',e.asn?'AS'+e.asn:'—'),kinds,el('td','mono',fmtNumber(e.count)));feed.append(tr)}if(!d.events.length){const tr=el('tr');const td=el('td','empty-row',tr("Sin operaciones para este filtro"));td.colSpan=6;tr.append(td);feed.append(tr)}
 const deep=$('geo-deep-grid');deep.replaceChildren();const temporal=el('article','panel geo-temporal');temporal.append(el('div','panel-overline',tr("ACTIVIDAD DEL FILTRO")),el('h2','',tr("Operaciones por hora")));const plot=el('div','plot-area plot-large');plot.id='geo-temporal-chart';temporal.append(plot);deep.append(temporal);renderChart('geo-temporal-chart',d.timeline.map(t=>({...t,label:fmtTime(t.bucket)}))); for(const [id,title,items,label,action] of [['geo-regions','Regiones',d.regions,x=>x.region],['geo-cities','Ciudades',d.cities,x=>x.city],['geo-continents','Continentes',d.continents,x=>({AF:tr("África"),AS:'Asia',EU:'Europa',NA:tr("Norteamérica"),SA:tr("Sudamérica"),OC:tr("Oceanía")})[x.continent]||x.continent],['geo-recurring','IPs recurrentes',d.ips,x=>x.ip,x=>geoDetail(x.ip)],['geo-categories',tr("Categorías del filtro"),d.categories,x=>x.kind],['geo-classes',tr("Clasificación y resolución"),d.classes,x=>[x.ip_class,x.status].filter(Boolean).join(' / ')||'Pendiente']]){const a=el('article','panel');a.append(el('div','panel-overline','GEOGRAPHIC ANALYTICS'),el('h2','',title));const h=el('div','geo-ranking');h.id=id;a.append(h);deep.append(a);geoRanking(id,items,label,action)}geoDraw()}
function geoBBox(){const c=$('geo-canvas'),w=c.clientWidth,h=c.clientHeight,k=Math.min(w/360,h/165)*geoUI.zoom;if(!k)return '-180,-90,180,90';const clamp=(v,a,b)=>Math.max(a,Math.min(b,v));return [clamp((-w/2-geoUI.dx)/k,-180,180),clamp(7+(-h/2+geoUI.dy)/k,-90,90),clamp((w/2-geoUI.dx)/k,-180,180),clamp(7+(h/2+geoUI.dy)/k,-90,90)].join(',')}
async function loadGeo(spatialOnly=false,override=null){if(!geoUI.mapReady)return;if(geoUI.replay&&!override)return;const seq=++geoUI.seq;const range=override||timeRange();try{await populateGeoSelectors();if(seq!==geoUI.seq)return;const res=await api('/geo/overview',{...range,source_id:$('geo-source').value,target_id:$('geo-target').value,country:$('geo-country').value,kind:$('geo-kind').value,zoom:dual.mode==='globe'?1:geoUI.zoom,...(dual.mode==='map'&&geoUI.zoom>1?{bbox:geoBBox()}: {})});if(seq!==geoUI.seq)return;geoUI.data=res.data;if(!override){geoUI.frames=res.data.timeline;$('geo-timeline').max=Math.max(0,geoUI.frames.length-1);$('geo-timeline').value=0;setText('geo-time-label','Vista del período seleccionado · '+geoUI.frames.length+' horas con operaciones')}setText('geo-observed','Observado '+fmtTime(res.observed_at));geoRender()}catch(e){if(seq!==geoUI.seq)return;geoUI.data=null;clearMotion();setText('geo-target-label',tr("Destino no disponible"));geoDraw();setText('geo-status',tr("NO DISPONIBLE"));setText('geo-map-note',e.message);for(const id of ['geo-countries','geo-coverage','geo-operations','geo-ips'])setText(id,'—');$('geo-feed').replaceChildren();$('geo-ranking').replaceChildren();$('geo-asn').replaceChildren();$('geo-deep-grid').replaceChildren();setText('geo-quality',tr("No disponible"))}}
async function geoDetail(ip){const dialog=$('geo-dialog');setText('geo-dialog-title',ip);const host=$('geo-dialog-body');host.replaceChildren(el('p','geo-note',tr("Consultando índice local…")));dialog.showModal();try{const {data:d}=await api('/geo/ip/'+encodeURIComponent(ip));const g=d.geo||{};host.replaceChildren();for(const [k,v] of [[tr("Estado"),g.status||d.ip_class],[tr("Ubicación"),[g.country_name,g.region,g.city].filter(Boolean).join(' / ')||'Sin resolución'],['ASN',g.asn?'AS'+g.asn+' · '+(g.asn_organization||''):'—'],[tr("Radio de precisión"),g.accuracy_radius_km!=null?g.accuracy_radius_km+' km':tr("No disponible")],[tr("Operaciones históricas"),fmtNumber(d.history.operations)],[tr("Primera / última"),fmtTime(d.history.first_seen,'full')+' / '+fmtTime(d.history.last_seen,'full')],['Hallazgos en ventanas',fmtNumber(d.history.findings)],[tr("Inventario histórico"),d.in_historical_inventory==null?tr("No disponible"):d.in_historical_inventory?tr("Presente · no reconciliado"):tr("No presente")],[tr("Categorías"),d.categories.map(x=>x.kind+': '+x.operations).join(' · ')],[tr("Versión / resolución"),(g.version||'—')+' / '+(g.resolved_at||'—')]]){const row=el('div','dialog-field');row.append(el('label','',k),el('p','mono',v));host.append(row)}}catch(e){host.replaceChildren(el('p','geo-note',e.message))}}

/* V3: shared data, independent renderer and authenticated event stream. */
const dual={mode:'globe',globe:null,quality:'high',raf:0,particles:[],stream:null,seen:new Set(),pending:0,refresh:null,drag:null,failed:false};
function clearMotion(){dual.particles=[];if(dual.globe)dual.globe.flashes=[]}
function setEngine(mode){
 if(mode==='globe'&&dual.failed){toast(tr("Globo WebGL 2 no disponible; mapa táctico activo"));mode='map'}
 if(mode==='globe'&&!dual.globe){try{dual.globe=new VektorGlobe.Globe($('globe-canvas'),'/assets/earth.png',()=>{if(dual.globe.error){dual.failed=true;setEngine('map');return}geoDraw()})}catch(e){try{const old=$('globe-canvas');/* no WebGL context on this canvas in common case */if(old.getContext('2d'))dual.globe=new VektorGlobe.SoftwareGlobe(old,'/assets/earth.png',()=>geoDraw());else throw Error(tr("Canvas no disponible"));dual.software=true;toast(tr("WebGL 2 no disponible · globo 3D por software"))}catch{dual.failed=true;mode='map';toast(tr("Globo no disponible; mapa táctico activo"))}}}
 dual.mode=mode;clearMotion();$('globe-canvas').hidden=mode!=='globe';$('geo-canvas').hidden=mode!=='map';$('geo-gl').hidden=mode!=='map';
 for(const [id,m] of [['engine-globe','globe'],['engine-map','map']]){$(id).classList.toggle('selected',mode===m);$(id).setAttribute('aria-pressed',String(mode===m))}
 $('engine-globe').disabled=dual.failed;$('engine-indicator').textContent=mode==='globe'?(dual.software?' / CPU 3D':' / WEBGL 2'):' / TACTICAL';
 if(mode==='globe'&&geoUI.layer!=='arcs'&&geoUI.layer!=='points'){geoUI.layer='arcs';document.querySelectorAll('[data-layer]').forEach(b=>{b.classList.toggle('selected',b.dataset.layer==='arcs');b.setAttribute('aria-pressed',String(b.dataset.layer==='arcs'))})}
 document.querySelectorAll('[data-layer=heat],[data-layer=country]').forEach(b=>{b.disabled=mode==='globe';b.title=mode==='globe'?tr("Disponible en mapa táctico"):''});geoDraw();
}
function installDualEngine(){const c=$('globe-canvas');$('engine-globe').onclick=()=>{setEngine('globe');loadGeo()};$('engine-map').onclick=()=>{setEngine('map');loadGeo()};
 $('engine-quality').onchange=()=>{dual.quality=$('engine-quality').value;geoUI.low=['low','balanced'].includes(dual.quality);if(dual.globe)dual.globe.low=geoUI.low;geoDraw()};
 c.addEventListener('webglcontextlost',e=>{e.preventDefault();dual.failed=true;setEngine('map')});
 c.addEventListener('pointerdown',e=>{if(!dual.globe)return;dual.drag={x:e.clientX,y:e.clientY,yaw:dual.globe.yaw,pitch:dual.globe.pitch,moved:false};c.setPointerCapture(e.pointerId)});
 c.addEventListener('pointermove',e=>{const g=dual.globe,d=dual.drag;if(!g)return;if(d){const x=e.clientX-d.x,y=e.clientY-d.y;if(Math.abs(x)+Math.abs(y)>4)d.moved=true;if(d.moved){g.yaw=d.yaw-x*.008;g.pitch=Math.max(-1.5,Math.min(1.5,d.pitch+y*.008));geoDraw();return}}const r=c.getBoundingClientRect(),p=g.hit.findLast(h=>Math.hypot(h.x-(e.clientX-r.left),h.y-(e.clientY-r.top))<h.r+4);const t=$('geo-tooltip');t.hidden=!p;if(p){const a=p.data;t.textContent=`${a.ip||a.country_code||'Cluster multinacional'} · ${fmtNumber(a.operations)} operaciones · ${a.unique_ips} IP`;t.style.left=Math.max(4,Math.min(c.clientWidth-175,e.clientX-r.left+10))+'px';t.style.top=Math.max(35,e.clientY-r.top-34)+'px'}});
 c.addEventListener('pointerup',e=>{const d=dual.drag;dual.drag=null;if(d?.moved)return;const r=c.getBoundingClientRect(),p=dual.globe?.hit.findLast(h=>Math.hypot(h.x-e.clientX+r.left,h.y-e.clientY+r.top)<h.r+4)?.data;if(p?.ip)geoDetail(p.ip);else if(p?.country_code)geoFilter(p.country_code)});c.onpointercancel=()=>dual.drag=null;c.onpointerleave=()=>$('geo-tooltip').hidden=true;
 const gz=f=>{if(!dual.globe)return;dual.globe.zoom=Math.max(.6,Math.min(2.5,dual.globe.zoom*f));geoDraw()};c.onwheel=e=>{if(e.ctrlKey){e.preventDefault();gz(e.deltaY<0?1.2:1/1.2)}};c.onkeydown=e=>{const g=dual.globe;if(!g)return;if(['+','-','ArrowLeft','ArrowRight','ArrowUp','ArrowDown'].includes(e.key)){e.preventDefault();if(e.key==='+')gz(1.2);else if(e.key==='-')gz(1/1.2);else{g.yaw+=(e.key==='ArrowLeft'?-.14:e.key==='ArrowRight'?.14:0);g.pitch=Math.max(-1.5,Math.min(1.5,g.pitch+(e.key==='ArrowUp'?-.14:e.key==='ArrowDown'?.14:0)));geoDraw()}}};
 // Existing controls are assigned after init. Capture only globe actions.
 for(const [id,f] of [['geo-in',()=>gz(1.25)],['geo-out',()=>gz(.8)],['geo-reset',()=>{dual.globe?.reset();geoDraw()}]])$(id).addEventListener('click',e=>{if(dual.mode==='globe'){e.stopImmediatePropagation();f()}},true);
 setEngine('globe');if(status.mode==='demo')setText('geo-stream','DEMO · SSE desactivado');document.querySelectorAll('[data-layer]').forEach(b=>{b.classList.toggle('selected',b.dataset.layer==='arcs');b.setAttribute('aria-pressed',String(b.dataset.layer==='arcs'))});startStream();}
function geoDraw(){if(!geoUI.mapReady)return;if(dual.mode==='globe'&&dual.globe){$('geo-gl').hidden=true;const g=dual.globe;g.low=geoUI.low;g.setData(geoUI.data,geoUI.metric,geoUI.layer);g.draw();setText('geo-scale',g.zoom.toFixed(1)+'×');setText('geo-legend-text','Intensidad · '+(geoUI.metric==='operations'?tr("operaciones"):tr("IP únicas")));return}geoDraw2D();drawMapMotion()}
function drawMapMotion(){if(!dual.particles.length||!geoUI.world)return;if(geoUI.layer!=='arcs'){dual.particles=[];return;}const c=$('geo-canvas'),w=c.clientWidth,h=c.clientHeight,k=Math.min(w/360,h/165)*geoUI.zoom,ctx=c.getContext('2d');if(!k)return;const now=performance.now();dual.particles=dual.particles.filter(f=>now-f.time<2400);const xy=p=>[w/2+p.longitude*k+geoUI.dx,h/2-(p.latitude-7)*k+geoUI.dy];ctx.save();ctx.beginPath();ctx.rect(w/2-180*k+geoUI.dx,0,360*k,h);ctx.clip();for(const f of dual.particles){for(const curve of tacticalCurves(...xy(f.origin),...xy(f.target),360*k,h)){const [x,y]=tacticalPoint(curve,Math.min(1,(now-f.time)/2400));const grad=ctx.createRadialGradient(x,y,0,x,y,12);grad.addColorStop(0,'#fff');grad.addColorStop(.25,'#00e5ff');grad.addColorStop(1,'#00e5ff00');ctx.fillStyle=grad;ctx.beginPath();ctx.arc(x,y,12,0,Math.PI*2);ctx.fill()}}ctx.restore()}
function animateMotion(){if(dual.raf)return;const run=()=>{dual.raf=0;if(document.hidden||status.paused||geoUI.replay||!['command','geo'].includes(status.view)){clearMotion();return}if(dual.mode==='globe')dual.globe?.draw();else{geoDraw2D();drawMapMotion()}if((dual.mode==='globe'?dual.globe?.flashes.length:dual.particles.length))dual.raf=requestAnimationFrame(run)};dual.raf=requestAnimationFrame(run)}
function stopStream(){if(dual.stream)dual.stream.close();dual.stream=null;clearTimeout(dual.refresh);dual.refresh=null;dual.seen.clear();dual.pending=0;clearMotion()}
function scheduleGeoRefresh(){if(dual.refresh||status.paused||geoUI.replay||!['command','geo'].includes(status.view))return;dual.refresh=setTimeout(()=>{dual.refresh=null;if(!status.paused&&!geoUI.replay&&!document.hidden&&['command','geo'].includes(status.view))loadGeo()},2500)}
function startStream(){if(dual.stream||!geoUI.mapReady||!$('login-screen').hidden||status.mode!=='live'||!window.EventSource)return;const stream=dual.stream=new EventSource(API+'/stream/events');setText('geo-stream','Conectando SSE…');stream.addEventListener('ready',()=>{setText('geo-stream','SSE conectado');scheduleGeoRefresh()});stream.addEventListener('heartbeat',e=>{const d=JSON.parse(e.data);setText('geo-stream',dual.pending&&(status.paused||geoUI.replay)?dual.pending+' registros recibidos · pausa':d.collector_error?'SSE · colector degradado':d.available?(d.complete?'SSE conectado':tr("SSE · histórico parcial")):tr("SSE · fuente no disponible"));if(d.enriched_at&&d.enriched_at!==dual.enrichedAt){dual.enrichedAt=d.enriched_at;scheduleGeoRefresh()}});stream.addEventListener('observation',e=>{const d=JSON.parse(e.data);if(dual.seen.has(d.id))return;dual.seen.add(d.id);if(dual.seen.size>3000)dual.seen.delete(dual.seen.values().next().value);if(status.paused||geoUI.replay){dual.pending++;setText('geo-stream',dual.pending+' registros recibidos · pausa');return}dual.pending=0;scheduleGeoRefresh();if(!d.fresh||document.hidden||!['command','geo'].includes(status.view)||matchMedia('(prefers-reduced-motion: reduce)').matches||dual.quality==='low')return;const country=$('geo-country').value,kind=$('geo-kind').value;if(country&&d.country_code!==country||kind&&!d.kinds.includes(kind)||$('geo-source').value&&d.source_id!==$('geo-source').value||$('geo-target').value&&d.target_id!==$('geo-target').value)return;if(!geoUI.data?.target||geoUI.data.target.id&&d.target_id!==geoUI.data.target.id)return;if(!VektorGlobe.valid(d)||!VektorGlobe.valid(geoUI.data?.target))return;if(dual.mode==='globe')dual.globe?.pulse(d);else dual.particles.push({origin:d,target:geoUI.data.target,time:performance.now()});dual.particles=dual.particles.slice(-24);animateMotion()});stream.addEventListener('resync_required',()=>{setText('geo-stream',tr("Resincronizando histórico"));scheduleGeoRefresh()});stream.addEventListener('session_expired',()=>showLogin());stream.onerror=()=>{setText('geo-stream',tr("SSE desconectado · polling de respaldo"));clearMotion()}}

(async()=>{
  try{
    const logged=await sessionCheck();if(logged){
      const hash=window.location.hash.slice(1);if(titles[hash])switchView(hash);else await loadDashboard(true)
    }
  }catch(error){showLogin();setText('login-error','Servidor no disponible: '+error.message)}
})();
