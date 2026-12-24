const $=s=>document.querySelector(s),el=(tag,txt)=>Object.assign(document.createElement(tag),{textContent:txt});
const set=(s,v)=>$(s).textContent=v;
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function downloadFile(name,content,type){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([content],{type}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)}
async function api(path,data={}){let r=await fetch('/api/'+path,{method:'POST',headers:{'Content-Type':'application/json','X-NetDeck':'1'},body:JSON.stringify(data)});let j=await r.json();if(!r.ok)throw Error(j.error||r.status);return j}
let groups={},rows=new Map();
function drawSites(){for(const [category,list] of Object.entries(groups)){const box=el('div','');box.append(el('h4',category));for(const [name,domain] of Object.entries(list)){const row=el('div',''),badge=el('span','待检测');row.className='row';badge.className='badge';row.append(el('span',name),badge);box.append(row);rows.set(domain,badge)}$('#sites').append(box)}}
async function refresh(){const b=$('#refresh');b.disabled=true;
try{const x=await api('terminal');set('#system',x.system);set('#hostname',x.hostname);set('#lan',x.interfaces.filter(i=>i.family==='IPv4').map(i=>i.address).join(' / ')||'未发现');$('#interfaces').replaceChildren(...x.interfaces.map(i=>el('div',i.name+' · '+i.address)));if(!rows.size){groups=x.sites;drawSites()}
 set('#location','查询中…');set('#isp','查询中…');let geo=null;await Promise.all([4,6].map(async f=>{const s='#ip'+f;set(s,'查询中…');const d=await api('ip',{family:f}).catch(e=>({error:e.message}));set(s,d.ip||'未获取');$(s).title=d.error||d.source;if(d.ip&&(!geo||f===4))geo=d}));set('#location',geo?.location||'未获取');set('#isp',geo?.isp||'未获取');set('#stamp','更新于 '+new Date().toLocaleTimeString());
}catch(e){set('#stamp',e.message)}finally{b.disabled=false}}
$('#refresh').onclick=refresh;
$('#probe').onclick=async()=>{const b=$('#probe');b.disabled=true;let normal=0,redirect=0,failed=0,errors=0,done=0;await Promise.all([...rows].map(async([domain,badge])=>{badge.textContent='检测中';badge.className='badge';let r=await api('site',{domain}).catch(e=>({status:'检测失败',error:e.message}));badge.textContent=r.status+(r.ms!=null?' · '+r.ms+' ms':'');badge.classList.add(r.code>0&&r.code<400?'good':'bad');badge.title=[domain,r.code?'HTTP '+r.code:'',r.error].filter(Boolean).join(' · ');if(!r.code)failed++;else if(r.code>=400)errors++;else if(r.code>=300)redirect++;else normal++;set('#summary',++done+'/'+rows.size+' 已完成 · 正常 '+normal+' · 重定向 '+redirect+' · HTTP 错误 '+errors+' · 连接失败 '+failed)}));b.disabled=false};
$('#speed').onclick=async()=>{const b=$('#speed');b.disabled=true;for(let k of ['ms','jitter','download','upload'])set('#'+k,'—');const issues=[];for(const [phase,name] of [['latency','HTTP 耗时'],['download','下载'],['upload','上传']]){set('#speedmsg','正在测量'+name+'…');try{const r=await api('speed',{phase});if(phase==='latency'){set('#ms',r.ms);set('#jitter',r.jitter)}else set('#'+phase,r.mbps)}catch(e){issues.push(name+'：'+e.message)}}set('#speedmsg',issues.length?issues.join('；'):'测量完成 · 单连接 HTTP 速率，含连接建立时间。');b.disabled=false};
let tool='ping';const hints={ping:'发送 4 个 ICMP 回显请求。',dig:'查询 DNS 记录。',curl:'发送 HEAD 请求，查看响应头和连接耗时。'};
$('#tabs').onclick=e=>{if(!e.target.dataset.tool)return;tool=e.target.dataset.tool;for(let b of $('#tabs').children)b.setAttribute('aria-pressed',String(b.dataset.tool===tool));$('#rr').hidden=tool!=='dig';$('#target').value=tool==='curl'?'https://www.baidu.com/':'www.baidu.com';set('#output','等待运行 · '+hints[tool])};
$('#form').onsubmit=async e=>{e.preventDefault();const btn=$('#run');btn.disabled=true;for(let b of $('#tabs').children)b.disabled=true;set('#output','执行中…');try{const r=await api('tool',{tool,target:$('#target').value.trim(),type:$('#rr').value});set('#output',[r.out,r.error].filter(Boolean).join('\n')||'执行完成，无输出')}catch(e){set('#output',e.message)}finally{btn.disabled=false;for(let b of $('#tabs').children)b.disabled=false}};

// ===== EgressGuard =====
let lastEgress=null;
function egressFamilyHtml(f,title){
 if(!f)return '';
 const geo=f.geo?`${esc(f.geo.location)} · ${esc(f.geo.isp)}`:'';
 const src=(f.sources||[]).map(s=>`<div class="src"><span>${esc(s.name)}</span><code>${s.ok?esc(s.ip):'<span class="bad">'+esc(s.error||'失败')+'</span>'}</code></div>`).join('');
 return `<div><b>${title}</b>：<code>${esc(f.ip||'未获取')}</code> <span class="muted">一致率 ${f.agreement||0}%</span><div class="muted">${geo}</div><div class="src-list">${src}</div></div>`;
}
function renderEgress(d){lastEgress=d;
 $('#egressSummary').innerHTML=`${egressFamilyHtml(d.ipv4,'IPv4')}<hr style="border:0;border-top:1px solid #e0e9ef;margin:10px 0">${egressFamilyHtml(d.ipv6,'IPv6')}`;
 if(d.whitelist)renderWhitelist(d.whitelist);
}
function renderWhitelist(w){
 const banner=w.matched?'<div class="verdict ok">✓ 命中白名单规则，当前出口可放行</div>':'<div class="verdict risk">✕ 当前出口未命中任何规则，请核对或补充白名单</div>';
 const rows=w.rows.map(r=>`<div class="wl-row"><span><code>${esc(r.raw)}</code> <span class="badge ${r.match?'good':'bad'}">${esc(r.status)}</span></span><span class="muted">${esc(r.detail)}</span></div>`).join('');
 $('#wlResult').innerHTML=banner+rows+`<div class="muted" style="margin-top:8px">建议放行地址：${(w.suggestedRules||[]).map(esc).join('，')||'无'}</div>`;
}
async function runEgress(withWhitelist){const b=$('#egressBtn');b.disabled=true;set('#egressStatus','多源检测中…');
 try{const text=$('#wl').value;const d=await api('egress',withWhitelist&&text.trim()?{whitelist:text}:{});renderEgress(d);set('#egressStatus','完成于 '+new Date().toLocaleTimeString())}
 catch(e){set('#egressStatus',e.message)}finally{b.disabled=false}}
$('#egressBtn').onclick=()=>runEgress(true);
$('#wlBtn').onclick=async()=>{const text=$('#wl').value.trim();if(!text)return set('#wlResult','<div class="verdict warn">请先填写至少一条规则</div>');const b=$('#wlBtn');b.disabled=true;try{const d=await api('egress',{whitelist:text});renderEgress(d)}catch(e){$('#wlResult').innerHTML='<div class="verdict risk">'+esc(e.message)+'</div>'}finally{b.disabled=false}};
$('#wlFill').onclick=async()=>{if(!lastEgress)await runEgress(false);const rules=lastEgress?.suggestedRules||lastEgress?.whitelist?.suggestedRules||[];if(rules.length)$('#wl').value=rules.join('\n');else set('#egressStatus','尚未取得有效出口地址')};

// ===== ProxyDoctor =====
function findingsHtml(list){return `<ul class="findings">${(list||[]).map(f=>`<li class="f-${esc(f.severity)}"><b>${esc(f.title)}</b><p>${esc(f.detail)}</p></li>`).join('')}</ul>`}
$('#proxyBtn').onclick=async()=>{const b=$('#proxyBtn');b.disabled=true;$('#proxyVerdict').innerHTML='<div class="verdict info">诊断中：读取系统代理、环境变量并对比 DNS 与出口路径…</div>';
 try{const r=await api('proxy',{target:$('#proxyTarget').value.trim()});
  const text={env:r.env,system:r.system,paths:r.paths,dns:r.dns};
  $('#proxyVerdict').innerHTML=`<div class="verdict ${r.level}">${{risk:'发现高优先级路径不一致',warn:'存在需要关注的配置差异',ok:'未发现明显一致性问题'}[r.level]||'已完成'}${r.target?' · 目标 '+esc(r.target.hostname):''}</div>`+findingsHtml(r.findings);
  $('#proxyDetails').innerHTML=`<div class="detail-grid"><details open><summary>代理环境变量（已脱敏）</summary><pre>${esc(JSON.stringify(r.env,null,2)||'{}')}</pre></details><details><summary>系统代理</summary><pre>${esc(JSON.stringify(r.system,null,2))}</pre></details><details><summary>直连 / 代理出口对比</summary><pre>${esc(JSON.stringify(r.paths,null,2))}</pre></details><details><summary>多解析器 DNS 对比</summary><pre>${esc(JSON.stringify(r.dns,null,2))}</pre></details></div>`;
 }catch(e){$('#proxyVerdict').innerHTML='<div class="verdict risk">'+esc(e.message)+'</div>'}finally{b.disabled=false}};

// ===== NetDeck Report =====
let lastReport=null;
$('#reportBtn').onclick=async()=>{const b=$('#reportBtn');b.disabled=true;set('#reportStatus','正在采集出口、DNS、ping、curl、证书，约需 10–25 秒…');$('#reportActions').classList.add('hidden');
 try{const r=await api('report',{target:$('#reportTarget').value.trim(),issue:$('#reportIssue').value.trim(),mode:$('#reportMode').value,includeSpeed:$('#reportSpeed').checked});lastReport=r;set('#reportStatus','报告已生成：'+r.htmlName);$('#reportActions').classList.remove('hidden');$('#reportOpen').href=r.htmlUrl;$('#reportOpen').textContent='打开已保存报告 ↗ ('+r.htmlName+')'}
 catch(e){set('#reportStatus','生成失败：'+e.message)}finally{b.disabled=false}};
$('#reportPreview').onclick=()=>{if(!lastReport)return;$('#reportFrame').src=lastReport.htmlUrl;$('#modal').classList.remove('hidden')};
$('#reportHtml').onclick=()=>lastReport&&downloadFile(lastReport.htmlName,lastReport.html,'text/html');
$('#reportJson').onclick=()=>lastReport&&downloadFile(lastReport.jsonName,JSON.stringify(lastReport.data,null,2),'application/json');
$('#modalClose').onclick=()=>{$('#modal').classList.add('hidden');$('#reportFrame').src='about:blank'};
$('#modal').onclick=e=>{if(e.target.id==='modal')$('#modalClose').click()};
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('#modal').classList.contains('hidden'))$('#modalClose').click()});

refresh();
