import http from 'node:http';
import {readFile} from 'node:fs/promises';
import {join, normalize} from 'node:path';
import {fileURLToPath} from 'node:url';
import {terminal,sites,probe,speed,publicIP,diagnostic} from './network.js';
import {detectEgress,checkWhitelist} from './egress.js';
import {runProxyDoctor} from './proxy.js';
import {buildReport,redactForPublic,renderReportHtml,saveReport} from './report.js';

const port=Number(process.env.PORT||8765),origin='http://127.0.0.1:'+port;
const files={'/':['index.html','text/html'],'/app.js':['app.js','text/javascript'],'/style.css':['style.css','text/css']};
const reportsDir=join(fileURLToPath(new URL('.',import.meta.url)),'reports');
const BASE_CSP="default-src 'self'; style-src 'self'; script-src 'self'; frame-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
let busy=0;
const server=http.createServer(async(req,res)=>{
 const send=(status,data,mime='application/json',csp=BASE_CSP)=>{res.writeHead(status,{'Content-Type':mime+'; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':csp});res.end(mime==='application/json'?JSON.stringify(data):data)};
 if(req.headers.host!=='127.0.0.1:'+port || (req.headers.origin && req.headers.origin!==origin))return send(403,{error:'仅允许本机页面访问'});
 try{
 if(req.method==='GET'&&Object.hasOwn(files,req.url.split('?')[0])){const [file,mime]=files[req.url.split('?')[0]];return send(200,await readFile(new URL('./web/'+file,import.meta.url)),mime)}
 if(req.method==='GET'&&req.url.startsWith('/report-file/')){
  const name=decodeURIComponent(req.url.slice('/report-file/'.length).split('?')[0]);
  if(!/^[A-Za-z0-9._-]+\.html$/.test(name))return send(400,{error:'报告文件名无效'});
  const full=normalize(join(reportsDir,name));
  if(!full.startsWith(reportsDir))return send(403,{error:'非法路径'});
  try{const html=await readFile(full);return send(200,html,'text/html',"default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'");}
  catch{return send(404,{error:'报告不存在或已被删除'})}
 }
 if(req.method!=='POST'||req.headers['x-netdeck']!=='1'||req.headers['content-type']!=='application/json')return send(403,{error:'无效的本机请求'});
 if(busy>=20)return send(429,{error:'任务过多，请稍后再试'});
 busy++;try{
 let body='';for await(const chunk of req){if(body.length+chunk.length>32768)return send(413,{error:'输入过长'});body+=chunk}
 const p=JSON.parse(body||'{}');let result;
 switch(req.url){
 case '/api/terminal':result={...terminal(),sites};break;
 case '/api/ip':if(![4,6].includes(p.family))throw Error('未知协议');result=await publicIP(p.family);break;
 case '/api/site':if(!Object.values(sites).some(g=>Object.values(g).includes(p.domain)))throw Error('未知站点');result=await probe(p.domain);break;
 case '/api/speed':result=await speed(p.phase);break;
 case '/api/tool':result=await diagnostic(p);break;
 case '/api/egress':{
  const egress=await detectEgress();
  const currentIps=[egress.ipv4?.ip,egress.ipv6?.ip].filter(Boolean);
  const suggestedRules=currentIps.map(ip=>/^(\d{1,3}\.){3}\d{1,3}$/.test(ip)?ip+'/32':ip+'/128');
  result=p.whitelist?{...egress,suggestedRules,whitelist:checkWhitelist(egress,p.whitelist)}:{...egress,suggestedRules};break;
 }
 case '/api/proxy':result=await runProxyDoctor(p);break;
 case '/api/report':{
  if(!p.target||typeof p.target!=='string')throw Error('请输入诊断目标');
  const internal=await buildReport({target:p.target,issue:p.issue,includeSpeed:Boolean(p.includeSpeed)});
  const data=p.mode==='public'?redactForPublic(internal):internal;
  const html=renderReportHtml(data);
  const saved=await saveReport(data,html);
  result={html,data,mode:data.mode,...saved};break;
 }
 default:return send(404,{error:'无此接口'});
 }
 send(200,result);
 }finally{busy--}
 }catch(e){send(400,{error:e.message})}
});
server.on('error',e=>{console.error('启动失败：',e.message);process.exitCode=1});
server.listen(port,'127.0.0.1',()=>console.log('NetDeck 本机网络工作台：'+origin));
