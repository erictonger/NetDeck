import http from 'node:http';
import {readFile} from 'node:fs/promises';
import {terminal,sites,probe,speed,publicIP,diagnostic} from './network.js';
const port=Number(process.env.PORT||8765),origin='http://127.0.0.1:'+port;
const files={'/':['index.html','text/html'],'/app.js':['app.js','text/javascript'],'/style.css':['style.css','text/css']};
let busy=0;
const server=http.createServer(async(req,res)=>{
 const send=(status,data,mime='application/json')=>{res.writeHead(status,{'Content-Type':mime+'; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"});res.end(mime==='application/json'?JSON.stringify(data):data)};
 if(req.headers.host!=='127.0.0.1:'+port || (req.headers.origin && req.headers.origin!==origin))return send(403,{error:'仅允许本机页面访问'});
 try{
 if(req.method==='GET'&&Object.hasOwn(files,req.url)){const [file,mime]=files[req.url];return send(200,await readFile(new URL('./web/'+file,import.meta.url)),mime)}
 if(req.method!=='POST'||req.headers['x-netdeck']!=='1'||req.headers['content-type']!=='application/json')return send(403,{error:'无效的本机请求'});
 if(busy>=20)return send(429,{error:'任务过多，请稍后再试'});
 busy++;try{
 let body='';for await(const chunk of req){if(body.length+chunk.length>4096)return send(413,{error:'输入过长'});body+=chunk}
 const p=JSON.parse(body||'{}');let result;
 switch(req.url){
 case '/api/terminal':result={...terminal(),sites};break;
 case '/api/ip':if(![4,6].includes(p.family))throw Error('未知协议');result=await publicIP(p.family);break;
 case '/api/site':if(!Object.values(sites).some(g=>Object.values(g).includes(p.domain)))throw Error('未知站点');result=await probe(p.domain);break;
 case '/api/speed':result=await speed(p.phase);break;
 case '/api/tool':result=await diagnostic(p);break;
 default:return send(404,{error:'无此接口'});
 }
 send(200,result);
 }finally{busy--}
 }catch(e){send(400,{error:e.message})}
});
server.on('error',e=>{console.error('启动失败：',e.message);process.exitCode=1});
server.listen(port,'127.0.0.1',()=>console.log('NetDeck 本机网络工作台：'+origin));
