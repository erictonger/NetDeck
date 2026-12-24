import os from 'node:os';
import net from 'node:net';
import {execFile} from 'node:child_process';
import {randomBytes} from 'node:crypto';

export const sites = {
  国内互联网:{飞书:'www.feishu.cn',抖音:'www.douyin.com',百度:'www.baidu.com',腾讯:'www.qq.com'},
  国际网站:{Wikipedia:'www.wikipedia.org',YouTube:'www.youtube.com',Microsoft:'www.microsoft.com',Amazon:'www.amazon.com'},
  开发服务:{GitHub:'github.com',npm:'www.npmjs.com',PyPI:'pypi.org','Stack Overflow':'stackoverflow.com'}
};
export function run(bin,args,timeout=10000,input){
  return new Promise(resolve=>{
    const child=execFile(bin,args,{timeout,maxBuffer:256*1024,encoding:'utf8',windowsHide:true},(err,out,stderr)=>resolve({ok:!err,out:out.trim(),error:err?.killed?'操作超时':err?.code==='ENOENT'?bin+' 未安装':(stderr.trim() || (err?'命令退出：'+err.code:''))}));
    child.stdin.on('error',()=>{});child.stdin.end(input);
  });
}
export const curl=(args,t,input)=>run('curl',['-q','-sS','--max-time',String((t||9000)/1000),'--connect-timeout','4',...args],(t||9000)+1000,input);
export function terminal(){
  const interfaces=Object.entries(os.networkInterfaces()).flatMap(([name,entries])=>entries.filter(i=>!i.internal).map(i=>({name,family:i.family,address:i.address,cidr:i.cidr})));
  return {system:({darwin:'macOS',win32:'Windows',linux:'Linux'})[os.platform()]||os.platform(),hostname:os.hostname(),interfaces};
}
export async function publicIP(family){
  const r=await curl(['-f',family===4?'https://api4.ipify.org':'https://api6.ipify.org']);
  if(net.isIP(r.out)!==family) return {error:r.error||'未取得 IPv'+family+' 出口地址'};
  const g=await curl(['-f','https://ipinfo.io/'+r.out+'/json']);
  let info={};try{info=JSON.parse(g.out)}catch{}
  return {ip:r.out,location:[info.country,info.region,info.city].filter(Boolean).join(' · '),isp:info.org||'',source:'ipify / IPinfo'};
}
export function host(value){
  if(typeof value!=='string'||!value||value.length>253)throw Error('请输入单个域名或 IP 地址');
  if(!net.isIP(value)&&!value.split('.').every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(x)))throw Error('目标只支持域名或 IP，不接受命令参数');
  return value;
}
export async function diagnostic({tool,target,type='A'}){
  if(tool==='curl'){
    let url;try{url=new URL(target)}catch{throw Error('请输入完整的 HTTPS 或 HTTP 地址')}
    if(!['http:','https:'].includes(url.protocol)||url.username||url.password)throw Error('只接受不带凭据的 HTTP(S) 地址');
    return curl(['-I','-w','\nHTTP %{http_code} · DNS %{time_namelookup}s · TCP %{time_connect}s · TLS %{time_appconnect}s · 总计 %{time_total}s','--',url.href]);
  }
  const h=host(target);
  if(tool==='ping')return run(os.platform()==='darwin'&&net.isIPv6(h)?'ping6':'ping',[os.platform()==='win32'?'-n':'-c','4',h],9000);
  if(tool==='dig'&&['A','AAAA','MX','TXT','NS','CNAME'].includes(type))return run('dig',['+time=3','+tries=1',h,type]);
  throw Error('不支持的工具或记录类型');
}
export async function probe(domain){
 const r=await curl(['-I','-o',os.devNull,'-w','%{http_code} %{time_total}','https://'+domain],6500);
 const [code,seconds]=r.out.split(' ').map(Number);
 return {domain,code:code||0,ms:r.ok?Math.round(seconds*1000):null,status:!r.ok?'连接失败':code>=400?'HTTP '+code:code>=300?'重定向':'正常响应',error:r.error};
}
export async function speed(phase){
 const root='https://speed.cloudflare.com/';
 if(phase==='latency'){
  const times=[];
  for(let i=0;i<5;i++){const r=await curl(['-f','-o',os.devNull,'-w','%{time_total}',root+'__down?bytes=0&n='+Date.now()],4000);
   if(r.ok&&Number(r.out)>0)times.push(Number(r.out)*1000);}
  if(times.length<2)throw Error('有效 HTTP 样本不足');
  return {ms:Math.round(times.reduce((a,b)=>a+b)/times.length),jitter:Math.round(times.slice(1).reduce((sum,t,i)=>sum+Math.abs(t-times[i]),0)/(times.length-1)),samples:times.length};
 }
 if(!['download','upload'].includes(phase))throw Error('未知测速阶段');
 const down=phase==='download',bytes=down?8000000:2000000;
 const r=await curl(['-f','-o',os.devNull,'-w',down?'%{size_download} %{time_total}':'%{size_upload} %{time_total}',...(down?[root+'__down?bytes='+bytes+'&n='+Date.now()]:['-H','Content-Type: application/octet-stream','--data-binary','@-',root+'__up'])],22000,down?undefined:randomBytes(bytes));
 const [size,time]=r.out.split(' ').map(Number);
 if(!r.ok||size!==bytes||!(time>0))throw Error(r.error||'传输不完整，无法计算速率');
 return {mbps:+(size*8/time/1e6).toFixed(2),bytes};
}
