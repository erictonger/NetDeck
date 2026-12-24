import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {diagnostic,host,terminal} from '../network.js';
test('accepts individual DNS names and IPv6 literals',()=>{for(const h of ['localhost','www.example.com','::1'])assert.equal(host(h),h)});
test('rejects flags, multiple targets and unsupported protocols',async()=>{for(const h of ['-c','a b','https://example.com'])assert.throws(()=>host(h));await assert.rejects(diagnostic({tool:'curl',target:'file:///tmp/sample'}));await assert.rejects(diagnostic({tool:'dig',target:'localhost',type:'ANY'}))});
test('returns local system and interface metadata',()=>{const t=terminal();assert.ok(t.system&&t.hostname);assert.ok(Array.isArray(t.interfaces))});
test('curl returns actual HEAD response from a local HTTP fixture',async()=>{let method;const s=http.createServer((req,res)=>{method=req.method;res.writeHead(204);res.end()});await new Promise(resolve=>s.listen(0,'127.0.0.1',resolve));try{const r=await diagnostic({tool:'curl',target:'http://127.0.0.1:'+s.address().port});assert.equal(method,'HEAD');assert.equal(r.ok,true);assert.match(r.out,/HTTP 204/)}finally{await new Promise(resolve=>s.close(resolve))}});
