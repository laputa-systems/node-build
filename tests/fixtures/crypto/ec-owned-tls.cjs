'use strict';
const c = require('node:crypto'); const fs = require('node:fs'); const tls = require('node:tls');
const path = require('node:path'); const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const dir = fs.mkdtempSync(path.join(process.cwd(), '.work/tmp/ec-peer-'));
process.once('exit', () => fs.rmSync(dir,{recursive:true,force:true}));
const kp = c.generateKeyPairSync('ec', { namedCurve:'prime256v1' });
const wrong = c.generateKeyPairSync('ec', { namedCurve:'prime256v1' });
const key = kp.privateKey.export({type:'pkcs8',format:'pem'});
const certPath = path.join(dir,'cert.pem');
const der = (tag, ...parts) => {
  const body = Buffer.concat(parts);
  const length = body.length < 0x80 ? [body.length] : body.length < 0x100 ? [0x81, body.length] :
    [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
};
const hex = (value) => Buffer.from(value, 'hex');
const utcTime = (date) => der(0x17, Buffer.from(date.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z'));
const ecdsaWithSha256 = der(0x30, hex('06082a8648ce3d040302'));
const localhost = der(0x30, der(0x31, der(0x30, hex('0603550403'), der(0x0c, Buffer.from('localhost')))));
const now = Date.now();
const tbs = der(0x30, der(0xa0, hex('020102')), der(0x02, hex('01')), ecdsaWithSha256, localhost,
  der(0x30, utcTime(new Date(now - 60000)), utcTime(new Date(now + 86400000))), localhost,
  kp.publicKey.export({type:'spki',format:'der'}),
  der(0xa3, der(0x30, der(0x30, hex('0603551d13'), hex('0101ff'), der(0x04, der(0x30, hex('0101ff')))))));
const signed = der(0x30, tbs, ecdsaWithSha256, der(0x03, Buffer.from([0]), c.sign('sha256', tbs, kp.privateKey)));
const cert = `-----BEGIN CERTIFICATE-----\n${signed.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
fs.writeFileSync(certPath,cert);
const x = new c.X509Certificate(cert);
assert.equal(x.subject, 'CN=localhost'); assert.equal(x.ca, true);
assert(x.checkPrivateKey(kp.privateKey)); assert(!x.checkPrivateKey(wrong.privateKey));
assert(x.verify(kp.publicKey)); assert(!x.verify(wrong.publicKey));
assert.throws(() => tls.createSecureContext({key:wrong.privateKey.export({type:'pkcs8',format:'pem'}),cert}));
const server = tls.createServer({key,cert}, socket => socket.end('ok'));
server.listen(0,'127.0.0.1',()=>{
  const js = `const tls=require('tls'),fs=require('fs');const s=tls.connect({host:'127.0.0.1',port:+process.argv[1],servername:'localhost',ca:fs.readFileSync(process.argv[2])});let b='';s.setTimeout(5000,()=>s.destroy(Error('timeout')));s.on('data',x=>b+=x);s.on('end',()=>{if(b!=='ok')process.exitCode=1});s.on('error',e=>{console.error(e);process.exitCode=1});`;
  const child = spawn(process.env.NODE_REFERENCE,['-e',js,String(server.address().port),certPath],{stdio:'inherit'});
  const timeout = setTimeout(() => child.kill(),10000);
  child.on('error',error=>{clearTimeout(timeout);server.close();throw error;});
  child.on('exit',code=>{clearTimeout(timeout);server.close();assert.equal(code,0);});
});
