import {createServer} from 'node:http'
import {createHash,createDecipheriv} from 'node:crypto'
import {inflateRawSync} from 'node:zlib'
import {writeFileSync,readFileSync,mkdirSync,existsSync,readdirSync,rmSync,cpSync} from 'node:fs'
import {dirname,join} from 'node:path'
const DIR=process.env.DADOS||'/dados',APP=join(DIR,'app'),ORIGIN=process.env.ORIGIN,OK=join(APP,'.ok')
const HASH='579b6f0485095a78d1295a77ba0791258d431fb4492c2f6d21c4637b3e0b0033'
const PAGE='<!doctype html><html lang=pt-BR><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Rota Platina</title><style>body{margin:0;padding:20px;background:#171021;color:#f6f1ff;font:17px -apple-system,sans-serif}h1{color:#ff6fa5}input,button{font:inherit;width:100%;box-sizing:border-box;min-height:48px;margin:6px 0 14px;border:0;border-radius:12px;padding:10px;background:#342850;color:#fff}button{background:#ff7d6b;color:#1c0d16;font-weight:700}</style><h1>Instalar a Rota Platina</h1><p>1. Escolha o GTA100-Hostinger.zip</p><input type=file id=f accept=.zip><p>2. Crie a senha do usuário Carmo (12 ou mais)</p><input type=password id=a autocomplete=new-password placeholder="Senha nova"><input type=password id=b autocomplete=new-password placeholder="Repita a senha"><button id=g>Instalar</button><p id=m role=status></p><script>g.onclick=function(){if(!f.files[0])return m.textContent="Escolha o arquivo zip.";if(a.value.trim().length<12)return m.textContent="A senha precisa de 12 caracteres ou mais.";if(a.value!==b.value)return m.textContent="As senhas estão diferentes.";g.disabled=true;m.textContent="Instalando...";fetch("/instalar",{method:"POST",headers:{"x-senha":encodeURIComponent(a.value)},body:f.files[0]}).then(function(r){return r.text().then(function(t){if(r.ok){m.textContent="Pronto! Entre com o usuário Carmo.";setTimeout(function(){location.href="/"},1500)}else{m.textContent=t;g.disabled=false}})}).catch(function(){m.textContent="Falhou a conexão. Tente de novo.";g.disabled=false})}</script>'
async function body(req){const parts=[];let size=0;for await(const c of req){size+=c.length;if(size>5000000)throw Error('grande');parts.push(c)}const zip=Buffer.concat(parts);return[zip,createHash('sha256').update(zip).digest('hex')]}
const NOVO=process.env.NOVO||'',BASE=process.env.BASE,VER=join(APP,'.ver'),BAD=join(DIR,'.ruim')
const ler=f=>{try{return readFileSync(f,'utf8')}catch{return''}}
function unzip(z){
 let e=z.length-22;while(e>=0&&z.readUInt32LE(e)!==0x06054b50)e--
 let n=z.readUInt16LE(e+10),p=z.readUInt32LE(e+16)
 while(n--){
  const how=z.readUInt16LE(p+10),size=z.readUInt32LE(p+20),len=z.readUInt16LE(p+28),skip=len+z.readUInt16LE(p+30)+z.readUInt16LE(p+32),at=z.readUInt32LE(p+42)
  const name=z.toString('utf8',p+46,p+46+len);p+=46+skip
  if(name.endsWith('/')||name.includes('..')||!/(^|\/)(server\.mjs|validar\.mjs|privado\/(carmo|consultas)\.json|dist\/.+)$/.test(name))continue
  const rel=name.match(/(server\.mjs|validar\.mjs|privado\/.+|dist\/.+)$/)[0]
  const from=at+30+z.readUInt16LE(at+26)+z.readUInt16LE(at+28),raw=z.subarray(from,from+size)
  const file=join(APP,rel);mkdirSync(dirname(file),{recursive:true,mode:0o700});writeFileSync(file,how===8?inflateRawSync(raw):raw,{mode:0o600})
 }
}
let guide,busy=false
async function start(password){
 const m=await import(join(APP,'server.mjs'))
 const store=m.openStore(DIR)
 try{
  if(password&&!store.db.prepare('SELECT id FROM users WHERE owner=1').get())await m.init(store.db,password)
  guide=m.createHandler(store.db,ORIGIN)
 }catch(e){store.db.close();throw e}
 const copy=async()=>{try{await m.snapshot(store);const d=join(DIR,'copias');for(const f of readdirSync(d).filter(f=>f.endsWith('.sqlite')).sort().slice(0,-14))rmSync(join(d,f))}catch(e){console.error('copia falhou',e.message)}}
 copy();setInterval(copy,86400000)
}
process.umask(0o077)
// Pacote cifrado: RP1 + iv (12) + tag (16) + conteúdo, AES-256-GCM com a CHAVE que só o servidor tem.
function abrir(b){
 const k=Buffer.from(process.env.CHAVE||'','base64url')
 if(k.length!==32)throw Error('CHAVE ausente ou invalida')
 if(b.toString('latin1',0,3)!=='RP1')throw Error('pacote sem cifra')
 const d=createDecipheriv('aes-256-gcm',k,b.subarray(3,15));d.setAuthTag(b.subarray(15,31))
 return Buffer.concat([d.update(b.subarray(31)),d.final()])
}
// Atualização automática: baixa o pacote indicado na configuração e só aplica se o conteúdo conferir.
async function atualizar(){
 if(!NOVO||ler(VER)===NOVO||ler(BAD)===NOVO)return false
 try{
  const r=await fetch(BASE+'releases/'+NOVO+'.bin',{signal:AbortSignal.timeout(60000)})
  if(!r.ok)throw Error('download '+r.status)
  const bin=Buffer.from(await r.arrayBuffer())
  if(createHash('sha256').update(bin).digest('hex')!==NOVO)throw Error('arquivo diferente do esperado')
  const zip=abrir(bin)
  const old=join(DIR,'anterior-'+NOVO.slice(0,8));if(!existsSync(old))cpSync(APP,old,{recursive:true})
  unzip(zip);return true
 }catch(e){console.error('atualizacao nao aplicada:',e.message);return false}
}
if(existsSync(OK)){
 const nova=await atualizar()
 try{await start();if(nova)writeFileSync(VER,NOVO)}
 catch(e){
  if(!nova)throw e
  console.error('versao nova falhou, voltando:',e.message)
  cpSync(join(DIR,'anterior-'+NOVO.slice(0,8)),APP,{recursive:true});writeFileSync(BAD,NOVO);process.exit(1)
 }
}
createServer(async(req,res)=>{
 const say=(code,text,type='text/plain')=>{res.writeHead(code,{'Content-Type':type+'; charset=utf-8','Cache-Control':'no-store'});res.end(text)}
 try{
  if(guide)return guide(req,res)
  if(req.method==='GET')return say(200,PAGE,'text/html')
  if(req.method!=='POST'||req.url!=='/instalar'||req.headers.origin!==ORIGIN)return say(403,'Pedido recusado.')
  if(busy)return say(429,'Instalação em andamento.')
  busy=true
  try{
   const password=decodeURIComponent(req.headers['x-senha']||'')
   if(password.trim().length<12||password.length>128)return say(400,'A senha precisa de 12 a 128 caracteres.')
   const [zip,hash]=await body(req)
   if(hash!==HASH)return say(400,'Arquivo diferente. Escolha o mesmo GTA100-Hostinger.zip que você enviou ao Claude.')
   unzip(zip);await start(password);writeFileSync(OK,'1');say(200,'ok');if(NOVO)setTimeout(()=>process.exit(0),800)
  }finally{busy=false}
 }catch(e){console.error(e.message);if(!res.headersSent)say(500,'Não foi possível instalar.')}
}).listen(Number(process.env.PORT||3491),'0.0.0.0',()=>console.log(guide?'guia no ar':'aguardando instalacao','versao',ler(VER).slice(0,8)||'original'))
