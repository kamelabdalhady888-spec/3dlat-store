const express=require('express'),multer=require('multer'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const app=express(),STORE=process.env.STORAGE_DIR||__dirname,DB=path.join(STORE,'data','db.json'),UP=path.join(STORE,'uploads'),IMG=path.join(STORE,'products');
const PASS=process.env.ADMIN_PASSWORD||'admin123',SHIP=+(process.env.SHIPPING||50);
const PAY={instapay:process.env.INSTAPAY||'yourname@instapay',cash:process.env.CASH_NUMBER||'01000000000'};
[UP,IMG].forEach(d=>fs.mkdirSync(d,{recursive:true}));
const DEFCATS=[['general','مكملات الصحة العامة'],['fatburn','مكملات حرق الدهون'],['vitamins','فيتامينات ومعادن'],['protein','بروتينات ومساحيق'],['energy','مكملات الطاقة والأداء'],['strength','مكملات القوة والكتلة العضلية']].map(([id,name])=>({id,name}));
fs.mkdirSync(path.dirname(DB),{recursive:true});if(!fs.existsSync(DB))fs.writeFileSync(DB,JSON.stringify({products:[],orders:[],categories:DEFCATS,users:[]},null,2));
const read=()=>{const d=JSON.parse(fs.readFileSync(DB,'utf8'));d.categories=d.categories||DEFCATS;d.users=d.users||[];return d},write=d=>fs.writeFileSync(DB,JSON.stringify(d,null,2));
const SECRET=(()=>{const f=path.join(path.dirname(DB),'secret.txt');if(!fs.existsSync(f))fs.writeFileSync(f,crypto.randomBytes(32).toString('hex'));return fs.readFileSync(f,'utf8')})();
const sign=s=>crypto.createHmac('sha256',SECRET).update(s).digest('hex');
const mk=ph=>{const b=ph+'.'+(Date.now()+30*864e5);return b+'.'+sign(b)};
const vf=t=>{const a=String(t||'').split('.');if(a.length!==3||+a[1]<Date.now())return null;const k=sign(a[0]+'.'+a[1]);return k.length===a[2].length&&crypto.timingSafeEqual(Buffer.from(k),Buffer.from(a[2]))?a[0]:null};
const hash=(pw,salt=crypto.randomBytes(16).toString('hex'))=>salt+':'+crypto.scryptSync(pw,salt,32).toString('hex');
const chk=(pw,h)=>{const s=h.split(':')[0],a=Buffer.from(hash(pw,s)),b=Buffer.from(h);return a.length===b.length&&crypto.timingSafeEqual(a,b)};
const tries={};const limited=(q,s)=>{const k=q.ip,n=Date.now(),t=(tries[k]=(tries[k]||[]).filter(x=>n-x<9e5));if(t.length>=10){s.status(429).json({error:'محاولات كتير، حاول بعد شوية'});return true}t.push(n);return false};
const rc=multer({dest:UP,limits:{fileSize:5*1024*1024},fileFilter:(q,f,cb)=>cb(null,/^image\//.test(f.mimetype))});
const EXT={'image/jpeg':'.jpg','image/png':'.png','image/webp':'.webp'};
const pimg=multer({storage:multer.diskStorage({destination:IMG,filename:(q,f,cb)=>cb(null,crypto.randomBytes(8).toString('hex')+(EXT[f.mimetype]||'.jpg'))}),limits:{fileSize:3*1024*1024},fileFilter:(q,f,cb)=>cb(null,!!EXT[f.mimetype])});
const rmImg=f=>{if(f)fs.unlink(path.join(IMG,path.basename(f)),()=>{})};
const tokens=new Set();
app.use(express.json());app.use('/products',express.static(IMG));app.get('/',(q,s)=>s.sendFile(path.join(__dirname,'index.html')));app.get('/admin.html',(q,s)=>s.sendFile(path.join(__dirname,'admin.html')));
const auth=(q,s,n)=>tokens.has(q.get('x-token')||q.query.t)?n():s.status(401).json({error:'غير مصرح'});
const clean=b=>({ar:String(b.ar||'').slice(0,80),name:String(b.name||'').slice(0,40),cat:String(b.cat||''),price:Math.max(0,+b.price||0),off:Math.min(90,Math.max(0,+b.off||0)),l1:String(b.l1||'').slice(0,14),l2:String(b.l2||'').slice(0,18),accent:b.accent==='red'?'red':'gold',stock:Math.max(0,parseInt(b.stock)||0)});
const price=p=>Math.round(p.price*(100-p.off)/100);
const PH=/^01\d{9}$/;

app.get('/api/products',(q,s)=>{let p=read().products;if(q.query.cat)p=p.filter(x=>x.cat===q.query.cat);s.json(p)});
app.get('/api/categories',(q,s)=>s.json(read().categories));
app.get('/api/settings',(q,s)=>s.json({pay:PAY,shipping:SHIP}));

app.post('/api/register',(q,s)=>{if(limited(q,s))return;const{name,phone,password}=q.body,db=read();
 if(!name||!PH.test(phone||''))return s.status(400).json({error:'اكتب اسمك ورقم موبايل صحيح'});
 if(String(password||'').length<6)return s.status(400).json({error:'كلمة السر 6 حروف على الأقل'});
 if(db.users.some(u=>u.phone===phone))return s.status(409).json({error:'الرقم ده مسجل قبل كده، سجّل دخول'});
 db.users.push({name:String(name).slice(0,60),phone,pass:hash(password),date:new Date().toISOString()});write(db);
 s.json({token:mk(phone),name,phone})});
app.post('/api/login',(q,s)=>{if(limited(q,s))return;const u=read().users.find(x=>x.phone===q.body.phone);
 if(!u||!chk(String(q.body.password||''),u.pass))return s.status(401).json({error:'الرقم أو كلمة السر غلط'});
 s.json({token:mk(u.phone),name:u.name,phone:u.phone})});
app.get('/api/me',(q,s)=>{const ph=vf(q.get('x-user-token')),u=ph&&read().users.find(x=>x.phone===ph);u?s.json({name:u.name,phone:u.phone}):s.sendStatus(401)});

app.post('/api/orders',rc.single('receipt'),(q,s)=>{
 try{
  const b=q.body,db=read(),method=b.method;
  if(!['cod','instapay','cash'].includes(method))return s.status(400).json({error:'طريقة دفع غير صحيحة'});
  if(!PH.test(b.phone||''))return s.status(400).json({error:'رقم الموبايل غير صحيح'});
  if(!b.name||!b.address||!b.city)return s.status(400).json({error:'أكمل بيانات الشحن'});
  if(method!=='cod'&&!q.file)return s.status(400).json({error:'ارفع صورة إيصال التحويل'});
  const items=JSON.parse(b.items||'[]');if(!items.length)return s.status(400).json({error:'السلة فاضية'});
  let total=0;const lines=[];
  for(const it of items){const p=db.products.find(x=>x.id===it.id),n=parseInt(it.qty);
   if(!p||!(n>0))return s.status(400).json({error:'منتج غير صحيح'});
   if(p.stock<n)return s.status(400).json({error:'الكمية غير متاحة: '+p.ar});
   lines.push({id:p.id,ar:p.ar,qty:n,price:price(p)});total+=price(p)*n}
  lines.forEach(l=>db.products.find(x=>x.id===l.id).stock-=l.qty);
  const o={id:Date.now().toString(36).toUpperCase(),date:new Date().toISOString(),name:b.name.slice(0,60),phone:b.phone,account:vf(q.get('x-user-token')),city:b.city.slice(0,40),address:b.address.slice(0,200),note:(b.note||'').slice(0,200),method,receipt:q.file?q.file.filename:null,items:lines,subtotal:total,shipping:SHIP,total:total+SHIP,status:'new',paid:false};
  db.orders.unshift(o);write(db);s.json({id:o.id,total:o.total});
 }catch(e){s.status(400).json({error:'بيانات غير صحيحة'})}
});

app.post('/api/admin/login',(q,s)=>{if(limited(q,s))return;
 const a=Buffer.from(String(q.body.password||'')),b=Buffer.from(PASS);
 if(a.length!==b.length||!crypto.timingSafeEqual(a,b))return s.status(401).json({error:'كلمة السر غلط'});
 const t=crypto.randomBytes(24).toString('hex');tokens.add(t);s.json({token:t})});
app.get('/api/admin/orders',auth,(q,s)=>s.json(read().orders));
app.patch('/api/admin/orders/:id',auth,(q,s)=>{const db=read(),o=db.orders.find(x=>x.id===q.params.id);if(!o)return s.sendStatus(404);
 if(['new','confirmed','shipped','delivered','cancelled'].includes(q.body.status))o.status=q.body.status;
 if(typeof q.body.paid==='boolean')o.paid=q.body.paid;write(db);s.json(o)});
app.delete('/api/admin/orders/:id',auth,(q,s)=>{const db=read(),o=db.orders.find(x=>x.id===q.params.id);if(!o)return s.sendStatus(404);
 if(!((o.status==='delivered'&&o.paid)||o.status==='cancelled'))return s.status(400).json({error:'تقدر تمسح الطلب بعد التسليم والدفع، أو لو ملغي'});
 if(o.receipt)fs.unlink(path.join(UP,path.basename(o.receipt)),()=>{});
 db.orders=db.orders.filter(x=>x.id!==o.id);write(db);s.sendStatus(204)});
app.get('/api/admin/receipt/:f',auth,(q,s)=>s.sendFile(path.join(UP,path.basename(q.params.f))));

app.post('/api/admin/categories',auth,(q,s)=>{const n=String(q.body.name||'').trim().slice(0,50);if(!n)return s.status(400).json({error:'اكتب اسم القسم'});
 const db=read(),c={id:'c'+Date.now().toString(36),name:n};db.categories.push(c);write(db);s.json(c)});
app.put('/api/admin/categories/:id',auth,(q,s)=>{const db=read(),c=db.categories.find(x=>x.id===q.params.id),n=String(q.body.name||'').trim().slice(0,50);
 if(!c||!n)return s.sendStatus(400);c.name=n;write(db);s.json(c)});
app.delete('/api/admin/categories/:id',auth,(q,s)=>{const db=read();
 if(db.products.some(p=>p.cat===q.params.id))return s.status(400).json({error:'انقل منتجات القسم لقسم تاني الأول'});
 db.categories=db.categories.filter(c=>c.id!==q.params.id);write(db);s.sendStatus(204)});

app.post('/api/admin/products',auth,pimg.single('image'),(q,s)=>{const db=read(),p={id:'p'+Date.now().toString(36),...clean(q.body),img:q.file?'/products/'+q.file.filename:''};
 if(!db.categories.some(c=>c.id===p.cat)){rmImg(p.img);return s.status(400).json({error:'اختار قسم'})}db.products.push(p);write(db);s.json(p)});
app.put('/api/admin/products/:id',auth,pimg.single('image'),(q,s)=>{const db=read(),i=db.products.findIndex(x=>x.id===q.params.id);
 if(i<0){if(q.file)rmImg(q.file.filename);return s.sendStatus(404)}
 const old=db.products[i],n={id:old.id,...clean(q.body),img:old.img||''};
 if(q.file){rmImg(old.img);n.img='/products/'+q.file.filename}else if(q.body.removeImg==='1'){rmImg(old.img);n.img=''}
 db.products[i]=n;write(db);s.json(n)});
app.delete('/api/admin/products/:id',auth,(q,s)=>{const db=read(),p=db.products.find(x=>x.id===q.params.id);if(p)rmImg(p.img);
 db.products=db.products.filter(x=>x.id!==q.params.id);write(db);s.sendStatus(204)});

app.post('/api/admin/products/bulk',auth,(q,s)=>{const db=read(),rows=Array.isArray(q.body.rows)?q.body.rows.slice(0,500):[];let n=0;
 rows.forEach(r=>{const c=clean(r);if(c.ar&&c.price>0&&db.categories.some(x=>x.id===c.cat))db.products.push({id:'p'+Date.now().toString(36)+(n++),...c,img:''})});
 write(db);s.json({added:n,skipped:rows.length-n})});
app.get('/api/admin/backup',auth,(q,s)=>s.download(DB,'db-backup.json'));

app.listen(process.env.PORT||3000,()=>console.log('http://localhost:'+(process.env.PORT||3000)));
