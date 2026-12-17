const PROJECT='rawafed-learning';
const ORIGIN='https://fcyzfjsyzn-cell.github.io';
const API_KEY='AIzaSyCZurOK-kgSbc_w11omk-aF3UrMdpPmDm4';
const enc=new TextEncoder();
const base64url=bytes=>btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const unbase64=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
const json64=o=>base64url(enc.encode(JSON.stringify(o)));
const nowSec=()=>Math.floor(Date.now()/1000);
const randomUUID=()=>crypto.randomUUID();
const randomBytes=n=>({toString:()=>Array.from(crypto.getRandomValues(new Uint8Array(n)),b=>b.toString(16).padStart(2,'0')).join('')});
class HttpsError extends Error{constructor(code,message){super(message);this.code=code}}
const DELETE=Symbol('delete'),STAMP=Symbol('stamp');
const FieldValue={delete:()=>DELETE,serverTimestamp:()=>STAMP};
function val(x){if(Array.isArray(x))return {arrayValue:{values:x.map(val)}};if(x===null)return {nullValue:null};if(typeof x==='boolean')return {booleanValue:x};if(Number.isInteger(x))return {integerValue:String(x)};if(typeof x==='number')return {doubleValue:x};return {stringValue:String(x)}}
function decode(x){if('arrayValue'in x)return (x.arrayValue.values||[]).map(decode);if('mapValue'in x)return Object.fromEntries(Object.entries(x.mapValue.fields||{}).map(([k,v])=>[k,decode(v)]));if('integerValue'in x)return Number(x.integerValue);if('doubleValue'in x)return x.doubleValue;if('booleanValue'in x)return x.booleanValue;if('stringValue'in x)return x.stringValue;if('timestampValue'in x)return x.timestampValue;return null}
function snap(d){const fields=d?.fields;return {exists:!!fields,data:()=>fields?Object.fromEntries(Object.entries(fields).map(([k,v])=>[k,decode(v)])):undefined,id:d?.name?.split('/').pop()}}
function write(path,fields,merge){const update={name:path,fields:{}},transforms=[],mask=[];for(const [key,v] of Object.entries(fields)){if(v===STAMP){transforms.push({fieldPath:key,setToServerValue:'REQUEST_TIME'});continue}mask.push(key);if(v!==DELETE)update.fields[key]=val(v)}return {update,...(merge?{updateMask:{fieldPaths:mask}}:{}),...(transforms.length?{updateTransforms:transforms}:{})}}
async function fetchJson(url,options){const r=await fetch(url,options);const body=await r.json().catch(()=>({}));if(!r.ok){const e=new Error('upstream error');e.status=r.status;e.detail=body.error?.status||body.error?.message||'';throw e}return body}
async function createServices(env){
 const account=JSON.parse(env.FIREBASE_SERVICE_ACCOUNT||'{}');
 if(account.project_id!==PROJECT||!account.client_email||!account.private_key||!env.PIN_PEPPER||env.PIN_PEPPER.length<32||!env.ADMIN_UID)throw new HttpsError('failed-precondition','خدمة الدخول تحتاج إكمال الإعدادات.');
 const rsa=await crypto.subtle.importKey('pkcs8',unbase64(account.private_key.replace(/-----[^-]+-----|\s/g,'')),{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
 const hkey=await crypto.subtle.importKey('raw',enc.encode(env.PIN_PEPPER),{name:'HMAC',hash:'SHA-256'},false,['sign']);
 const hmac=async(kind,value)=>Array.from(new Uint8Array(await crypto.subtle.sign('HMAC',hkey,enc.encode(kind+'\0'+value))),b=>b.toString(16).padStart(2,'0')).join('');
 async function jwt(payload){const head=json64({alg:'RS256',typ:'JWT'}),body=head+'.'+json64(payload);return body+'.'+base64url(new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',rsa,enc.encode(body))))}
 const t=nowSec();
 const assertion=await jwt({iss:account.client_email,scope:'https://www.googleapis.com/auth/datastore https://www.googleapis.com/auth/identitytoolkit',aud:'https://oauth2.googleapis.com/token',iat:t,exp:t+3600});
 const oauth=await fetchJson('https://oauth2.googleapis.com/token',{method:'POST',body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion})});
 const headers={Authorization:'Bearer '+oauth.access_token,'Content-Type':'application/json'};
 const dbname='projects/'+PROJECT+'/databases/(default)',base='https://firestore.googleapis.com/v1/'+dbname+'/documents';
 const post=(url,body)=>fetchJson(url,{method:'POST',headers,body:JSON.stringify(body)});
 const fsread=async(path,tx)=>{try{return snap(await fetchJson('https://firestore.googleapis.com/v1/'+path+(tx?'?transaction='+encodeURIComponent(tx):''),{headers}))}catch(e){if(e.status===404)return snap(null);throw e}};
 const db={collection:c=>({limit:n=>({get:async()=>({docs:(await post(base+':runQuery',{structuredQuery:{from:[{collectionId:c}],limit:n}})).filter(x=>x.document).map(x=>snap(x.document))})}),doc:id=>({path:dbname+'/documents/'+c+'/'+id,get(){return fsread(this.path)}}),where:(field,op,value)=>({limit:n=>({get:async()=>({docs:(await post(base+':runQuery',{structuredQuery:{from:[{collectionId:c}],where:{fieldFilter:{field:{fieldPath:field},op:'EQUAL',value:val(value)}},limit:n}})).filter(x=>x.document).map(x=>snap(x.document))})})})}),runTransaction:async fn=>{
 for(let i=0;i<3;i++){let tx;try{tx=(await post(base+':beginTransaction',{options:{readWrite:{}}})).transaction;const writes=[];const result=await fn({get:r=>fsread(r.path,tx),set:(r,d,o)=>writes.push(write(r.path,d,o?.merge))});await post(base+':commit',{transaction:tx,writes});return result}catch(e){if(tx)await post(base+':rollback',{transaction:tx}).catch(()=>{});if(e.status!==409||i===2)throw e}}}};
 db.projected=async(c,fields,n)=>({docs:(await post(base+':runQuery',{structuredQuery:{select:{fields:fields.map(fieldPath=>({fieldPath}))},from:[{collectionId:c}],limit:n}})).filter(x=>x.document).map(x=>snap(x.document))});
 const authBase='https://identitytoolkit.googleapis.com/v1/projects/'+PROJECT+'/accounts';
 async function lookup(body){const r=await post(authBase+':lookup',body);const u=r.users?.[0];if(!u){const e=new Error('no user');e.code='auth/user-not-found';throw e}return {uid:u.localId,disabled:u.disabled===true,email:u.email||''}}
 const auth={listUsers:async()=>{let pageToken='',items=[];do{const query=new URLSearchParams({maxResults:'1000'});if(pageToken)query.set('nextPageToken',pageToken);const r=await fetchJson(authBase+':batchGet?'+query,{headers});items.push(...(r.users||[]).map(u=>({uid:u.localId,name:u.displayName||'',email:u.email||'',disabled:u.disabled===true,emailVerified:u.emailVerified===true})));pageToken=r.nextPageToken||'';if(items.length>10000)throw new HttpsError('resource-exhausted','عدد الحسابات يتطلب تقسيم العرض.')}while(pageToken);return items},setDisabled:(uid,disabled)=>post(authBase+':update',{localId:uid,disableUser:disabled}),getUserByEmail:email=>lookup({email:[email]}),getUser:uid=>lookup({localId:[uid]}),createUser:async({uid,displayName})=>{try{return await post(authBase,{localId:uid,displayName})}catch(e){if(e.detail.includes('DUPLICATE_LOCAL_ID')||e.detail.includes('LOCAL_ID_EXISTS'))e.code='auth/uid-already-exists';throw e}},createCustomToken:async(uid,claims)=>{const t=nowSec();return jwt({iss:account.client_email,sub:account.client_email,aud:'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',iat:t,exp:t+900,uid,claims})}};
 return {db,auth,hmac};
}
async function verifyAdminRequest(request,env,report=false){
 const token=request.headers.get('Authorization')?.replace(/^Bearer /,'');
 if(!token)return null;
 try{const r=await fetchJson('https://identitytoolkit.googleapis.com/v1/accounts:lookup?key='+API_KEY,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({idToken:token})});const u=r.users?.[0],claims=JSON.parse(new TextDecoder().decode(unbase64(token.split('.')[1])));if(!u||(!report&&u.localId!==env.ADMIN_UID)||u.disabled||claims.sub!==u.localId||claims.aud!==PROJECT||claims.iss!=='https://securetoken.google.com/'+PROJECT||(!report&&(!u.emailVerified||claims.email_verified!==true||!['password','google.com'].includes(claims.firebase?.sign_in_provider)))||(report&&!(claims.firebase?.sign_in_provider==='custom'?claims.rawafed_pin===true:u.emailVerified&&claims.email_verified===true&&['password','google.com'].includes(claims.firebase?.sign_in_provider))))return null;return {uid:u.localId,token:claims}}catch{return null}
}
function equal(a,b){if(typeof a!=='string'||typeof b!=='string'||a.length!==64||b.length!==64)return false;let d=0;for(let i=0;i<64;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0}

function makeHandlers(env,services){
const {db,auth,hmac}=services;const handlers={};
const clean=s=>String(s??'').normalize('NFKC').trim().replace(/\s+/g,' ').toLowerCase();
const digits=s=>String(s??'').replace(/[٠-٩]/g,c=>String(c.charCodeAt(0)-1632)).replace(/[۰-۹]/g,c=>String(c.charCodeAt(0)-1776));
const ref=(c,id)=>db.collection(c).doc(id);
function fail(){throw new HttpsError('permission-denied','تعذر الدخول. تحققي من الاسم والرقم السري أو استخدمي طريقة الدخول السابقة.');}
function requireAdmin(req){if(req.auth?.uid!==env.ADMIN_UID||req.auth?.token.email_verified!==true||req.auth?.token.firebase?.sign_in_provider==='custom')throw new HttpsError('permission-denied','هذه العملية للمشرفة العامة فقط.');}
function validateCode(req){if(digits(req.data?.code).trim()!=='2027')throw new HttpsError('permission-denied','الكود الموحد غير صحيح.');}
function timeState(snap,now,ms){const d=snap.data()||{};return now-(d.start||0)<ms?{start:d.start,count:d.count||0}:{start:now,count:0}}
async function rateRef(req,kind,key){return ref('rawafedPinRateLimits',await hmac(kind,key));}
function ip(req){return String(req.rawRequest.ip||'unknown').slice(0,128);}
function pinHash(key,pin){return hmac('pin',key+'\0'+pin);}
function acceptablePin(pin){return /^\d{6}$/.test(pin)&&!/^([0-9])\1{5}$/.test(pin)&&!/^([0-9]{2})\1{2}$/.test(pin)&&!/^([0-9]{3})\1$/.test(pin)&&!'0123456789012345'.includes(pin)&&!'9876543210987654'.includes(pin)&&!['112233','123123','654321','123321','159753','258025'].includes(pin);}
handlers.rawafedPinRegister=async req=>{
 validateCode(req);
 const name=String(req.data?.name??'').trim().replace(/\s+/g,' '),key=clean(name),pin=digits(req.data?.pin).trim(),confirm=digits(req.data?.confirm).trim();
 if(key.length<3||key.length>120)throw new HttpsError('invalid-argument','اكتبي اسمك الكامل.');
 if(pin!==confirm||!acceptablePin(pin))throw new HttpsError('invalid-argument','اختاري ستة أرقام غير متكررة أو متسلسلة، وأعيدي كتابتها.');
 // No unauthenticated linking or resetting of an existing account.
 if(String(req.data?.email??'').trim())throw new HttpsError('failed-precondition','للحفاظ على أعمالكِ، ادخلي بحساب البريد السابق. لا يمكن ربطه تلقائياً.');
 const alias=await hmac('alias',key),now=Date.now(),hour=3600000;
 const credential=ref('rawafedPinCredentials',alias),a=await rateRef(req,'register-alias',alias),n=await rateRef(req,'register-ip',ip(req)),g=ref('rawafedPinRateLimits','register-global');
 const exists=await db.runTransaction(async tx=>{
  const [as,ns,gs,old]=await Promise.all([tx.get(a),tx.get(n),tx.get(g),tx.get(credential)]);
  const ar=timeState(as,now,hour),nr=timeState(ns,now,hour),gr=timeState(gs,now,hour);
  if(ar.count>=3||nr.count>=20||gr.count>=100)throw new HttpsError('resource-exhausted','تكررت طلبات التسجيل؛ حاولي لاحقًا.');
  tx.set(a,{start:ar.start,count:ar.count+1});tx.set(n,{start:nr.start,count:nr.count+1});tx.set(g,{start:gr.start,count:gr.count+1});
  return old.exists;
 });
 if(exists)throw new HttpsError('already-exists','يوجد حساب بهذا الاسم. اختاري لدي حساب، أو استخدمي اسمًا مميزًا إذا تشابهت الأسماء.');
 const uid='rw_pin_'+randomUUID().replace(/-/g,''),version=randomUUID(),hash=await pinHash(key,pin);
 await auth.createUser({uid,displayName:name});
 if(uid===env.ADMIN_UID)throw new HttpsError('failed-precondition','حساب المشرفة يبقى بالبريد.');
 const owner=ref('rawafedPinAccess',uid),workspace=ref('teacherWorkspaces',uid);
 await db.runTransaction(async tx=>{
  const [old,access,ws]=await Promise.all([tx.get(credential),tx.get(owner),tx.get(workspace)]);
  if(old.exists||access.exists||ws.exists)throw new HttpsError('already-exists','هذا الحساب موجود؛ اختاري لدي حساب.');
  tx.set(credential,{uid,hash,version,active:true,updatedAt:FieldValue.serverTimestamp()});
  tx.set(owner,{version,active:true,alias,updatedAt:FieldValue.serverTimestamp()});
  tx.set(workspace,{name,subject:'',subjects:[],banks:[],revision:1,updatedAt:FieldValue.serverTimestamp()});
 });
 return {token:await auth.createCustomToken(uid,{rawafed_pin:true,rawafed_pin_version:version})};
};
handlers.rawafedPinPending=async req=>{
 requireAdmin(req);
 const snapshot=await db.collection('rawafedPinRequests').where('status','==','pending').limit(100).get();
 return {items:snapshot.docs.map(d=>({id:d.id,...d.data()})).filter(d=>d.expiresAtMs>Date.now()).map(d=>({id:d.id,name:d.name,email:d.email}))};
};
handlers.rawafedPinApprove=async req=>{
 requireAdmin(req);
 const id=String(req.data?.id??''),receipt=String(req.data?.receipt??'').trim().toUpperCase(),existingEmail=String(req.data?.existingEmail??'').trim().toLowerCase();
 if(!/^[a-f0-9-]{36}$/.test(id)||!(/^[A-F0-9]{8}$/.test(receipt)))throw new HttpsError('invalid-argument','أدخلي رقم الطلب الصحيح.');
 const pending=ref('rawafedPinRequests',id);
 const record=await pending.get(),d=record.data();
 if(!record.exists||d.status!=='pending'||d.expiresAtMs<=Date.now()||d.receipt!==receipt)throw new HttpsError('failed-precondition','الطلب غير متاح أو رقم الطلب غير صحيح.');
 if(d.email && d.email!==existingEmail)throw new HttpsError('failed-precondition','أكدّي بريد الحساب السابق المطابق قبل اعتماده. لا يجوز ربط بريد مختلف.');
 const credential=ref('rawafedPinCredentials',d.alias),prior=await credential.get();let uid;
 if(existingEmail){
  try{uid=(await auth.getUserByEmail(existingEmail)).uid}catch(e){if(e.code==='auth/user-not-found')throw new HttpsError('not-found','لم يوجد هذا البريد؛ تحققي منه أولًا.');throw e}
 }else if(prior.exists){
  // A verified admin must explicitly approve a reset (receipt + identity check).
  if(req.data?.resetExisting!==true)throw new HttpsError('already-exists','هذا الاسم لديه حساب. إذا تحققتِ من الهوية، اختاري استعادة الرقم ثم الاعتماد.');
  uid=prior.data().uid;
 }else{
  // Stable uid for retries, while all actual data access is granted only after the transaction.
  uid='rw_pin_'+id.replace(/-/g,'');
  try{await auth.createUser({uid,displayName:d.name})}catch(e){if(e.code!=='auth/uid-already-exists')throw e;}
 }
 if(uid===env.ADMIN_UID)throw new HttpsError('failed-precondition','حساب المشرفة يبقى بالبريد.');
 const owner=ref('rawafedPinAccess',uid),version=randomUUID();
 await db.runTransaction(async tx=>{
  const [pendingNow,old,ownerNow]=await Promise.all([tx.get(pending),tx.get(credential),tx.get(owner)]);
  const current=pendingNow.data();
  if(!pendingNow.exists||current.status!=='pending'||current.expiresAtMs<=Date.now()||current.receipt!==receipt||current.alias!==d.alias||current.hash!==d.hash)throw new HttpsError('failed-precondition','الطلب غير قابل للاعتماد.');
  if(old.exists&&old.data().uid!==uid)throw new HttpsError('already-exists','الاسم مرتبط بحساب مختلف.');
  if(ownerNow.exists&&ownerNow.data().alias!==d.alias)throw new HttpsError('already-exists','الحساب مرتبط باسم مختلف.');
  tx.set(credential,{uid,hash:d.hash,version,active:true,updatedAt:FieldValue.serverTimestamp()});
  tx.set(owner,{version,active:true,alias:d.alias,updatedAt:FieldValue.serverTimestamp()});
  tx.set(pending,{status:'approved',approvedAt:FieldValue.serverTimestamp(),hash:FieldValue.delete()},{merge:true});
 });
 return {name:d.name};
};
handlers.rawafedPinReject=async req=>{
 requireAdmin(req);
 const id=String(req.data?.id??'');
 if(!/^[a-f0-9-]{36}$/.test(id))throw new HttpsError('invalid-argument','طلب غير صالح.');
 await db.runTransaction(async tx=>{const r=ref('rawafedPinRequests',id),s=await tx.get(r);if(s.exists&&s.data().status==='pending')tx.set(r,{status:'rejected',hash:FieldValue.delete(),rejectedAt:FieldValue.serverTimestamp()},{merge:true})});
 return {ok:true};
};
handlers.rawafedPinLogin=async req=>{
 validateCode(req);
 const key=clean(req.data?.name),pin=digits(req.data?.pin).trim();
 if(key.length<3||key.length>120||!/^\d{6}$/.test(pin))fail();
 const credential=ref('rawafedPinCredentials',await hmac('alias',key)),now=Date.now(),windowMs=30*60*1000;
 const netref=await rateRef(req,'network',ip(req)),aliasRate=await rateRef(req,'rate',key),globalRef=ref('rawafedPinRateLimits','global');
 const result=await db.runTransaction(async tx=>{
  const [doc,net,rate,global]=await Promise.all([tx.get(credential),tx.get(netref),tx.get(aliasRate),tx.get(globalRef)]);
  const n=timeState(net,now,windowMs),a=timeState(rate,now,windowMs),g=timeState(global,now,windowMs*2);
  if(n.count>=30||a.count>=5||g.count>=150)return null;
  const d=doc.exists?doc.data():null,ok=equal(d?.hash||'0'.repeat(64),(await pinHash(key,pin)))&&d?.active===true;
  if(!ok){tx.set(netref,{start:n.start,count:n.count+1});tx.set(aliasRate,{start:a.start,count:a.count+1});tx.set(globalRef,{start:g.start,count:g.count+1});return null}
  const access=await tx.get(ref('rawafedPinAccess',d.uid));
  if(!access.exists||access.data().active!==true||access.data().version!==d.version)return null;
  return {uid:d.uid,version:d.version};
 });
 if(!result)fail();const user=await auth.getUser(result.uid);if(user.disabled||user.uid===env.ADMIN_UID)fail();
 return {token:await auth.createCustomToken(result.uid,{rawafed_pin:true,rawafed_pin_version:result.version})};
};

handlers.rawafedParticipantStart=async req=>{
 const d=req.data,qid=String(d.quizId||''),aid=String(d.attemptId||'');
 const name=String(d.name||'').normalize('NFKC').trim().replace(/\s+/g,' '),className=digits(String(d.className||'').normalize('NFKC')).trim().replace(/\s+/g,' ');
 if(!/^[a-f0-9]{64}$/.test(qid)||!/^[a-f0-9-]{36}$/.test(aid)||name.length<2||name.length>100||className.length<1||className.length>30||d.consent!==true)throw new HttpsError('invalid-argument','أكملي الاسم والفصل وأكدي المشاركة.');
 const key=await hmac('report-attempt',aid),entry=ref('rawafedParticipants',key),quiz=ref('publishedQuizzes',qid),rate=await rateRef(req,'participant-start',ip(req));
 return db.runTransaction(async tx=>{
 const [er,qr,lr]=await Promise.all([tx.get(entry),tx.get(quiz),tx.get(rate)]);
 if(er.exists){const e=er.data();if(e.quizId!==qid||e.name!==name||e.className!==className)throw new HttpsError('invalid-argument','محاولة غير صالحة.');return {recorded:true}}
 const q=qr.data();if(!q?.ownerUid||!Array.isArray(q.qs)||!q.qs.length||Date.parse(q.updatedAt)!==d.version)throw new HttpsError('failed-precondition','تغيرت المسابقة؛ افتحيها مجددًا.');
 const now=Date.now(),lim=timeState(lr,now,3600000);if(lim.count>=180)throw new HttpsError('resource-exhausted','حاولي مجددًا بعد قليل.');
 tx.set(rate,{start:lim.start,count:lim.count+1});
 tx.set(entry,{quizId:qid,ownerUid:q.ownerUid,teacher:q.teacher,subject:q.subject,grade:q.grade,chapter:q.chapter,name,className,version:d.version,startedAt:now,completed:false});
 return {recorded:true};
 });
};
handlers.rawafedReportAttempt=async req=>{
 const d=req.data, qid=String(d.quizId||''), aid=String(d.attemptId||'');
 if(!/^[a-f0-9]{64}$/.test(qid)||!/^[a-f0-9-]{36}$/.test(aid)||!Array.isArray(d.answers)||d.answers.length>500)throw new HttpsError('invalid-argument','بيانات المحاولة غير صالحة.');
 const quiz=ref('publishedQuizzes',qid),stat=ref('rawafedReportStats',qid),receipt=ref('rawafedReportReceipts',await hmac('report-attempt',aid)),rate=await rateRef(req,'report-ip',ip(req));
 return db.runTransaction(async tx=>{
 const entry=ref('rawafedParticipants',await hmac('report-attempt',aid));
 const [qr,sr,rr,lr,er]=await Promise.all([tx.get(quiz),tx.get(stat),tx.get(receipt),tx.get(rate),tx.get(entry)]);
 if(rr.exists){if(rr.data().quizId!==qid)throw new HttpsError('invalid-argument','محاولة غير صالحة.');return {recorded:true}}
 const q=qr.data();if(!q||!Array.isArray(q.qs)||q.qs.length!==d.answers.length||!q.qs.length||!q.ownerUid||Date.parse(q.updatedAt)!==d.version||d.answers.some((a,i)=>!Number.isInteger(a)||a< -1||a>=q.qs[i].options.length))throw new HttpsError('failed-precondition','تغيرت المسابقة أو لم تعد متاحة.');
 const now=Date.now(),lim=timeState(lr,now,3600000);if(lim.count>=180)throw new HttpsError('resource-exhausted','حاولي المزامنة لاحقًا.');
 const score=q.qs.filter((x,i)=>x.answer===d.answers[i]).length,percent=Math.round(score*100/q.qs.length),passed=score*100>=q.pass*q.qs.length;
 const old=sr.data()||{};if(old.ownerUid&&old.ownerUid!==q.ownerUid)throw new HttpsError('failed-precondition','تغير مالك المسابقة.');
 tx.set(rate,{start:lim.start,count:lim.count+1});
 tx.set(stat,{ownerUid:q.ownerUid,teacher:q.teacher,subject:q.subject,grade:q.grade,chapter:q.chapter,attempts:(old.attempts||0)+1,passed:(old.passed||0)+Number(passed),totalPercent:(old.totalPercent||0)+percent,perfect:(old.perfect||0)+Number(score===q.qs.length),firstAt:old.firstAt||now,lastAt:now},{merge:true});
 if(er.exists){const e=er.data();if(e.quizId!==qid||e.version!==d.version||e.ownerUid!==q.ownerUid)throw new HttpsError('invalid-argument','محاولة غير صالحة.');tx.set(entry,{completed:true,completedAt:now,score,total:q.qs.length,percent,passed},{merge:true});}
 tx.set(receipt,{quizId:qid,passed,surveyDone:false,createdAt:now});
 return {recorded:true};
 });
};
handlers.rawafedReportSurvey=async req=>{
 const d=req.data,aid=String(d.attemptId||'');if(!/^[a-f0-9-]{36}$/.test(aid)||!Array.isArray(d.survey)||d.survey.length!==4||d.survey.some(v=>![1,2,3].includes(v)))throw new HttpsError('invalid-argument','استبيان غير صالح.');
 const receipt=ref('rawafedReportReceipts',await hmac('report-attempt',aid));
 return db.runTransaction(async tx=>{const rs=await tx.get(receipt),r=rs.data();if(!r?.passed)throw new HttpsError('failed-precondition','المحاولة غير مسجلة.');if(r.surveyDone)return {recorded:true};const stat=ref('rawafedReportStats',r.quizId),s=(await tx.get(stat)).data();if(!s)throw new HttpsError('not-found','التقرير غير متاح.');const update={surveyCount:(s.surveyCount||0)+1};d.survey.forEach((v,i)=>update['agree'+i]=(s['agree'+i]||0)+Number(v===3));tx.set(stat,update,{merge:true});tx.set(receipt,{surveyDone:true},{merge:true});return {recorded:true}});
};
handlers.rawafedCertificatePrint=async req=>{
 const aid=String(req.data.attemptId||'');if(!/^[a-f0-9-]{36}$/.test(aid))throw new HttpsError('invalid-argument','محاولة غير صالحة.');
 const key=await hmac('report-attempt',aid),receipt=ref('rawafedReportReceipts',key),entry=ref('rawafedParticipants',key);
 return db.runTransaction(async tx=>{const [rr,er]=await Promise.all([tx.get(receipt),tx.get(entry)]),r=rr.data(),e=er.data();if(!r?.passed||!r.surveyDone||!e?.completed||!e.passed||r.quizId!==e.quizId)throw new HttpsError('failed-precondition','المحاولة الرسمية غير مكتملة.');if(!e.printRequestedAt)tx.set(entry,{printRequestedAt:Date.now()},{merge:true});return {recorded:true};});
};
async function reportAccess(req){
 const u=req.auth;if(!u)throw new HttpsError('permission-denied','سجلي الدخول بحساب المعلمة.');
 const admin=u.uid===env.ADMIN_UID&&u.token.email_verified===true&&u.token.firebase?.sign_in_provider!=='custom';
 if(u.token.firebase?.sign_in_provider==='custom'){const a=(await ref('rawafedPinAccess',u.uid).get()).data();if(!a?.active||a.version!==u.token.rawafed_pin_version||u.token.rawafed_pin!==true)throw new HttpsError('permission-denied','الحساب غير مفعل.');}
 else if(u.token.email_verified!==true)throw new HttpsError('permission-denied','أكدي البريد أولًا.');
 return {u,admin};
}
handlers.rawafedParticipants=async req=>{
 const {u,admin}=await reportAccess(req),c=db.collection('rawafedParticipants');
 const snapshot=await (admin?c.limit(10001):c.where('ownerUid','==',u.uid).limit(10001)).get();
 if(snapshot.docs.length>10000)throw new HttpsError('resource-exhausted','عدد المشاركات تجاوز حد العرض؛ يلزم تقسيمها إلى فترات.');
 return {admin,items:snapshot.docs.map(x=>{const {name,className,teacher,subject,grade,chapter,startedAt,completed,completedAt,score,total,percent,passed,ownerUid,printRequestedAt}=x.data();return {name,className,teacher,subject,grade,chapter,startedAt,completed,completedAt,score,total,percent,passed,ownerUid,printRequestedAt}})};
};
handlers.rawafedReports=async req=>{
 const {u,admin}=await reportAccess(req);
 const c=db.collection('rawafedReportStats'),snapshot=await (admin?c.limit(501):c.where('ownerUid','==',u.uid).limit(501)).get();
 if(snapshot.docs.length>500)throw new HttpsError('resource-exhausted','يتطلب هذا العدد تقسيم التقارير إلى فترات.');
 return {admin,items:snapshot.docs.map(x=>x.data())};
};

async function adminTarget(req){
 requireAdmin(req);
 const uid=String(req.data?.uid||'');
 if(!/^[a-zA-Z0-9_-]{1,128}$/.test(uid)||uid===env.ADMIN_UID)throw new HttpsError('invalid-argument','الحساب غير صالح للإدارة.');
 try{return {uid,user:await auth.getUser(uid)}}catch(e){if(e.code==='auth/user-not-found')throw new HttpsError('not-found','الحساب غير موجود.');throw e}
}
handlers.rawafedAdminDashboard=async req=>{
 requireAdmin(req);
 const enabled=env.ENABLE_REPORTS==='yes';
 const [users,ws,access,quizzes,stats]=await Promise.all([auth.listUsers(),db.projected('teacherWorkspaces',['name','subject','subjects'],10001),db.projected('rawafedPinAccess',['active'],10001),db.projected('publishedQuizzes',['ownerUid'],10001),enabled?db.projected('rawafedReportStats',['ownerUid','attempts','passed','surveyCount'],10001):Promise.resolve({docs:[]})]);
 if([ws,access,quizzes,stats].some(x=>x.docs.length>10000))throw new HttpsError('resource-exhausted','عدد السجلات يتطلب تقسيم العرض.');
 const w=new Map(ws.docs.map(x=>[x.id,x.data()])),a=new Map(access.docs.map(x=>[x.id,x.data()])),counts=new Map();
 const count=id=>{if(!counts.has(id))counts.set(id,{quizzes:0,attempts:0,passed:0,surveys:0});return counts.get(id)};
 for(const doc of quizzes.docs){const id=doc.data().ownerUid;if(id)count(id).quizzes++}
 for(const doc of stats.docs){const d=doc.data();if(!d.ownerUid)continue;const c=count(d.ownerUid);c.attempts+=Number(d.attempts)||0;c.passed+=Number(d.passed)||0;c.surveys+=Number(d.surveyCount)||0}
 const items=users.filter(u=>u.uid!==env.ADMIN_UID&&(w.has(u.uid)||a.has(u.uid)||u.email||counts.has(u.uid))).map(u=>{const d=w.get(u.uid)||{},pin=a.get(u.uid);return {uid:u.uid,name:d.name||u.name||u.email||'حساب بلا اسم',loginName:u.name||'',email:u.email,subjects:[...new Set([d.subject,...(Array.isArray(d.subjects)?d.subjects:[])].filter(x=>typeof x==='string'&&x))],pin:!!pin,active:!u.disabled&&(pin?pin.active===true:u.emailVerified),disabled:u.disabled||(pin&&pin.active!==true)||false,...count(u.uid)}});
 return {items,reportsEnabled:enabled,totals:{...([...counts.values()].reduce((out,c)=>{for(const k of Object.keys(c))out[k]+=c[k];return out},{quizzes:0,attempts:0,passed:0,surveys:0}))}};
};
handlers.rawafedAdminSetActive=async req=>{
 const {uid,user}=await adminTarget(req);const active=req.data.active;
 if(typeof active!=='boolean')throw new HttpsError('invalid-argument','اختاري حالة الحساب.');
 const owner=ref('rawafedPinAccess',uid);
 await db.runTransaction(async tx=>{
  const a=(await tx.get(owner)).data();if(!a)return;
  const c=ref('rawafedPinCredentials',a.alias),d=(await tx.get(c)).data();
  if(!d||d.uid!==uid)throw new HttpsError('failed-precondition','تعذر مطابقة حساب الرقم السري.');
  if(a.active===active&&d.active===active&&a.version===d.version)return;
  const version=randomUUID();tx.set(owner,{active,version,updatedAt:FieldValue.serverTimestamp()},{merge:true});tx.set(c,{active,version,updatedAt:FieldValue.serverTimestamp()},{merge:true});
 });
 if(user.disabled===active)await auth.setDisabled(uid,!active);
 return {ok:true};
};
handlers.rawafedAdminResetPin=async req=>{
 const {uid}=await adminTarget(req),key=clean(req.data.loginName);
 if(key.length<3||key.length>120)throw new HttpsError('invalid-argument','اكتبي اسم الدخول الأصلي.');
 const alias=await hmac('alias',key),owner=ref('rawafedPinAccess',uid),credential=ref('rawafedPinCredentials',alias);
 let pin;do{let x;do{x=crypto.getRandomValues(new Uint32Array(1))[0]}while(x>=4294800000);pin=String(100000+x%900000)}while(!acceptablePin(pin));
 const hash=await pinHash(key,pin),version=randomUUID(),rate=await rateRef(req,'rate',key);
 await db.runTransaction(async tx=>{
  const [as,cs]=await Promise.all([tx.get(owner),tx.get(credential)]),a=as.data(),c=cs.data();
  if(!a||!c||a.alias!==alias||c.uid!==uid)throw new HttpsError('failed-precondition','اسم الدخول لا يطابق هذا الحساب.');
  tx.set(credential,{hash,version,updatedAt:FieldValue.serverTimestamp()},{merge:true});
  tx.set(owner,{version,updatedAt:FieldValue.serverTimestamp()},{merge:true});
  tx.set(rate,{start:0,count:0});
 });
 return {pin};
};

return handlers;
}
export default {async fetch(request,env){
 const origin=request.headers.get('Origin');const headers={'Content-Type':'application/json','Cache-Control':'no-store','Access-Control-Allow-Origin':ORIGIN,'Access-Control-Allow-Methods':'POST, OPTIONS','Access-Control-Allow-Headers':'Content-Type, Authorization','Vary':'Origin'};
 const respond=(body,status=200)=>new Response(JSON.stringify(body),{status,headers});
 if(request.method==='GET')return respond({service:'rawafed-login',version:'20261217-six-reports',reportsEnabled:env.ENABLE_REPORTS==='yes',configured:!!(env.ENABLE_PIN==='yes'&&env.FIREBASE_SERVICE_ACCOUNT&&env.PIN_PEPPER&&env.ADMIN_UID)});
 if(origin!==ORIGIN)return respond({error:{status:'PERMISSION_DENIED',message:'Origin not allowed'}},403);
 if(request.method==='OPTIONS')return new Response(null,{status:204,headers});
 if(request.method!=='POST')return respond({},405);
 try{
  const route=new URL(request.url).pathname.slice(1);
  const isReport=['rawafedReportAttempt','rawafedReportSurvey','rawafedReports','rawafedParticipantStart','rawafedParticipants','rawafedCertificatePrint'].includes(route);
  if(isReport?env.ENABLE_REPORTS!=='yes':env.ENABLE_PIN!=='yes')throw new HttpsError('failed-precondition',isReport?'خدمة التقارير لم تُفعّل بعد.':'خدمة الدخول لم تُفعّل بعد.');
  if(!isReport&&!['rawafedPinRegister','rawafedPinLogin','rawafedPinPending','rawafedPinApprove','rawafedPinReject','rawafedAdminDashboard','rawafedAdminSetActive','rawafedAdminResetPin'].includes(route))return respond({},404);
  const raw=await request.text();if(raw.length>4096)throw new HttpsError('invalid-argument','طلب غير صالح.');
  const data=JSON.parse(raw).data;if(!data||typeof data!=='object'||Array.isArray(data))throw new HttpsError('invalid-argument','طلب غير صالح.');
  const isAdmin=['rawafedPinPending','rawafedPinApprove','rawafedPinReject','rawafedAdminDashboard','rawafedAdminSetActive','rawafedAdminResetPin'].includes(route);
  const privateReport=['rawafedReports','rawafedParticipants'].includes(route);
  const identity=(isAdmin||privateReport)?await verifyAdminRequest(request,env,privateReport):null;
  if((isAdmin||privateReport)&&!identity)throw new HttpsError('permission-denied','هذه العملية للمشرفة العامة فقط.');
  const services=await createServices(env);const handlers=makeHandlers(env,services);
  const result=await handlers[route]({data,auth:identity,rawRequest:{ip:request.headers.get('CF-Connecting-IP')||'unknown'}});
  return respond({data:result});
 }catch(e){const code=e instanceof HttpsError?e.code:'internal';return respond({error:{status:code.toUpperCase().replace(/-/g,'_'),message:e instanceof HttpsError?e.message:'تعذر إكمال العملية. حاولي لاحقًا.'}},({'permission-denied':403,'invalid-argument':400,'resource-exhausted':429,'not-found':404,'already-exists':409,'failed-precondition':412})[code]||500)}
}};
