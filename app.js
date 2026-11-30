import {initializeApp} from "https://www.gstatic.com/firebasejs/10.14.1/firebase-app.js";
import {getFirestore,doc,getDoc,setDoc,updateDoc,deleteDoc,collection,query,where,getDocs} from "https://www.gstatic.com/firebasejs/10.14.1/firebase-firestore.js";

const firebaseConfig={
  apiKey:"AIzaSyCoQRMIiADJ3HgDsj1jBw7xx1IIr4VZlOU",
  authDomain:"tijori-2e4e3.firebaseapp.com",
  projectId:"tijori-2e4e3",
  storageBucket:"tijori-2e4e3.firebasestorage.app",
  messagingSenderId:"810871181555",
  appId:"1:810871181555:web:dd53bc915724cbb8de6786"
};
const fs=getFirestore(initializeApp(firebaseConfig));

const $=q=>document.querySelector(q);
const E=new TextEncoder(),D=new TextDecoder();
const rnd=n=>crypto.getRandomValues(new Uint8Array(n));
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const MAXFILE=25*1048576, CH=512*1024, ITER=300000;

/* ---------- ताला (AES-256-GCM) ---------- */
function b64e(u){let s='';for(let i=0;i<u.length;i+=0x8000)s+=String.fromCharCode.apply(null,u.subarray(i,i+0x8000));return btoa(s)}
function b64d(s){const b=atob(s),u=new Uint8Array(b.length);for(let i=0;i<b.length;i++)u[i]=b.charCodeAt(i);return u}
async function seal(k,u8){const iv=rnd(12);const c=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv},k,u8));const o=new Uint8Array(12+c.length);o.set(iv);o.set(c,12);return o}
async function unseal(k,o){return new Uint8Array(await crypto.subtle.decrypt({name:'AES-GCM',iv:o.slice(0,12)},k,o.slice(12)))}
const importMk=raw=>crypto.subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
async function derive(num,pin,salt){
  const b=await crypto.subtle.importKey('raw',E.encode(num+':'+pin),'PBKDF2',false,['deriveKey']);
  return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITER,hash:'SHA-256'},b,{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
}
async function vidOf(num){const h=new Uint8Array(await crypto.subtle.digest('SHA-256',E.encode('tijori-v1:'+num)));return Array.from(h,x=>x.toString(16).padStart(2,'0')).join('')}
function genNumber(){let s='';while(s.length<16){const b=rnd(1)[0];if(b<250)s+=String(b%10)}return s}
const fmt=n=>n.replace(/(\d{4})(?=\d)/g,'$1 ');

/* ---------- इस फ़ोन की याददाश्त (सिर्फ़ "मेरा फ़ोन" में) ---------- */
let idbc=null;
function idb(){return idbc?Promise.resolve(idbc):new Promise((ok,no)=>{const r=indexedDB.open('tj',1);r.onupgradeneeded=()=>r.result.createObjectStore('kv');r.onsuccess=()=>{idbc=r.result;ok(idbc)};r.onerror=()=>no(r.error)})}
async function idbGet(k){const d=await idb();return new Promise((ok,no)=>{const r=d.transaction('kv').objectStore('kv').get(k);r.onsuccess=()=>ok(r.result);r.onerror=()=>no(r.error)})}
async function idbSet(k,v){const d=await idb();return new Promise((ok,no)=>{const r=d.transaction('kv','readwrite').objectStore('kv').put(v,k);r.onsuccess=()=>ok();r.onerror=()=>no(r.error)})}
async function idbDel(k){const d=await idb();return new Promise((ok,no)=>{const r=d.transaction('kv','readwrite').objectStore('kv').delete(k);r.onsuccess=()=>ok();r.onerror=()=>no(r.error)})}

/* ---------- हालत ---------- */
let S=null;            // {vid,number,mk,mkRaw,mine}
let items=[],tab='file',urls=[],idle=null,hiddenAt=0,busyUp=false;

const SC=['start','create','number','login','vault'];
function show(id){
  SC.forEach(s=>$('#s-'+s).hidden=s!==id);
  $('#tabs').hidden=id!=='vault';
  if(id!=='vault')$('#fab').hidden=true;
  closeSheet();scrollTo(0,0);
}
function toast(t){const e=$('#toast');e.textContent=t;e.hidden=false;clearTimeout(toast.t);toast.t=setTimeout(()=>e.hidden=true,3000)}
function busy(btn,on,txt){if(on){btn.dataset.h=btn.innerHTML;btn.disabled=true;btn.textContent=txt||'रुकिए...'}else{btn.disabled=false;btn.innerHTML=btn.dataset.h||btn.innerHTML}}
function errMsg(x){
  const c=(x&&(x.code||x.message))||'';
  if(String(c).includes('permission'))return 'सर्वर के नियम (Rules) Publish नहीं हुए। Firebase में जाकर Rules दोबारा Publish कीजिए।';
  if(String(c).includes('unavailable')||String(c).includes('network')||String(c).includes('offline'))return 'इंटरनेट नहीं चल रहा। थोड़ी देर बाद कोशिश कीजिए।';
  return 'कुछ गड़बड़ हुई। दोबारा कोशिश कीजिए।';
}
const vref=()=>doc(fs,'vaults',S.vid);
const iref=id=>doc(fs,'vaults',S.vid,'items',id);

/* ---------- शुरू ---------- */
async function init(){
  show('start');
  try{const dv=await idbGet('dev');$('#fpgo').hidden=!(dv&&window.PublicKeyCredential)}catch{}
}
$('#to-login').onclick=()=>{$('#e-login').textContent='';show('login')};
$('#to-create').onclick=()=>{$('#e-create').textContent='';show('create')};
document.querySelectorAll('[data-back]').forEach(b=>b.onclick=()=>show('start'));
$('#l-num').addEventListener('input',e=>{const d=e.target.value.replace(/\D/g,'').slice(0,16);e.target.value=fmt(d)});

/* ---------- नई तिजोरी ---------- */
$('#c-go').onclick=async()=>{
  const a=$('#c-pin').value,b=$('#c-pin2').value,e=$('#e-create');e.textContent='';
  if(a.length<6){e.textContent='पिन कम से कम 6 अंक या अक्षर का रखिए।';return}
  if(a!==b){e.textContent='दोनों पिन एक जैसे नहीं हैं।';return}
  const btn=$('#c-go');busy(btn,true,'बन रही है...');
  try{
    const num=genNumber(),id=await vidOf(num),salt=rnd(16),mkRaw=rnd(32);
    const wk=await seal(await derive(num,a,salt),mkRaw);
    await setDoc(doc(fs,'vaults',id),{s:b64e(salt),wk:b64e(wk),at:Date.now()});
    S={vid:id,number:num,mkRaw,mk:await importMk(mkRaw),mine:false};
    if($('#c-mine').checked){
      try{await registerDevice();S.mine=true}catch(x){toast('फिंगर चालू नहीं हो पाया, पासवर्ड से खुलेगा।')}
    }
    $('#c-pin').value=$('#c-pin2').value='';
    $('#n-show').textContent=fmt(num);
    $('#n-wa').href='https://wa.me/?text='+encodeURIComponent('मेरी तिजोरी का नंबर: '+fmt(num));
    show('number');
  }catch(x){e.textContent=errMsg(x)}
  busy(btn,false);
};
$('#n-copy').onclick=async()=>{try{await navigator.clipboard.writeText(S.number);toast('कॉपी हो गया')}catch{toast('कॉपी नहीं हुआ, नंबर काग़ज़ पर लिख लीजिए')}};
$('#n-done').onclick=()=>enterVault();

/* ---------- खोलना ---------- */
$('#l-go').onclick=login;
$('#l-pin').addEventListener('keydown',e=>{if(e.key==='Enter')login()});
async function login(){
  const num=$('#l-num').value.replace(/\D/g,''),pin=$('#l-pin').value,e=$('#e-login');e.textContent='';
  if(num.length!==16){e.textContent='नंबर में 16 अंक होने चाहिए।';return}
  if(!pin){e.textContent='पिन लिखिए।';return}
  const btn=$('#l-go');busy(btn,true,'खुल रही है...');
  try{
    const id=await vidOf(num),snap=await getDoc(doc(fs,'vaults',id));
    if(!snap.exists()){await sleep(900);e.textContent='ऐसी तिजोरी नहीं मिली। नंबर जाँचिए।'}
    else{
      const v=snap.data();let mkRaw=null;
      try{mkRaw=await unseal(await derive(num,pin,b64d(v.s)),b64d(v.wk))}catch{}
      if(!mkRaw){await sleep(1200);e.textContent='पिन ग़लत है।'}
      else{
        S={vid:id,number:num,mkRaw,mk:await importMk(mkRaw),mine:false};
        if($('#l-mine').checked){try{await registerDevice();S.mine=true}catch{toast('फिंगर चालू नहीं हो पाया, इस बार सिर्फ़ खोल रहे हैं।')}}
        $('#l-num').value=$('#l-pin').value='';
        await enterVault();
      }
    }
  }catch(x){e.textContent=errMsg(x)}
  busy(btn,false);
}

/* ---------- फिंगर (सिर्फ़ अपने फ़ोन पर) ---------- */
async function registerDevice(){
  if(!window.PublicKeyCredential)throw new Error('nofp');
  const c=await navigator.credentials.create({publicKey:{challenge:rnd(32),rp:{name:'मेरी तिजोरी'},user:{id:rnd(16),name:'tijori',displayName:'तिजोरी'},
    pubKeyCredParams:[{type:'public-key',alg:-7},{type:'public-key',alg:-257}],
    authenticatorSelection:{authenticatorAttachment:'platform',userVerification:'required',residentKey:'discouraged'},timeout:60000}});
  const dk=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  const w=await seal(dk,E.encode(JSON.stringify({number:S.number,mk:b64e(S.mkRaw)})));
  await idbSet('dev',{id:c.rawId,dk,w});
}
$('#fpgo').onclick=async()=>{
  const e=$('#e-start');e.textContent='';
  try{
    const dv=await idbGet('dev');
    await navigator.credentials.get({publicKey:{challenge:rnd(32),allowCredentials:[{type:'public-key',id:dv.id}],userVerification:'required',timeout:60000}});
    const j=JSON.parse(D.decode(await unseal(dv.dk,dv.w)));const mkRaw=b64d(j.mk);
    S={vid:await vidOf(j.number),number:j.number,mkRaw,mk:await importMk(mkRaw),mine:true};
    const snap=await getDoc(vref());
    if(!snap.exists()){S=null;e.textContent='यह तिजोरी अब सर्वर पर नहीं है।';return}
    await enterVault();
  }catch(x){S=null;e.textContent='फिंगर नहीं चला। नंबर और पिन से खोलिए।'}
};
async function fpState(){
  const dv=await idbGet('dev').catch(()=>null);
  $('#fp-state').textContent=!window.PublicKeyCredential?'इस फ़ोन या ब्राउज़र में फिंगर नहीं चल सकता।':dv?'इस फ़ोन पर फिंगर चालू है।':'इस फ़ोन पर फिंगर बंद है।';
  $('#fp-on').hidden=!window.PublicKeyCredential||!!dv;$('#fp-off').hidden=!dv;
}
$('#fp-on').onclick=async()=>{
  const e=$('#e-fp');e.textContent='';
  try{await registerDevice();S.mine=true;toast('फिंगर चालू हो गया');fpState();setLockText()}catch{e.textContent='फिंगर चालू नहीं हो पाया। फ़ोन में फिंगर या स्क्रीन लॉक लगा है या नहीं देखिए।'}
};
$('#fp-off').onclick=async()=>{await idbDel('dev');S.mine=false;toast('फिंगर हटा दिया');fpState();setLockText()};

/* ---------- तिजोरी के अंदर ---------- */
function setLockText(){
  $('#v-locktxt').textContent=S&&S.mine?'बंद करो':'इस फ़ोन से हटाओ';
  $('#v-guest').hidden=!(S&&!S.mine);
}
async function enterVault(){
  show('vault');tab='file';setLockText();bump();await setTab('file');
}
$('#tabs').onclick=e=>{const b=e.target.closest('button');if(b)setTab(b.dataset.t)};
const TITLES={file:'फ़ाइलें',note:'कॉन्टैक्ट/नोट',set:'सेटिंग'};
async function setTab(t){
  tab=t;closeSheet();
  document.querySelectorAll('#tabs button').forEach(b=>b.setAttribute('aria-selected',b.dataset.t===t));
  $('#v-title').textContent=TITLES[t];
  ['file','note','set'].forEach(k=>$('#pane-'+k).hidden=k!==t);
  $('#fab').hidden=t==='set';
  $('#fabt').textContent=t==='file'?'फ़ाइल जोड़ो':'नया जोड़ो';
  if(t==='set'){await fpState();return}
  await loadList();
}
async function loadList(){
  const pane=$('#pane-'+tab);
  pane.replaceChildren(msg('खुल रहा है...'));
  try{
    const snap=await getDocs(query(collection(fs,'vaults',S.vid,'items'),where('kind','==','m')));
    const out=[];
    for(const d of snap.docs){
      const x=d.data();
      try{out.push({id:d.id,t:x.t,at:x.at,n:x.n||0,d:x.d,meta:JSON.parse(D.decode(await unseal(S.mk,b64d(x.m))))})}catch{}
    }
    items=out.sort((a,b)=>b.at-a.at);
    render();
  }catch(x){pane.replaceChildren(msg(errMsg(x)))}
}
function msg(t){const d=document.createElement('div');d.className='empty';d.textContent=t;return d}
const fmtSize=n=>n>1048576?(n/1048576).toFixed(1)+' MB':Math.max(1,Math.round(n/1024))+' KB';
function svg(id){const s=document.createElementNS('http://www.w3.org/2000/svg','svg');s.setAttribute('width','26');s.setAttribute('height','26');const u=document.createElementNS('http://www.w3.org/2000/svg','use');u.setAttribute('href','#'+id);s.appendChild(u);return s}
function kindIcon(it){if(it.t==='note')return'i-note';const t=it.meta.type||'';return t.startsWith('image/')?'i-img':t.startsWith('video/')?'i-vid':'i-file'}
function render(){
  const pane=$('#pane-'+tab);pane.replaceChildren();
  const rows=items.filter(i=>i.t===tab);
  if(!rows.length){pane.appendChild(msg(tab==='file'?'अभी कोई फ़ाइल नहीं है। नीचे "फ़ाइल जोड़ो" दबाइए।':'अभी कुछ नहीं है। नीचे "नया जोड़ो" दबाइए।'));return}
  for(const it of rows){
    const b=document.createElement('button');b.className='item';
    const ic=document.createElement('span');ic.className='ic';ic.appendChild(svg(kindIcon(it)));
    const nm=document.createElement('span');nm.className='nm';
    const t=document.createElement('b');t.textContent=it.meta.name;
    const s=document.createElement('small');s.textContent=(it.t==='note'?'':fmtSize(it.meta.size)+' · ')+new Date(it.at).toLocaleDateString('hi-IN');
    nm.append(t,s);b.append(ic,nm);b.onclick=()=>viewItem(it);pane.appendChild(b);
  }
}

/* ---------- जोड़ना ---------- */
$('#fab').onclick=()=>{if(tab==='file')$('#picker').click();else noteForm()};
function progress(on,t,p){$('#prog').hidden=!on;if(on){$('#prog-t').textContent=t;$('#prog-b').style.width=Math.round(p*100)+'%'}}
$('#picker').onchange=async e=>{
  const files=[...e.target.files];e.target.value='';
  if(busyUp||!files.length)return;busyUp=true;let ok=0;
  try{
    for(let i=0;i<files.length;i++){
      const f=files[i];
      if(f.size>MAXFILE){toast(f.name+' बहुत बड़ी है (25 MB से छोटी चाहिए)');continue}
      try{await upFile(f,(k,n)=>progress(true,'चढ़ रही है: '+f.name+' ('+(i+1)+'/'+files.length+')',(k+1)/n));ok++}
      catch(x){toast('सेव नहीं हो पाई: '+f.name+'. '+errMsg(x))}
    }
  }finally{busyUp=false;progress(false)}
  if(ok){toast(ok+' फ़ाइल तिजोरी में रख दी');await loadList()}
};
async function upFile(f,onp){
  const buf=new Uint8Array(await f.arrayBuffer()),iid=crypto.randomUUID(),n=Math.max(1,Math.ceil(buf.length/CH)),done=[];
  try{
    for(let k=0;k<n;k++){
      onp(k,n);
      await setDoc(iref(iid+'_'+k),{kind:'c',d:b64e(await seal(S.mk,buf.subarray(k*CH,(k+1)*CH)))});done.push(k);
    }
    const meta=E.encode(JSON.stringify({name:f.name,type:f.type,size:f.size}));
    await setDoc(iref(iid),{kind:'m',t:'file',at:Date.now(),n,m:b64e(await seal(S.mk,meta))});
  }catch(x){for(const k of done){try{await deleteDoc(iref(iid+'_'+k))}catch{}}throw x}
}
function sheet(){$('#sheet').hidden=false;$('#sheet').scrollTo(0,0);document.body.style.overflow='hidden'}
function closeSheet(){$('#sheet').hidden=true;document.body.style.overflow='';$('#sheetbody').replaceChildren()}
function mk(txt,ic,cls,fn){const b=document.createElement('button');if(cls)b.className=cls;if(ic)b.appendChild(svg(ic));b.append(txt);b.onclick=fn;return b}

function noteForm(){
  const body=$('#sheetbody');body.replaceChildren();
  const h=document.createElement('h1');h.textContent='नया कॉन्टैक्ट / नोट';
  const w1=document.createElement('div'),l1=document.createElement('label'),n=document.createElement('input');
  l1.htmlFor=n.id='nn';l1.textContent='नाम';n.type='text';w1.append(l1,n);
  const w2=document.createElement('div'),l2=document.createElement('label'),t=document.createElement('textarea');
  l2.htmlFor=t.id='nt';l2.textContent='नंबर, पासवर्ड या कोई भी बात';w2.append(l2,t);
  const err=document.createElement('p');err.className='err';
  const save=mk('तिजोरी में रखो','i-lock','',async()=>{
    if(!n.value.trim()){err.textContent='नाम लिखिए।';return}
    busy(save,true);
    try{
      const meta=E.encode(JSON.stringify({name:n.value.trim()}));
      await setDoc(iref(crypto.randomUUID()),{kind:'m',t:'note',at:Date.now(),n:0,m:b64e(await seal(S.mk,meta)),d:b64e(await seal(S.mk,E.encode(t.value)))});
      closeSheet();toast('रख दिया');loadList();
    }catch(x){err.textContent=errMsg(x);busy(save,false)}
  });
  body.append(h,w1,w2,err,save,mk('पीछे','i-back','sec',closeSheet));sheet();
}

/* ---------- देखना ---------- */
async function getFileBytes(it,onp){
  const parts=[];
  for(let k=0;k<it.n;k++){
    onp&&onp(k,it.n);
    const s=await getDoc(iref(it.id+'_'+k));
    if(!s.exists())throw new Error('missing');
    parts.push(await unseal(S.mk,b64d(s.data().d)));
  }
  return new Blob(parts,{type:it.meta.type||'application/octet-stream'});
}
async function viewItem(it){
  const body=$('#sheetbody');body.replaceChildren();
  const h=document.createElement('h1');h.textContent=it.meta.name;h.style.overflowWrap='anywhere';body.appendChild(h);
  const status=document.createElement('p');status.className='mute';body.appendChild(status);
  const back=mk('पीछे','i-back','sec',closeSheet);
  let armed=false;
  const del=mk('हटाओ','i-trash','bad',async()=>{
    if(!armed){armed=true;del.lastChild.textContent='पक्का हटाना है? दोबारा दबाइए';return}
    busy(del,true);
    try{for(let k=0;k<it.n;k++){try{await deleteDoc(iref(it.id+'_'+k))}catch{}}await deleteDoc(iref(it.id));closeSheet();toast('हटा दिया');loadList()}
    catch(x){status.textContent=errMsg(x);busy(del,false)}
  });
  sheet();
  if(it.t==='note'){
    try{
      const txt=D.decode(await unseal(S.mk,b64d(it.d||'')));
      const p=document.createElement('div');p.className='notetext';p.textContent=txt||'(खाली)';body.appendChild(p);
      body.appendChild(mk('कॉपी करो','i-copy','sec',async()=>{try{await navigator.clipboard.writeText(txt);toast('कॉपी हो गया')}catch{toast('कॉपी नहीं हुआ')}}));
    }catch{status.textContent='खुल नहीं पाया।'}
    body.append(back,del);return;
  }
  body.append(back);status.textContent='खुल रही है...';
  try{
    const blob=await getFileBytes(it,(k,n)=>status.textContent='खुल रही है... '+(k+1)+'/'+n);
    const url=URL.createObjectURL(blob);urls.push(url);
    const type=it.meta.type||'';let el=null;
    if(type.startsWith('image/')){el=document.createElement('img');el.alt=it.meta.name}
    else if(type.startsWith('video/')){el=document.createElement('video');el.controls=true;el.playsInline=true}
    else if(type.startsWith('audio/')){el=document.createElement('audio');el.controls=true}
    status.textContent=fmtSize(it.meta.size);
    if(el){el.src=url;body.insertBefore(el,back)}
    const a=document.createElement('a');a.className='btn';a.href=url;a.download=it.meta.name;a.appendChild(svg('i-down'));a.append('इस फ़ोन में रखो');
    body.insertBefore(a,back);
  }catch(x){status.textContent='खुल नहीं पाई। इंटरनेट देखिए।'}
  body.appendChild(del);
}

/* ---------- सेटिंग ---------- */
$('#set-numbtn').onclick=()=>{const s=$('#set-num');s.hidden=!s.hidden;s.textContent=fmt(S.number);$('#set-numbtn').textContent=s.hidden?'नंबर दिखाओ':'नंबर छिपाओ'};
$('#p-go').onclick=async()=>{
  const e=$('#e-pin');e.textContent='';const o=$('#p-old').value,n=$('#p-new').value;
  if(n.length<6){e.textContent='नया पिन कम से कम 6 का रखिए।';return}
  const btn=$('#p-go');busy(btn,true,'बदल रहे हैं...');
  try{
    const v=(await getDoc(vref())).data();
    try{await unseal(await derive(S.number,o,b64d(v.s)),b64d(v.wk))}catch{await sleep(900);e.textContent='पुराना पिन ग़लत है।';busy(btn,false);return}
    const salt=rnd(16);
    await updateDoc(vref(),{s:b64e(salt),wk:b64e(await seal(await derive(S.number,n,salt),S.mkRaw))});
    $('#p-old').value=$('#p-new').value='';toast('पिन बदल गया');
  }catch(x){e.textContent=errMsg(x)}
  busy(btn,false);
};
$('#wipe-btn').onclick=wipeAll;
$('#kill-btn').onclick=async()=>{
  const b=$('#kill-btn'),e=$('#e-kill');e.textContent='';
  if(!b.dataset.arm){b.dataset.arm='1';b.textContent='पक्का मिटाना है? दोबारा दबाइए';return}
  busy(b,true,'मिटा रहे हैं...');
  try{
    const all=items.slice();
    for(const it of all){for(let k=0;k<it.n;k++){try{await deleteDoc(iref(it.id+'_'+k))}catch{}}await deleteDoc(iref(it.id))}
    await deleteDoc(vref());
    await wipeAll();
  }catch(x){e.textContent=errMsg(x);busy(b,false);delete b.dataset.arm}
};

/* ---------- बंद करना / फ़ोन से हटाना ---------- */
function lockToStart(){
  S=null;items=[];urls.forEach(u=>URL.revokeObjectURL(u));urls=[];
  ['#pane-file','#pane-note'].forEach(s=>$(s).replaceChildren());
  init();
}
async function wipeAll(){
  S=null;items=[];urls.forEach(u=>URL.revokeObjectURL(u));urls=[];
  try{idbc&&idbc.close();idbc=null;indexedDB.deleteDatabase('tj')}catch{}
  try{localStorage.clear();sessionStorage.clear()}catch{}
  try{for(const k of await caches.keys())await caches.delete(k)}catch{}
  location.reload();
}
$('#v-lock').onclick=()=>{S&&S.mine?lockToStart():wipeAll()};
function bump(){clearTimeout(idle);if(S)idle=setTimeout(()=>{if(S)(S.mine?lockToStart():wipeAll())},5*60*1000)}
['click','keydown','touchstart'].forEach(ev=>addEventListener(ev,bump,{passive:true}));
document.addEventListener('visibilitychange',()=>{
  if(document.hidden){hiddenAt=Date.now()}
  else if(S&&hiddenAt&&Date.now()-hiddenAt>60000&&!busyUp){S.mine?lockToStart():wipeAll()}
});

init();
