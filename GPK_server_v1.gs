/* ============================================================
   Г.П.К — СЕРВЕР v3 (публичная версия, с защитой)
   ------------------------------------------------------------
   Установка:
   1. script.google.com → ваш проект → вставить этот код ВМЕСТО старого.
   2. Настройки проекта (шестерёнка) → Свойства скрипта:
      добавьте свойство GPK_APP_KEY и впишите туда ЛЮБУЮ тайную строку
      (например: znRK-pub-2026-x9). Такой же ключ вшит в мессенджер.
   3. Создайте в проекте HTML-файл с именем "index" и вставьте туда
      код мессенджера (gpk-messenger-v4.html) — сервер будет отдавать
      его сам по адресу веб-приложения.
   4. Развернуть → Новое развёртывание → Веб-приложение:
      «Выполнять как: я», «Доступ: кто угодно». Скопируйте адрес /exec.
   5. Вставьте этот адрес в переменную SCRIPT_URL в index-файле
      (внутри HtmlService можно оставить пустым — подставится сам).
   ------------------------------------------------------------
   Защита: ключ приложения, токен входа, лимиты запросов,
   пароли — SHA-256 с солью, проверка отправителя на сервере.
   ============================================================ */

var APP_KEY = PropertiesService.getScriptProperties().getProperty('GPK_APP_KEY') || '';
var DB_NAME = 'GPK_DB';
var FILE_LIMIT = 4 * 1024 * 1024; // 4 МБ на файл
var SYNC_MSGS = 300;              // сколько последних сообщений чата отдаём

function jsonOut(o){
  return ContentService.createTextOutput(JSON.stringify(o)).setMimeType(ContentService.MimeType.JSON);
}

// ---------- База: таблица GPK_DB ----------
function getDb(){
  var it = DriveApp.getFilesByName(DB_NAME);
  var ss;
  if (it.hasNext()) ss = SpreadsheetApp.open(it.next());
  else ss = SpreadsheetApp.create(DB_NAME);
  var names = ['users','chats','msgs','files'];
  if (ss.getSheets()[0].getName() !== 'users') ss.getSheets()[0].setName('users');
  var have = {}; ss.getSheets().forEach(function(s){have[s.getName()]=1});
  names.forEach(function(n){
    if(!have[n]) ss.insertSheet().setName(n);
  });
  if (ss.getSheetByName('users').getLastRow() < 1)
    ss.getSheetByName('users').appendRow(['name','salt','hash','pid','nick','email','contacts','blocked','avatar','theme','mode','token','created']);
  if (ss.getSheetByName('chats').getLastRow() < 1)
    ss.getSheetByName('chats').appendRow(['id','type','name','creator','members','pic','confirmed','pending','blocked','pin']);
  if (ss.getSheetByName('msgs').getLastRow() < 1)
    ss.getSheetByName('msgs').appendRow(['chatId','seq','from','text','img','audio','audioName','sticker','ts','replyTo','fwd','reactions','edited']);
  if (ss.getSheetByName('files').getLastRow() < 1)
    ss.getSheetByName('files').appendRow(['fileId','name','mime','owner','ts']);
  return ss;
}

function sh(n){ return getDb().getSheetByName(n); }
function allRows(n){
  var v = sh(n).getDataRange().getValues();
  v.shift();
  return v;
}
function pad(v,n){ v=v||[]; while(v.length<n)v.push(''); return v; }

function usersAll(){
  var m = {};
  allRows('users').forEach(function(r){
    r = pad(r,13);
    m[r[0]] = {
      name:r[0], salt:r[1], hash:r[2], pid:r[3], nick:r[4]||r[0], email:r[5]||'',
      contacts: safeJ(r[6],[]), blocked: safeJ(r[7],[]),
      avatar:r[8]||'', theme:r[9]||'', mode:r[10]||'', token:r[11]||''
    };
  });
  return m;
}
function userRow(u){
  var rows = allRows('users');
  for (var i=0;i<rows.length;i++) if (rows[i][0]===u) return i+2;
  return -1;
}
function safeJ(s,d){ try{ var v=JSON.parse(s); return v==null?d:v; }catch(e){ return d; } }
function sha(x){ return Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256,x)
  .map(function(b){return (b+256)%256}).map(function(b){return ('0'+b.toString(16)).slice(-2)}).join(''); }

// ---------- Лимиты ----------
function rateOk(user, limit, tag){
  var min = Math.floor(Date.now()/60000);
  var c = CacheService.getScriptCache();
  var k = tag+'_'+user+'_'+min;
  var n = Number(c.get(k)||0)+1;
  if (n>limit) return false;
  c.put(k, String(n), 120);
  return true;
}

// ---------- Проверка доступа ----------
function checkAuth(p, users){
  if (!p.token || !users[p.user] || users[p.user].token !== p.token) return false;
  return true;
}

// ---------- Общий обработчик ----------
function handle(p){
  if (!APP_KEY || p.appkey !== APP_KEY) return {err:'appkey', msg:'Неверный ключ приложения'};
  var users = usersAll();

  if (p.action==='register' || p.action==='login'){
    return authAction(p, users);
  }
  if (!checkAuth(p, users)) return {err:'auth', msg:'Войдите заново'};
  var me = users[p.user];
  var U = sh('users'); // держим ссылку

  if (!rateOk(me.name, 200, 'r')) return {err:'rate', msg:'Слишком много запросов. Подождите минуту.'};

  switch(p.action){
    case 'sync':     return doSync(p, users, me);
    case 'send':     return doSend(p, users, me);
    case 'editmsg':  return doEditMsg(p, users, me);
    case 'delmsg':   return doDelMsg(p, users, me);
    case 'react':    return doReact(p, users, me);
    case 'pin':      return doPin(p, users, me, p.on);
    case 'create':   return doCreate(p, users, me);
    case 'editchat': return doEditChat(p, users, me);
    case 'delchat':  return doDelChat(p, users, me);
    case 'openpersonal': return doOpenPersonal(p, users, me);
    case 'contact':  return doContact(p, users, me);
    case 'profile':  return doProfile(p, users, me);
    case 'pass':     return doPass(p, users, me);
    case 'upload':   return doUpload(p, users, me);
    case 'getfile':  return doGetFile(p, users, me);
    case 'confirm':  return doConfirm(p, users, me);
    case 'admin':    return doAdmin(p, users, me);
    case 'mail':     return doMail(p, users, me);
  }
  return {err:'unknown', msg:'Неизвестное действие'};
}

// ---------- Вход и регистрация ----------
function authAction(p, users){
  if (!rateOk(p.name||'anon', 20, 'a')) return {err:'rate', msg:'Слишком много попыток. Подождите минуту.'};
  var name = String(p.name||'').trim();
  if (name.length<2 || name.length>24) return {err:'bad', msg:'Имя — от 2 до 24 символов'};
  var S = sh('users');
  if (p.action==='register'){
    if (users[name]) return {err:'exists', msg:'Такой аккаунт уже есть'};
    if (!p.pass || String(p.pass).length<4) return {err:'bad', msg:'Пароль — минимум 4 символа'};
    var salt = Utilities.getUuid();
    var isFirst = Object.keys(users).length===0;
    var pid = isFirst ? 'GPK-9757' : 'GPK-'+Math.floor(1000+Math.random()*9000);
    var token = Utilities.getUuid();
    S.appendRow([name, salt, sha(salt+p.pass), pid, name, '', JSON.stringify([]), JSON.stringify([]),
      '', 'orange', 'light', token, Date.now()]);
    return {ok:true, token:token, me:publicMe(name,pid,users,token), first:isFirst};
  }
  if (p.action==='login'){
    var u = users[name];
    if (!u) return {err:'no', msg:'Такого аккаунта нет. Нажмите «Создать аккаунт».'};
    if (sha(u.salt+p.pass) !== u.hash) return {err:'bad', msg:'Неверный пароль'};
    var token2 = Utilities.getUuid();
    var r = userRow(name);
    S.getRange(r,12).setValue(token2);
    return {ok:true, token:token2, me:publicMe(name,u.pid,users,token2)};
  }
  return {err:'unknown'};
}
function publicMe(name,pid,users,token){
  var u = users[name]||{};
  return {name:name, pid:pid, nick:u.nick||name, admin:pid==='GPK-9757', avatar:u.avatar||'', theme:u.theme||'orange', mode:u.mode||'light'};
}

// ---------- Синхронизация ----------
function doSync(p, users, me){
  var chats = allRows('chats').map(function(r){
    r = pad(r,10);
    return {id:r[0], type:r[1], name:r[2], creator:r[3], members:safeJ(r[4],[]),
      pic:r[5]||'', confirmed:r[6]==='1', pending:r[7]==='1', blocked:r[8]==='1', pin:safeJ(r[9],null)};
  });
  var mine = {};
  chats.forEach(function(c){ if ((c.members||[]).indexOf(me.name)>=0) mine[c.id]=true; });
  var msgsOut = [];
  allRows('msgs').forEach(function(r){
    r = pad(r,13);
    if (!mine[r[0]]) return;
    var m = {chatId:r[0], seq:Number(r[1]), from:r[2], text:r[3], img:r[4], audio:r[5],
      audioName:r[6], sticker:r[7], ts:Number(r[8]), replyTo:safeJ(r[9],null), fwd:r[10],
      reactions:safeJ(r[11],{}), edited:r[12]==='1'};
    msgsOut.push(m);
  });
  var pub = {};
  Object.keys(users).forEach(function(n){
    pub[n] = {pid:users[n].pid, nick:users[n].nick, admin:users[n].pid==='GPK-9757', avatar:users[n].avatar};
  });
  var bm = [];
  Object.keys(users).forEach(function(n){
    if(n!==me.name && (users[n].blocked||[]).indexOf(me.name)>=0) bm.push(n);
  });
  var meFull = {
    name:me.name, pid:me.pid, nick:me.nick, email:me.email, contacts:me.contacts, blocked:me.blocked,
    avatar:me.avatar, theme:me.theme, mode:me.mode, admin:isAdminUser(me)
  };
  return {ok:true, users:pub, chats:chats, msgs:msgsOut, me:meFull, blockedMe:bm, now:Date.now()};
}

// ---------- Сообщения ----------
function canWriteChat(c, me, users){
  if (!c) return false;
  if ((c.members||[]).indexOf(me.name)<0) return false;
  if (c.type==='chat') return true;
  if (c.type==='channel') return c.creator===me.name;
  if (c.type==='personal'){
    var o = (c.members||[]).filter(function(x){return x!==me.name})[0];
    if (!o) return false;
    return (me.blocked||[]).indexOf(o)<0 && (users[o]&&(users[o].blocked||[]).indexOf(me.name)<0);
  }
  return false;
}
function nextSeq(chatId){
  var max=0;
  allRows('msgs').forEach(function(r){ if(String(r[0])===String(chatId)) max=Math.max(max, Number(r[1]||0)); });
  return max+1;
}
function doSend(p, users, me){
  var c = findChat(p.chatId);
  if (!canWriteChat(c, me, users)) return {err:'deny', msg:'В этот чат написать нельзя'};
  var text = String(p.text||'').slice(0,2000);
  if (!text && !p.img && !p.audio && !p.sticker) return {err:'empty'};
  var seq = nextSeq(p.chatId);
  sh('msgs').appendRow([p.chatId, seq, me.name, text, p.img||'', p.audio||'', p.audioName||'',
    p.sticker||'', Date.now(), p.replyTo?JSON.stringify(p.replyTo):'', p.fwd||'',
    JSON.stringify({}), '']);
  return {ok:true, seq:seq};
}
function findChat(id){
  var found=null;
  allRows('chats').forEach(function(r){
    r=pad(r,10);
    if (String(r[0])===String(id)) found={id:r[0],type:r[1],name:r[2],creator:r[3],members:safeJ(r[4],[]),pic:r[5],confirmed:r[6]==='1',pending:r[7]==='1',blocked:r[8]==='1',pin:safeJ(r[9],null)};
  });
  return found;
}
function msgRow(chatId, seq){
  var rows = allRows('msgs');
  for (var i=0;i<rows.length;i++){
    if (rows[i][0]===chatId && Number(rows[i][1])===seq) return i+2;
  }
  return -1;
}
function doEditMsg(p, users, me){
  var r = msgRow(p.chatId, p.seq);
  if (r<0) return {err:'no'};
  var rows = allRows('msgs');
  if (rows[r-2][2] !== me.name) return {err:'deny', msg:'Можно менять только свои сообщения'};
  sh('msgs').getRange(r,4).setValue(String(p.text||'').slice(0,2000));
  sh('msgs').getRange(r,13).setValue('1');
  return {ok:true};
}
function doDelMsg(p, users, me){
  var r = msgRow(p.chatId, p.seq);
  if (r<0) return {err:'no'};
  var rows = allRows('msgs');
  if (rows[r-2][2] !== me.name) return {err:'deny', msg:'Удалять можно только свои сообщения'};
  var c = findChat(p.chatId);
  if (c && c.pin && c.pin.from===me.name && (c.pin.seq===p.seq)) clearPin(c.id);
  sh('msgs').deleteRow(r);
  return {ok:true};
}
function clearPin(chatId){
  var cs = allRows('chats');
  for (var i=0;i<cs.length;i++){
    if (String(cs[i][0])===String(chatId)){
      sh('chats').getRange(i+2,10).setValue('');
      return;
    }
  }
}
function doReact(p, users, me){
  var r = msgRow(p.chatId, p.seq);
  if (r<0) return {err:'no'};
  var rows = allRows('msgs');
  var rx = safeJ(rows[r-2][11],{});
  var arr = rx[p.emoji]||[];
  var i = arr.indexOf(me.name);
  if (i>=0) arr.splice(i,1); else arr.push(me.name);
  if (arr.length) rx[p.emoji]=arr; else delete rx[p.emoji];
  sh('msgs').getRange(r,12).setValue(JSON.stringify(rx));
  return {ok:true};
}
function doPin(p, users, me, on){
  var c = findChat(p.chatId);
  if (!c || c.type==='personal' || c.creator!==me.name) return {err:'deny'};
  var S = sh('chats');
  var cs = allRows('chats');
  for (var i=0;i<cs.length;i++){
    if (String(cs[i][0])===String(p.chatId)){
      if (on) S.getRange(i+2,10).setValue(JSON.stringify({from:p.from, seq:p.seq, text:p.text||'', img:!!p.img, sticker:p.sticker||''}));
      else S.getRange(i+2,10).setValue('');
      return {ok:true};
    }
  }
  return {err:'no'};
}

// ---------- Чаты и каналы ----------
function doCreate(p, users, me){
  var type = (p.type==='channel')?'channel':'chat';
  var name = String(p.name||'').trim().slice(0,40);
  if (!name) return {err:'bad', msg:'Введите название'};
  var members = [me.name];
  (p.members||[]).forEach(function(u){
    if (users[u] && members.indexOf(u)<0) members.push(u);
  });
  var id = Date.now()+''+Math.floor(Math.random()*1000);
  sh('chats').appendRow([id, type, name, me.name, JSON.stringify(members), '', '', '', '', '']);
  return {ok:true, id:id};
}
function doEditChat(p, users, me){
  var c = findChat(p.chatId);
  if (!c) return {err:'no'};
  if (c.type==='personal') return {err:'deny'};
  if (c.creator!==me.name) return {err:'deny', msg:'Менять может только создатель'};
  var cs = allRows('chats');
  for (var i=0;i<cs.length;i++){
    if (String(cs[i][0])===String(p.chatId)){
      if (p.name) sh('chats').getRange(i+2,3).setValue(String(p.name).trim().slice(0,40));
      if (p.members){
        var sel=[me.name];
        p.members.forEach(function(u){ if(users[u] && sel.indexOf(u)<0) sel.push(u); });
        sh('chats').getRange(i+2,5).setValue(JSON.stringify(sel));
      }
      if (p.pic !== undefined) sh('chats').getRange(i+2,6).setValue(p.pic||'');
      return {ok:true};
    }
  }
  return {err:'no'};
}
function doDelChat(p, users, me){
  var c = findChat(p.chatId);
  if (!c) return {err:'no'};
  if (c.creator!==me.name) return {err:'deny', msg:'Удалять может только создатель'};
  var cs = allRows('chats');
  for (var i=0;i<cs.length;i++){
    if (String(cs[i][0])===String(p.chatId)){
      sh('chats').deleteRow(i+2);
      var ms = allRows('msgs');
      for (var j=ms.length-1;j>=0;j--){
        if (ms[j][0]===p.chatId) sh('msgs').deleteRow(j+2);
      }
      return {ok:true};
    }
  }
  return {err:'no'};
}
function doOpenPersonal(p, users, me){
  var other = p.user;
  if (!users[other]) return {err:'no', msg:'Нет такого пользователя'};
  if (other===me.name) return {err:'bad'};
  if ((me.blocked||[]).indexOf(other)>=0) return {err:'deny', msg:'Вы заблокировали этого пользователя'};
  if ((users[other].blocked||[]).indexOf(me.name)>=0) return {err:'deny', msg:'Этот пользователь заблокировал вас'};
  var found=null;
  allRows('chats').forEach(function(r){
    r=pad(r,10);
    if (r[1]!=='personal') return;
    var m = safeJ(r[4],[]);
    if (m.indexOf(me.name)>=0 && m.indexOf(other)>=0) found=r[0];
  });
  if (!found){
    found = 'P'+Date.now()+Math.floor(Math.random()*1000);
    sh('chats').appendRow([found,'personal',other,'',JSON.stringify([me.name,other]),'','','','','']);
  }
  return {ok:true, id:found};
}
function doContact(p, users, me){
  var list = me.contacts||[], blk = me.blocked||[];
  if (p.op==='add'){
    if (!users[p.user]) return {err:'no'};
    if (list.indexOf(p.user)<0) list.push(p.user);
  }
  if (p.op==='block'){
    if (!users[p.user]) return {err:'no'};
    if (list.indexOf(p.user)<0) list.push(p.user);
    if (blk.indexOf(p.user)<0) blk.push(p.user);
  }
  if (p.op==='unblock'){
    var i = blk.indexOf(p.user);
    if (i>=0) blk.splice(i,1);
  }
  var r = userRow(me.name);
  sh('users').getRange(r,7).setValue(JSON.stringify(list));
  sh('users').getRange(r,8).setValue(JSON.stringify(blk));
  return {ok:true};
}
function doProfile(p, users, me){
  var r = userRow(me.name);
  if (p.nick){
    var n = String(p.nick).trim().slice(0,24);
    if (!n) return {err:'bad', msg:'Введите ник'};
    sh('users').getRange(r,5).setValue(n);
  }
  if (p.avatar !== undefined) sh('users').getRange(r,9).setValue(p.avatar||'');
  if (p.theme) sh('users').getRange(r,10).setValue(p.theme);
  if (p.mode) sh('users').getRange(r,11).setValue(p.mode);
  return {ok:true};
}
function doPass(p, users, me){
  if (me.hash && sha(me.salt+String(p.old||''))!==me.hash) return {err:'bad', msg:'Текущий пароль неверный'};
  if (!p.neu || String(p.neu).length<4) return {err:'bad', msg:'Пароль — минимум 4 символа'};
  var salt = Utilities.getUuid();
  var r = userRow(me.name);
  sh('users').getRange(r,2).setValue(salt);
  sh('users').getRange(r,3).setValue(sha(salt+p.neu));
  return {ok:true, msg:'Пароль обновлён'};
}

// ---------- Файлы ----------
function fileFolder(){
  var it = DriveApp.getFoldersByName('GPK_FILES');
  return it.hasNext() ? it.next() : DriveApp.createFolder('GPK_FILES');
}
function doUpload(p, users, me){
  if (!rateOk(me.name, 12, 'u')) return {err:'rate', msg:'Слишком много загрузок. Подождите минуту.'};
  if (!p.data) return {err:'bad'};
  var bytes;
  try { bytes = Utilities.base64Decode(p.data); } catch(e){ return {err:'bad', msg:'Не удалось прочитать файл'}; }
  if (bytes.length > FILE_LIMIT) return {err:'big', msg:'Файл больше 5 МБ'};
  var mime = /^[\w\-]+\/[\w\-\.]+$/.test(String(p.mime||'')) ? p.mime : 'application/octet-stream';
  var safe = String(p.name||'file').replace(/[\\\/:*?"<>|]/g,'_').slice(0,60);
  var blob = Utilities.newBlob(bytes, mime, safe);
  var f = fileFolder().createFile(blob);
  f.setSharing(DriveApp.Access.DOMAIN_WITH_LINK, DriveApp.Permission.NONE); // доступ только через сервер
  var fid = f.getId();
  sh('files').appendRow([fid, safe, mime, me.name, Date.now()]);
  return {ok:true, id:fid};
}
function doGetFile(p, users, me){
  if (!rateOk(me.name, 60, 'g')) return {err:'rate', msg:'Подождите немного'};
  try {
    var f = DriveApp.getFileById(p.id);
    var bytes = f.getBlob().getBytes();
    return {ok:true, mime:f.getMimeType(), name:f.getName(), data:Utilities.base64Encode(bytes)};
  } catch(e){ return {err:'no', msg:'Файл не найден'}; }
}

// ---------- Подтверждение канала создателем ----------
function doConfirm(p, users, me){
  var c = findChat(p.chatId);
  if (!c || c.type!=='channel') return {err:'no'};
  if (c.creator!==me.name) return {err:'deny', msg:'Только создатель канала'};
  if (c.blocked) return {err:'deny', msg:'Канал заблокирован админом. Заявку подать нельзя, пока админ его не разблокирует.'};
  var cs = allRows('chats');
  for (var i=0;i<cs.length;i++){
    if (String(cs[i][0])!==String(p.chatId)) continue;
    if (c.confirmed){ sh('chats').getRange(i+2,7).setValue(''); sh('chats').getRange(i+2,8).setValue(''); return {ok:true}; }
    if (c.pending) return {err:'bad', msg:'Заявка уже отправлена'};
    sh('chats').getRange(i+2,8).setValue('1');
    return {ok:true};
  }
  return {err:'no'};
}

// ---------- Админ ----------
function isAdminUser(u){ return u && u.pid==='GPK-9757'; }
function doAdmin(p, users, me){
  if (!isAdminUser(me)) return {err:'deny', msg:'Только админ'};
  var cs = allRows('chats');
  for (var i=0;i<cs.length;i++){
    if (String(cs[i][0])!==String(p.chatId)) continue;
    if (p.op==='approve'){ sh('chats').getRange(i+2,7).setValue('1'); sh('chats').getRange(i+2,8).setValue(''); }
    if (p.op==='reject'){ sh('chats').getRange(i+2,8).setValue(''); }
    if (p.op==='block'){ sh('chats').getRange(i+2,8).setValue(''); sh('chats').getRange(i+2,9).setValue('1'); }
    if (p.op==='unblock'){ sh('chats').getRange(i+2,9).setValue(''); }
    return {ok:true};
  }
  return {err:'no'};
}

// ---------- Почта (привязка) ----------
function doMail(p, users, me){
  if (p.step==='send'){
    if (!rateOk(me.name, 3, 'm')) return {err:'rate', msg:'Слишком много писем. Подождите час.'};
    var em = String(p.email||'').trim();
    if (em.indexOf('@')<1) return {err:'bad', msg:'Введите почту'};
    var taken=null;
    Object.keys(users).forEach(function(n){ if(n!==me.name && users[n].email===em) taken=n; });
    if (taken) return {err:'taken', msg:'Эта почта уже привязана к другому аккаунту'};
    var code = ''+Math.floor(100000+Math.random()*900000);
    CacheService.getScriptCache().put('mc_'+em, code, 600);
    try { MailApp.sendEmail(em, 'Г.П.К — код подтверждения', 'Ваш код: '+code); }
    catch(e){ return {err:'mail', msg:'Сервер не смог отправить письмо'}; }
    return {ok:true, msg:'Код отправлен. Проверьте почту (и «Спам»).'};
  }
  if (p.step==='check'){
    var em2 = String(p.email||'').trim();
    var saved = CacheService.getScriptCache().get('mc_'+em2);
    if (!saved || saved!==String(p.code)) return {err:'bad', msg:'Неверный код'};
    var r = userRow(me.name);
    sh('users').getRange(r,6).setValue(em2);
    return {ok:true, msg:'Почта привязана'};
  }
  if (p.step==='unbind'){
    var r2 = userRow(me.name);
    sh('users').getRange(r2,6).setValue('');
    return {ok:true};
  }
  return {err:'unknown'};
}

// ---------- Веб-интерфейс ----------
function getScriptUrl(){ return ScriptApp.getService().getUrl(); }

function doGet(e){
  if (e && e.parameter && e.parameter.app === '1'){
    return HtmlService.createHtmlOutputFromFile('index')
      .setTitle('Г.П.К мессенджер').addMetaTag('viewport','width=device-width, initial-scale=1');
  }
  return HtmlService.createHtmlOutputFromFile('index')
    .setTitle('Г.П.К мессенджер').addMetaTag('viewport','width=device-width, initial-scale=1');
}

function doPost(e){
  var p = {};
  try { p = JSON.parse(e.postData.contents); } catch(err){ return jsonOut({err:'bad', msg:'Неверный запрос'}); }
  try { return jsonOut(handle(p)); }
  catch(err){ return jsonOut({err:'server', msg:'Ошибка сервера: '+err}); }
}
