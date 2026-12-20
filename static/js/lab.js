// Лабораторная страница использует существующие функции и модели из phishing_detector.js.
let selectedDataset = null;
let labResults = [];
let batchRunning=false, stopRequested=false, experimentManifest=null;

const $ = id => document.getElementById(id);
function selectedConfig(batch=false){
  const prefix=batch?"batch_":"";
  return {
    urlMl: $(prefix+'urlMl').checked, textMl: $(prefix+'textMl').checked,
    urlHeur: $(prefix+'urlHeur').checked, textHeur: $(prefix+'textHeur').checked,
    trustPolicy: $(prefix+'trustPolicy').value,
    urlHeuristicsVersion: 'v2-constrained',
    textHeuristicsVersion: 'v2',
    cascadeVersion: 'or-short-circuit-v2',
    fusion: 'or',
    thresholdMode: $(prefix+'thresholdMode').value,
    thresholds: Object.fromEntries(['urlMl','urlHeur','textMl','textHeur'].map(k=>[k,Number($(prefix+($(prefix+'thresholdMode').value==='individual'?'threshold_'+k:'threshold_common')).value)])),
    mode: document.querySelector('input[name="'+prefix+'mode"]:checked')?.value || 'independent'
  };
}
function validThresholds(batch){const p=batch?'batch_':'';const ids=$(p+'thresholdMode').value==='individual'?['urlMl','urlHeur','textMl','textHeur'].map(k=>p+'threshold_'+k):[p+'threshold_common'];return ids.every(id=>$(id).value.trim()!==''&&Number.isFinite(Number($(id).value))&&Number($(id).value)>=0&&Number($(id).value)<=1);}
function classify(score,threshold){ return score >= threshold ? 'Фишинг' : 'Легитимно'; }
function modeName(mode){ return ({independent:'Независимый',combined:'Совместный',cascade:'Каскадный'})[mode] || mode; }
function stageName(stage){ if(stage.startsWith('early-'))return 'Ранний выход: '+componentName(stage.slice(6)); if(stage==='cascade-complete')return 'Каскад завершён'; return ({all:'Все выбранные компоненты', 'url+text':'Анализ ссылки и текста', 'url-only':'Только анализ ссылки'})[stage] || stage; }
function componentName(key){ return ({urlMl:'ML-анализ URL',textMl:'ML-анализ текста',urlHeur:'Эвристики URL',textHeur:'Эвристики текста'})[key] || key; }
function labelName(label){ return label==='phishing'?'Фишинг':label==='legitimate'?'Легитимно':label==='suspicious'?'Подозрительно':label==='separate'?'Отдельные оценки':label; }
function ruleName(rule){ const names={http_scheme:'HTTP',nonroot_path:'непустой путь',query_parameters:'параметры запроса',long_url:'длинный URL',long_path:'длинный путь',host_digits:'цифры в хосте',host_hyphen:'дефис в хосте',long_host:'длинный хост',host_many_dots:'много точек в хосте',punycode:'Punycode',digits_hyphen:'цифры и дефис',digits_many_dots:'цифры и точки',digits_high_entropy:'цифры и высокая энтропия',trusted_domain:'доверенный домен',edu_gov_domain:'образовательный/государственный домен',trusted_brand_abuse:'имитация известного бренда',high_random_domain:'случайно выглядящий домен',ip_address:'IP-адрес вместо домена',abnormal_subdomain:'подозрительная структура поддоменов',url_shortener:'сервис сокращения ссылок',multiple_phishing_tokens:'несколько фишинговых слов в URL',many_phishing_tokens:'много фишинговых слов в URL',urgency:'срочность',credential_request:'запрос учётных данных',financial_context:'финансовый контекст',link_action:'призыв перейти по ссылке',account_threat:'угроза блокировки аккаунта',delivery_problem:'проблема доставки',payment_pressure:'давление с требованием оплаты',identity_action:'подтверждение данных',financial_alert:'подозрительная транзакция',benefit_action:'предложение льготы или награды'}; return String(rule).split(', ').map(part=>{const bits=part.split(':'); const prefix=bits[0]==='URL'||bits[0]==='TEXT'?bits.shift():''; const key=bits.shift()||''; const weight=bits.join(':'); return (prefix==='URL'?'Ссылка: ':prefix==='TEXT'?'Текст: ':'')+(names[key]||key)+(weight?' ('+weight+')':'');}).join(', '); }
function pct(value){ return Number.isFinite(value) ? (value*100).toFixed(2)+'%' : '—'; }
function safeText(value){ return String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch])); }

// Самостоятельная оценка URL-эвристик: не зависит от вероятности URL ML.
// Веса предварительные и предназначены для настройки на валидационной выборке.
function evaluateUrlHeuristics(rawUrl, useTrust = true){
  const parsed = safeUrl(rawUrl);
  const host = parsed.hostname.toLowerCase();
  let score = 0.05;
  const rules = [];
  const add = (name, weight) => { score += weight; rules.push(name + ':' + (weight > 0 ? '+' : '') + weight); };
  if (useTrust && checkTrustedUrl(rawUrl).trusted) add('trusted_domain', -0.20);
  if (isEducationOrGovernmentDomain(host)) add('edu_gov_domain', 0.00);
  if (hasTrustedBrandAbuse(host)) add('trusted_brand_abuse', 0.40);
  if (isHighlyRandomDomain(host)) add('high_random_domain', 0.28);
  if (isIpAddress(host)) add('ip_address', 0.25);
  if (abnormalSubdomain(host)) add('abnormal_subdomain', 0.16);
  if (isShorteningService(host)) add('url_shortener', 0.12);
  const hints = phishHints(rawUrl);
  if (hints >= 2) add('multiple_phishing_tokens', 0.35);
  if (hints >= 4) add('many_phishing_tokens', 0.18);
  // V2: experimental lexical signals; no network requests.
  const raw = String(rawUrl).trim();
  const pathname = parsed.pathname;
  const hasDigits = /[0-9]/.test(host);
  const hasHyphen = host.includes('-');
  const manyDots = (host.match(/\./g) || []).length >= 3;
  const counts = new Map();
  for (const ch of host) counts.set(ch, (counts.get(ch) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / host.length;
    entropy -= p * Math.log2(p);
  }
  if (/^http:\/\//i.test(raw)) add('http_scheme', 0.40);
  if (pathname && pathname !== '/') add('nonroot_path', 0.05);
  if (parsed.search.length > 1) add('query_parameters', 0.05);
  if (raw.length >= 75) add('long_url', 0.10);
  if (pathname.length >= 30) add('long_path', 0.10);
  if (hasDigits) add('host_digits', 0.08);
  if (hasHyphen) add('host_hyphen', 0.10);
  if (host.length >= 25) add('long_host', 0.10);
  if (manyDots) add('host_many_dots', 0.05);
  if (host.split('.').some(label => label.startsWith('xn--'))) add('punycode', 0.15);
  if (hasDigits && hasHyphen) add('digits_hyphen', 0.15);
  if (hasDigits && manyDots) add('digits_many_dots', 0.05);
  if (hasDigits && entropy >= 4) add('digits_high_entropy', 0.05);
  score = Math.max(0, Math.min(1, Math.round(score * 100) / 100));
  return {score, rules};
}

// Набор простых текстовых правил. Это отдельный экспериментальный компонент, не часть обученной ML-модели.
function evaluateTextHeuristics(text){
  const t = String(text || '').toLowerCase();
  const rules = [];
  const urgency = /\b(urgent|immediately|within 24 hours|act now|final notice|today|suspended|permanently closed|expire soon)\b/i;
  const credential = /\b(password|passcode|login details|credentials|verify your identity|confirm your account|bank details|card details|security code)\b/i;
  const money = /\b(payment|refund|billing|invoice|transfer|prize|claim your reward|delivery fee|customs fee)\b/i;
  let score = 0.12;
  if (urgency.test(t)){score += 0.27;rules.push('urgency');}
  if (credential.test(t)){score += 0.34;rules.push('credential_request');}
  if (money.test(t)){score += 0.16;rules.push('financial_context');}
  if (/\b(click|open|follow) (the )?(link|url)\b/i.test(t)){score += 0.12;rules.push('link_action');}
  if (/\b(account|mailbox|subscription|package|parcel)\b/i.test(t) && /\b(blocked|locked|suspended|deactivated|deleted|on hold)\b/i.test(t)){score += 0.12;rules.push('account_threat');}
  if (/\b(parcel|package|packages|delivery|deliver|redelivery|warehouse)\b/i.test(t) && /\b(failed|missed|returned|unable|attempted|undeliverable|fee|address)\b/i.test(t)){score += 0.2;rules.push('delivery_problem');}
  if (/\b(payment|pay|bill|fee|toll|balance)\b/i.test(t) && /\b(overdue|outstanding|penalty|fine|deadline|due|avoid)\b/i.test(t)){score += 0.25;rules.push('payment_pressure');}
  if (/\b(identity|account|kyc|ekyc|address|details)\b/i.test(t) && /\b(verify|confirm|update|complete|validate)\b/i.test(t)){score += 0.2;rules.push('identity_action');}
  if (/\b(purchase|transaction|payment|transfer|charge)\b/i.test(t) && /\b(abnormal|unauthorized|unrecognised|unrecognized|suspicious|cancel|high-risk)\b/i.test(t)){score += 0.25;rules.push('financial_alert');}
  if (/\b(benefit|discount|discounted|subsidy|rebate|refund|reward|eligible)\b/i.test(t) && /\b(apply|claim|register|redeem)\b/i.test(t)){score += 0.15;rules.push('benefit_action');}
  score = Math.max(0,Math.min(1,Math.round(score * 100) / 100));
  return {score, rules};
}

// Full OR and short-circuit OR share the same threshold and component order.
function binaryDecision(out,cfg){
  const keys=['urlHeur','textHeur','urlMl','textMl'].filter(k=>Number.isFinite(out[k]));
  if(keys.some(k=>out[k]>=cfg.thresholds[k]))return 'phishing';
  return keys.length|| (out.urlWhitelist&&(cfg.urlMl||cfg.urlHeur))?'legitimate':'not_run';
}
async function runComponents(item,cfg){
  await ensureTrustedDomainsLoaded();
  const out={urlMl:null,urlWhitelist:false,urlWhitelistDomain:'',textMl:null,urlHeur:null,textHeur:null,final:'not_run',rules:[],timeMs:0,stage:'all'};
  const started=performance.now();
  const url=(item.url||'').trim(), text=(item.text||'').trim();
  if(url&&(cfg.urlMl||cfg.urlHeur)){
    const trust=checkTrustedUrl(url);
    out.urlWhitelist=cfg.trustPolicy==='bypass'&&trust.trusted;
    out.urlWhitelistDomain=trust.hostname;
    if(out.urlWhitelist)out.rules.push('URL:trusted_domain:URL_analysis_skipped');
  }
  const steps=[
    ['urlHeur',!!url&&!out.urlWhitelist,()=>{const h=evaluateUrlHeuristics(url,cfg.trustPolicy==='signal');out.rules.push(...h.rules.map(x=>'URL:'+x));return h.score;}],
    ['textHeur',!!text,()=>{const h=evaluateTextHeuristics(text);out.rules.push(...h.rules.map(x=>'TEXT:'+x));return h.score;}],
    ['urlMl',!!url&&!out.urlWhitelist,()=>predictUrlScore(url,{bypassTrusted:false})],
    ['textMl',!!text,()=>predictTextScore(text)]
  ].filter(([key,available])=>cfg[key]&&available);
  for(let i=0;i<steps.length;i++){
    const [key,,run]=steps[i];
    const value=await run();
    if(!Number.isFinite(value))throw new Error('Invalid score: '+key);
    out[key]=value;
    if(cfg.mode==='cascade'&&value>=cfg.thresholds[key]&&i<steps.length-1){out.stage='early-'+key;break;}
  }
  if(cfg.mode==='cascade'&&out.stage==='all')out.stage='cascade-complete';
  out.final=cfg.mode==='independent'?'independent':binaryDecision(out,cfg);
  out.timeMs=performance.now()-started;
  return out;
}

function renderSingle(item, result, cfg){
  const rows = [
    ['ML-анализ URL',result.urlMl,'urlMl'],['ML-анализ текста',result.textMl,'textMl'],['Эвристики URL',result.urlHeur,'urlHeur'],['Эвристики текста',result.textHeur,'textHeur']
  ].filter(x=>x[1]!==null);
  const scoreRows = rows.map(([name,score,key])=>`<div style="display:flex;justify-content:space-between;gap:20px;padding:7px 0;border-bottom:1px solid #edf0f5"><span>${name}</span><b>${(score*100).toFixed(2)}% · ${classify(score,cfg.thresholds[key])}</b></div>`).join('');
  $('singleResult').className='';
  $('singleResult').innerHTML = `<div style="font-weight:700;font-size:18px;margin-bottom:10px">Итог: <span class="pill ${result.final}">${result.final==='phishing'?'Фишинг':result.final==='legitimate'?'Легитимно':result.final==='suspicious'?'Подозрительно':result.final==='independent'?'Компоненты оценены отдельно':'Не проверено'}</span></div>${result.urlWhitelist?'<div style="display:flex;justify-content:space-between;gap:20px;padding:7px 0;border-bottom:1px solid #edf0f5"><span>Белый список URL</span><b>Доверенный домен · URL-анализ пропущен</b></div>':''}${scoreRows || '<p class="muted">Нет выбранных компонентов или отсутствуют данные для проверки.</p>'}<p class="muted">Режим: ${modeName(cfg.mode)} · Этапы: ${stageName(result.stage)} · Время: ${result.timeMs.toFixed(2)} мс</p>${result.urlWhitelist?'<p class="muted">Домен '+safeText(result.urlWhitelistDomain)+' найден в белом списке. URL-модель не запускалась.</p>':''}${result.rules.length?'<p class="muted">Сработавшие правила: '+safeText(ruleName(result.rules.join(', ')))+'</p>':''}`;
}
$('runSingle').addEventListener('click',async()=>{
  const cfg=selectedConfig(), item={text:$('messageInputLab').value,url:$('urlInputLab').value};
  if(!cfg.urlMl&&!cfg.textMl&&!cfg.urlHeur&&!cfg.textHeur){$('singleStatus').textContent='Выберите хотя бы один компонент анализа.';return;}
  if(!validThresholds(false)){$('singleStatus').textContent='Пороги должны быть числами от 0 до 1.';return;}
  if(!item.text&&!item.url){$('singleStatus').textContent='Введите текст сообщения или ссылку.';return;}
  $('runSingle').disabled=true;$('singleStatus').textContent='Выполняется анализ…';
  try{const r=await runComponents(item,cfg);renderSingle(item,r,cfg);$('singleStatus').textContent='Анализ завершён.';}
  catch(e){$('singleStatus').textContent='Ошибка: '+e.message;console.error(e);}
  finally{$('runSingle').disabled=false;}
});
$('clearSingle').addEventListener('click',()=>{$('messageInputLab').value='';$('urlInputLab').value='';$('singleResult').className='empty';$('singleResult').textContent='Результаты анализа появятся здесь.';$('singleStatus').textContent='';});

$('datasetFile').addEventListener('change',e=>{
  selectedDataset=e.target.files?.[0]||null;
  $('fileName').textContent=selectedDataset?selectedDataset.name:'Файл не выбран';
  $('runBatch').disabled=!selectedDataset;
  $('datasetSummary').textContent=selectedDataset?selectedDataset.size+' байт':'';
  $('batchStatus').textContent=selectedDataset?'Файл выбран. Нажмите «Запустить тест».':'После выбора файла можно запускать тест.';
});
function parseCsvRows(text, delimiter){
  const rows=[];let row=[],field='',quoted=false;
  for(let i=0;i<text.length;i++){
    const ch=text[i];
    if(ch==='"'){
      if(quoted&&text[i+1]==='"'){field+='"';i++;}
      else quoted=!quoted;
    } else if(ch===delimiter&&!quoted){row.push(field);field='';}
    else if((ch==='\n'||ch==='\r')&&!quoted){
      if(ch==='\r'&&text[i+1]==='\n')i++;
      row.push(field);if(row.some(v=>v.trim()!==''))rows.push(row);
      row=[];field='';
    } else field+=ch;
  }
  row.push(field);if(row.some(v=>v.trim()!==''))rows.push(row);
  return rows;
}
function normalizeLabel(value){
  const s=String(value??'').trim().toLowerCase();
  if(['phishing','phish','bad','malicious','1','true'].includes(s))return 'phishing';
  if(['legitimate','legit','ham','safe','benign','good','0','false'].includes(s))return 'legitimate';
  throw new Error(`Неизвестная метка "${value}". Используйте phishing (фишинг), legitimate (легитимное сообщение) или 1/0.`);
}
function parseOneCellExample(value,index){
  // Формат одной ячейки: метка + URL + произвольный текст в любом порядке.
  const original=String(value??'').trim();
  if(!original)return null;
  const labelRe=/(^|[\s|;,\[\](){}])((?:phishing|phish|spam|malicious|legitimate|legit|ham|safe|benign|good|true|false|1|0))(?=$|[\s|;,\[\](){}])/i;
  const lm=original.match(labelRe);
  if(!lm)throw new Error(`Строка ${index}: не найдена метка. Укажите phishing (фишинг) или legitimate (легитимное сообщение).`);
  const label=normalizeLabel(lm[2]);
  const urlRe=/(https?:\/\/[^\s<>"']+|www\.[^\s<>"']+)/i;
  const um=original.match(urlRe);
  const url=um?um[0].replace(/[.,!?;:)\]}]+$/,''):'';
  let message=original;
  if(um)message=message.replace(um[0],' ');
  message=message.replace(lm[0],' ').replace(/[|;\t]+/g,' ').replace(/\s+/g,' ').replace(/^[-–—:\s]+|[-–—:\s]+$/g,'').trim();
  if(!url&&!message)throw new Error(`Строка ${index}: не удалось извлечь ни ссылку, ни текст сообщения.`);
  return {id:String(index),text:message,url,label};
}
function parseCsv(text){
  // Убираем BOM и необязательную Excel-строку sep=;.
  let source=String(text??'').replace(/^\uFEFF/,'').replace(/^sep\s*=\s*[;,\t|]\s*\r?\n/i,'');
  if(!source.trim())return [];

  // Сначала пробуем распознать стандартный CSV с заголовками.
  const firstLine=(source.split(/\r?\n/,1)[0]||'').replace(/^"|"$/g,'');
  const candidates=[';',',','\t','|'];
  let delimiter=';';
  let headerCells=null;
  for(const d of candidates){
    const parsed=parseCsvRows(firstLine,d);
    const hs=(parsed[0]||[]).map(x=>x.replace(/^\uFEFF/,'').trim().toLowerCase());
    if(hs.some(x=>['url','link','url_address','text','message','message_text','content'].includes(x))&&hs.some(x=>['label','target','class','true_label'].includes(x))){delimiter=d;headerCells=hs;break;}
  }
  if(headerCells){
    const rows=parseCsvRows(source,delimiter);
    const headers=(rows.shift()||[]).map(x=>x.replace(/^\uFEFF/,'').trim().toLowerCase());
    const index=(...names)=>headers.findIndex(h=>names.includes(h));
    const ti=index('text','message','message_text','content');
    const ui=index('url','link','url_address');
    const li=index('label','target','class','true_label');
    const ii=index('id');
    return rows.map((r,i)=>({
      id:ii>=0?(r[ii]||String(i+1)):String(i+1),
      text:ti>=0?(r[ti]||''):'',
      url:ui>=0?(r[ui]||''):'',
      label:normalizeLabel(r[li])
    })).filter(x=>x.url||x.text);
  }

  // Заголовков нет: принимаем распространённый вариант «один пример = одна ячейка/строка».
  // Также поддерживаем строки без заголовков, где URL, метка и текст разнесены по столбцам.
  let rows=null;
  for(const d of [';','\t','|',',']){
    const test=parseCsvRows(source,d);
    if(test.some(r=>r.length>1&&r.some(c=>/https?:\/\//i.test(c))&&r.some(c=>/^(phishing|phish|spam|malicious|legitimate|legit|ham|safe|benign|good|1|0|true|false)$/i.test(c.trim())))){rows=test;break;}
  }
  if(rows){
    return rows.map((r,i)=>{
      const labelIndex=r.findIndex(c=>/^(phishing|phish|spam|malicious|legitimate|legit|ham|safe|benign|good|1|0|true|false)$/i.test(c.trim()));
      const urlIndex=r.findIndex(c=>/^(https?:\/\/|www\.)/i.test(c.trim()));
      if(labelIndex<0)throw new Error(`Строка ${i+1}: не найдена метка. Укажите phishing или legitimate.`);
      const label=normalizeLabel(r[labelIndex]);
      const url=urlIndex>=0?r[urlIndex].trim():'';
      const text=r.filter((_,j)=>j!==labelIndex&&j!==urlIndex).join(' ').trim();
      return {id:String(i+1),text,url,label};
    }).filter(x=>x.text||x.url);
  }

  // Если каждая запись целиком находится в одной ячейке, извлекаем метку и URL из её содержимого.
  const oneCellRows=parseCsvRows(source,';');
  const cells=[];
  for(const r of oneCellRows){
    if(r.length===1){
      // Если в одной ячейке скопировано несколько записей с переносами строк — разбиваем их.
      const parts=r[0].split(/\r?\n/).map(x=>x.trim()).filter(Boolean);
      cells.push(...parts);
    } else {
      cells.push(r.join(' '));
    }
  }
  return cells.map((cell,i)=>parseOneCellExample(cell,i+1)).filter(Boolean);
}
$('runBatch').addEventListener('click',async()=>{
  if(!selectedDataset)return;
  const cfg=selectedConfig(true);if(!cfg.urlMl&&!cfg.textMl&&!cfg.urlHeur&&!cfg.textHeur){$('batchStatus').textContent='Выберите хотя бы один компонент анализа.';return;}
  if(batchRunning)return;
  if(!validThresholds(true)){$('batchStatus').textContent='Порог должен быть числом от 0 до 1.';return;}
  const controls=[...document.querySelectorAll('[id^="batch_"],input[name="batch_mode"],#copyManualConfig')];controls.forEach(e=>e.disabled=true);
  $('overallMetrics').hidden=cfg.mode==='independent';
  $('overallMetrics').style.display=cfg.mode==='independent'?'none':'';
  $('runSummary').textContent='Запуск: '+selectedDataset.name+' · '+modeName(cfg.mode)+' · пороги '+JSON.stringify(cfg.thresholds)+' · доверие: '+cfg.trustPolicy+' · '+['urlMl','textMl','urlHeur','textHeur'].filter(k=>cfg[k]).map(componentName).join(', ');
  batchRunning=true;stopRequested=false;experimentManifest=null;
  const file=selectedDataset;
  $('datasetFile').disabled=true;$('stopBatch').disabled=false;$('downloadConfig').disabled=true;$('batchProgress').value=0;
  for(const id of ['mAccuracy','mPrecision','mRecall','mF1','mTP','mTN','mFP','mFN']) $(id).textContent='—';
  $('componentMetrics').textContent='';$('resultsBody').textContent='';labResults=[];
  $('runBatch').disabled=true;$('downloadCsv').disabled=true;$('batchStatus').textContent='Чтение CSV-файла…';
  try{
    const bytes=await file.arrayBuffer();const content=new TextDecoder().decode(bytes);const data=parseCsv(content);
    const digest=globalThis.crypto?.subtle?Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join(''):null;
    $('datasetSummary').textContent=data.length+' строк · phishing: '+data.filter(r=>r.label==='phishing').length+' · legitimate: '+data.filter(r=>r.label==='legitimate').length;
    $('batchProgress').max=data.length;
    if(!data.length)throw new Error('В файле не найдены строки с данными.');
    labResults=[];let TP=0,TN=0,FP=0,FN=0,elapsed=0;
    const componentStats={urlMl:[0,0,0,0],textMl:[0,0,0,0],urlHeur:[0,0,0,0],textHeur:[0,0,0,0]};
    $('resultsBody').innerHTML='';
    for(let i=0;i<data.length;i++){
      if(stopRequested)break;
      const r=await runComponents(data[i],cfg);elapsed+=r.timeMs;
      const scores=['urlMl','textMl','urlHeur','textHeur'].map(k=>r[k]).filter(Number.isFinite);
      if(r.urlWhitelist&&(cfg.urlMl||cfg.urlHeur))scores.push(0);
      const pred=cfg.mode==='independent'?'separate':binaryDecision(r,cfg);
      if(pred==='phishing'&&data[i].label==='phishing')TP++;
      else if(pred==='legitimate'&&data[i].label==='legitimate')TN++;
      else if(pred==='phishing'&&data[i].label==='legitimate')FP++;
      else if(pred==='legitimate'&&data[i].label==='phishing')FN++;
      for(const key of Object.keys(componentStats)){
        const score=r[key]; if(score===null) continue;
        const p=score>=cfg.thresholds[key]?'phishing':'legitimate', st=componentStats[key];
        if(p==='phishing'&&data[i].label==='phishing')st[0]++; else if(p==='legitimate'&&data[i].label==='legitimate')st[1]++; else if(p==='phishing')st[2]++; else st[3]++;
      }
      const item={...data[i],...r,config:JSON.stringify(cfg),predicted:pred,correct:pred===data[i].label};labResults.push(item);
      const tr=document.createElement('tr');
      const cell=(v)=>{const td=document.createElement('td');td.textContent=v??'—';return td;};
      tr.append(cell(data[i].id),cell(data[i].text),cell(data[i].url),cell(labelName(data[i].label)),cell(r.urlWhitelist?'Да: '+r.urlWhitelistDomain:'Нет'),cell(r.urlMl==null?'—':pct(r.urlMl)),cell(r.textMl==null?'—':pct(r.textMl)),cell(r.urlHeur==null?'—':pct(r.urlHeur)),cell(r.textHeur==null?'—':pct(r.textHeur)),cell(labelName(pred)),cell(r.timeMs.toFixed(2)));
      if(i<200) $('resultsBody').appendChild(tr);
      $('batchProgress').value=i+1;
      $('batchStatus').textContent=`Обработано ${i+1} из ${data.length}…`;
      if(i%5===0)await new Promise(resolve=>setTimeout(resolve,0));
    }
    const total=TP+TN+FP+FN,accuracy=total?(TP+TN)/total:0,precision=TP/(TP+FP||1),recall=TP/(TP+FN||1),f1=2*precision*recall/(precision+recall||1);
    if(cfg.mode==='independent'){
      for(const id of ['mAccuracy','mPrecision','mRecall','mF1','mTP','mTN','mFP','mFN'])$(id).textContent='—';
    } else {
      $('mAccuracy').textContent=pct(accuracy);$('mPrecision').textContent=pct(precision);$('mRecall').textContent=pct(recall);$('mF1').textContent=pct(f1);
      $('mTP').textContent=TP;$('mTN').textContent=TN;$('mFP').textContent=FP;$('mFN').textContent=FN;
    }
    let compHtml='<h3 style="font-size:15px;margin:20px 0 10px">Показатели отдельных компонентов</h3><div class="table-wrap"><table><thead><tr><th>Компонент</th><th>Доля верных ответов</th><th>Точность положительного класса</th><th>Полнота</th><th>Мера F1</th><th>Число оценок</th><th>TP — верно найден фишинг</th><th>TN — верно найдено легитимное</th><th>FP — ложная тревога</th><th>FN — пропущенный фишинг</th></tr></thead><tbody>';
    for(const [key,st] of Object.entries(componentStats)){if(!cfg[key])continue;const [a,b,c,d]=st;const n=a+b+c+d;if(!n)continue;const pr=a/(a+c||1),re=a/(a+d||1),f=2*pr*re/(pr+re||1);compHtml+=`<tr><td>${componentName(key)}</td><td>${pct((a+b)/n)}</td><td>${pct(pr)}</td><td>${pct(re)}</td><td>${pct(f)}</td><td>${n}</td><td>${a}</td><td>${b}</td><td>${c}</td><td>${d}</td></tr>`;}
    compHtml+='</tbody></table></div>';
    $('componentMetrics').innerHTML=compHtml;
    $('batchStatus').textContent=`Готово: ${data.length} примеров · среднее время ${(elapsed/(data.length||1)).toFixed(2)} мс · режим: ${modeName(cfg.mode)}.`;
    const complete=labResults.length===data.length;
    experimentManifest={schema:2,createdAt:new Date().toISOString(),dataset:{name:file.name,sha256:digest,rows:data.length},config:cfg,thresholds:cfg.thresholds,stageCounts:labResults.reduce((a,r)=>(a[r.stage]=(a[r.stage]||0)+1,a),{}),componentRuns:Object.fromEntries(Object.entries(componentStats).map(([k,v])=>[k,v.reduce((a,b)=>a+b,0)])),p95TimeMs:labResults.length?labResults.map(r=>r.timeMs).sort((a,b)=>a-b)[Math.ceil(labResults.length*0.95)-1]:null,complete,processed:labResults.length,classified:total,metrics:cfg.mode==='independent'||!total?null:{accuracy,precision,recall,f1,TP,TN,FP,FN},componentStats,meanTimeMs:labResults.length?elapsed/labResults.length:null};
    $('batchStatus').textContent=(complete?'Готово':'Остановлено (частичный результат)')+': '+labResults.length+' / '+data.length+(cfg.mode==='independent'?' · отдельные метрики компонентов':' · классифицировано итоговым методом: '+total)+' · режим: '+modeName(cfg.mode)+' · среднее время: '+(labResults.length? (elapsed/labResults.length).toFixed(2):'—')+' мс';
    $('downloadConfig').disabled=false;
    $('downloadCsv').disabled=!labResults.length;
  }catch(e){$('batchStatus').textContent='Ошибка: '+e.message;console.error(e);}
  finally{controls.forEach(e=>e.disabled=false);batchRunning=false;$('datasetFile').disabled=false;$('stopBatch').disabled=true;$('runBatch').disabled=!selectedDataset;}
});

$('downloadCsv').addEventListener('click',()=>{
  if(!labResults.length)return;
  const headers=['id','text','url','true_label','url_whitelisted','whitelist_domain','url_ml_score','text_ml_score','url_heuristic_score','text_heuristic_score','final_label','predicted_label','correct','rules','stage','time_ms','config'];
  const esc=v=>{const s=String(v??'');return /[",;\r\n]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s;};
  const rows=labResults.map(r=>[r.id,r.text,r.url,r.label,r.urlWhitelist,r.urlWhitelistDomain,r.urlMl,r.textMl,r.urlHeur,r.textHeur,r.final,r.predicted,r.predicted==='separate'?'see_component_metrics':r.correct,r.rules.join('|'),r.stage,r.timeMs.toFixed(3),r.config].map(esc).join(';'));
  const blob=new Blob(['\uFEFF'+headers.join(';')+'\r\n'+rows.join('\r\n')],{type:'text/csv;charset=utf-8'});
  const a=document.createElement('a');const u=URL.createObjectURL(blob);a.href=u;a.download='phishing_lab_results.csv';a.click();URL.revokeObjectURL(u);
});

$('copyManualConfig').addEventListener('click',()=>{
 const cfg=selectedConfig();
 for(const k of ['urlMl','textMl','urlHeur','textHeur']) $('batch_'+k).checked=cfg[k];
 $('batch_trustPolicy').value=cfg.trustPolicy;
 for(const k of ['thresholdMode','threshold_common',...['urlMl','urlHeur','textMl','textHeur'].map(k=>'threshold_'+k)]) $('batch_'+k).value=$(k).value;
 document.querySelector('input[name="batch_mode"][value="'+cfg.mode+'"]').checked=true;
});

$('stopBatch').addEventListener('click',()=>{stopRequested=true;$('stopBatch').disabled=true;});

$('downloadConfig').addEventListener('click',()=>{
 if(!experimentManifest)return;
 const u=URL.createObjectURL(new Blob([JSON.stringify(experimentManifest,null,2)],{type:'application/json'}));
 const a=document.createElement('a');a.href=u;a.download='experiment_manifest.json';a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);
});

function renderBatchConfigSummary(){
 const cfg=selectedConfig(true);
 const methods=['urlMl','textMl','urlHeur','textHeur'].filter(k=>cfg[k]).map(componentName);
 $('batchConfigSummary').textContent=methods.length?methods.join(' + ')+' · '+modeName(cfg.mode)+' · '+(cfg.mode==='independent'?'Отдельные метрики компонентов':'Итоговые метрики и метрики компонентов'):'Выберите хотя бы один компонент.';
}
for(const el of document.querySelectorAll('[id^="batch_"],input[name="batch_mode"]'))el.addEventListener('change',renderBatchConfigSummary);
$('copyManualConfig').addEventListener('click',renderBatchConfigSummary);
renderBatchConfigSummary();
