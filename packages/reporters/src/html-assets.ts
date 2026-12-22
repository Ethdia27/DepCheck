export const STYLE = `
:root{color-scheme:light dark;--page:#f9f9f9;--surface:#fff;--ink:#191919;--ink2:#666;--line:#e7e7e7;--axis:#c2c2c2;--accent:#2370cd;--mark:#257de0;--good:#0aac23;--warning:#fbb315;--serious:#f18a59;--critical:#dc3c3d;--neutral:#8a8a8a}
@media(prefers-color-scheme:dark){:root{--page:#0b0b0b;--surface:#191919;--ink:#efefef;--ink2:#9c9c9c;--line:#303030;--axis:#474747;--accent:#84b9f3;--mark:#338ced}}
*{box-sizing:border-box}
body{margin:0;background:var(--page);color:var(--ink);font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
header,nav,main{max-width:1180px;margin:auto;padding:0 24px}
header{display:flex;justify-content:space-between;align-items:center;gap:24px;padding-top:32px;flex-wrap:wrap}
h1{font-size:24px;margin:0;overflow-wrap:anywhere}h1 small{color:var(--ink2);font-weight:400;font-size:16px}
h2{font-size:18px;margin:40px 0 8px}h3{font-size:15px}h4{margin:12px 0 4px;font-size:13px}
p{margin:6px 0}a{color:var(--accent)}code{font:12px ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.muted{color:var(--ink2)}
.verdict{display:flex;gap:8px;align-items:center;font-weight:600;padding:8px 14px;border:1px solid var(--line);background:var(--surface);border-radius:6px}
.verdict i,.badge i{font-style:normal}
.verdict i{width:20px;height:20px;border-radius:50%;display:grid;place-items:center;color:#fff;font-size:12px;background:var(--good)}
.verdict.warn i{background:var(--warning);color:#0b0b0b}.verdict.fail i{background:var(--critical)}
nav{position:sticky;top:0;background:var(--page);display:flex;gap:18px;padding-top:12px;padding-bottom:10px;border-bottom:1px solid var(--line);margin-top:12px;overflow-x:auto;z-index:1}
nav a{text-decoration:none;color:var(--ink2)}nav a:hover{color:var(--ink)}
section{scroll-margin-top:48px}
.notice{border:1px solid var(--warning);border-radius:6px;padding:10px 14px;margin-top:20px;background:var(--surface)}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));border:1px solid var(--line);border-radius:6px;background:var(--surface);margin-top:24px;overflow:hidden}
.tiles div{padding:14px 16px;display:flex;flex-direction:column;box-shadow:1px 1px 0 var(--line)}
.tiles span,.tiles small{color:var(--ink2);font-size:12px}.tiles strong{font-size:26px;font-weight:600;line-height:1.3}
.badge{display:inline-flex;gap:5px;align-items:center;font-size:12px;white-space:nowrap}
.badge i{font-size:9px;letter-spacing:-1px;color:var(--neutral)}
.badge.critical i{color:var(--critical)}.badge.high i{color:var(--serious)}.badge.medium i{color:var(--warning)}
.badge.priority{border:1px solid var(--axis);border-radius:4px;padding:0 6px}.badge.priority.urgent{border-color:var(--critical)}.badge.priority.high{border-color:var(--serious)}
details.row{background:var(--surface);border:1px solid var(--line);margin-top:-1px}
details.row>summary{display:flex;gap:12px;align-items:baseline;padding:9px 14px;cursor:pointer;flex-wrap:wrap;list-style:none}
details.row>summary::-webkit-details-marker{display:none}
details.row>summary:hover{background:color-mix(in srgb,var(--ink) 4%,transparent)}
summary .badge{min-width:76px}.grow{flex:1;min-width:200px}
.body{padding:4px 14px 14px;border-top:1px solid var(--line)}
dl{display:grid;grid-template-columns:130px 1fr;gap:4px 12px;margin:8px 0}dt{color:var(--ink2)}dd{margin:0;overflow-wrap:anywhere}
ul,ol{padding-left:20px;margin:6px 0}.source{color:var(--ink2);font-size:12px}
table{border-collapse:collapse;width:100%;background:var(--surface);border:1px solid var(--line)}
th,td{text-align:left;padding:7px 12px;border-bottom:1px solid var(--line);vertical-align:baseline;overflow-wrap:anywhere}
th{font-size:12px;color:var(--ink2);font-weight:500;white-space:nowrap}th[data-sort]{cursor:pointer}th[aria-sort]{color:var(--ink)}
.num{font-variant-numeric:tabular-nums;white-space:nowrap}td code{white-space:nowrap}dialog td.num{width:36px}
td button{all:unset;cursor:pointer;font-weight:600;overflow-wrap:anywhere}td button:hover{text-decoration:underline}td button:focus-visible{outline:2px solid var(--mark)}
.score{display:inline-flex;align-items:center;gap:8px;font-variant-numeric:tabular-nums}.score b{width:24px;text-align:right;font-weight:600}
.track{width:56px;height:6px;border-radius:3px;background:var(--line);overflow:hidden}.track span{display:block;height:100%;background:var(--good)}
.fair .track span{background:var(--warning)}.poor .track span{background:var(--critical)}
.tag{font-size:11px;color:var(--ink2);border:1px solid var(--axis);border-radius:3px;padding:0 4px}
.level{white-space:nowrap}
.bar{display:inline-block;height:12px;background:var(--mark);border-radius:0 4px 4px 0;vertical-align:-1px}
.filters{display:flex;gap:16px;align-items:center;flex-wrap:wrap;margin:10px 0}.filters[hidden]{display:none}
.filters input[type=search]{padding:6px 10px;border:1px solid var(--axis);border-radius:5px;background:var(--surface);color:inherit;min-width:220px;font:inherit}
.filters output{color:var(--ink2);margin-left:auto}
.chips{display:flex;gap:4px 6px;flex-wrap:wrap}.chips b{margin-right:10px}
.empty{padding:16px;border:1px solid var(--line);background:var(--surface);color:var(--ink2)}
dialog{border:1px solid var(--axis);border-radius:8px;background:var(--surface);color:inherit;max-width:760px;width:calc(100% - 32px);max-height:86vh;padding:20px 24px}
dialog::backdrop{background:rgba(0,0,0,.35)}dialog form{float:right}dialog form button{border:0;background:none;color:inherit;font-size:16px;cursor:pointer}
dialog table{border:0}dialog td{padding:4px 8px 4px 0}
@media(max-width:700px){main,nav,header{padding-left:16px;padding-right:16px}main{overflow-x:clip}td code{white-space:normal}th,td{padding:6px 8px}.inventory th:nth-child(3),.inventory td:nth-child(3),.inventory th:nth-child(7),.inventory td:nth-child(7){display:none}dl{grid-template-columns:1fr}}
@media print{nav,.filters{display:none}details.row>.body{display:block}}
`;

/** Filtering, sorting and the detail dialog. Uses textContent throughout. */
export const SCRIPT = `
(()=>{
const data=JSON.parse(document.getElementById('details').textContent);
const body=document.querySelector('.inventory tbody');if(!body)return;
const rows=[...body.rows],form=document.querySelector('.filters'),out=form.querySelector('output');
form.hidden=false;form.addEventListener('submit',e=>e.preventDefault());
const apply=()=>{const q=form.q.value.trim().toLowerCase();let n=0;
for(const r of rows){const d=r.dataset;const show=(!q||d.name.toLowerCase().includes(q))&&(!form.direct.checked||d.depth==='1')&&(!form.vulnerable.checked||d.vulnerabilities!=='0')&&(!form.outdated.checked||d.outdated==='1');r.hidden=!show;if(show)n++}
out.textContent=n+' of '+rows.length};
form.addEventListener('input',apply);apply();
let last='',dir=1;
for(const th of document.querySelectorAll('.inventory th[data-sort]')){th.tabIndex=0;
const sort=()=>{const k=th.dataset.sort;dir=last===k?-dir:(k==='vulnerabilities'?-1:1);last=k;
for(const o of document.querySelectorAll('.inventory th'))o.removeAttribute('aria-sort');th.setAttribute('aria-sort',dir>0?'ascending':'descending');
rows.sort((a,b)=>{const x=a.dataset[k],y=b.dataset[k];return dir*(k==='name'||k==='license'?x.localeCompare(y):x-y)});body.append(...rows)};
th.addEventListener('click',sort);th.addEventListener('keydown',e=>{if(e.key==='Enter')sort()})}
const el=(t,text,c)=>{const n=document.createElement(t);if(text!=null)n.textContent=text;if(c)n.className=c;return n};
const dialog=document.querySelector('dialog'),box=dialog.querySelector('div');
body.addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;const key=b.closest('tr').dataset.key,d=data[key];box.replaceChildren();
box.append(el('h2',key.slice(key.indexOf(':')+1)),el('p',d.path,'muted'));
if(d.repository){const a=el('a',d.repository);a.href=d.repository;a.rel='noreferrer noopener';box.append(a)}
box.append(el('h3','Health'),el('p',Math.round(d.confidence*100)+'% of the evidence was available ('+d.confidenceLevel+' confidence).','muted'));
for(const a of d.adjustments)box.append(el('p','Limited to '+a.cap+': '+a.reason));
for(const c of d.categories){box.append(el('h4',c.category[0].toUpperCase()+c.category.slice(1)+': '+(c.score==null?'no data':Math.round(c.score))));const t=el('table');
for(const [label,score,why] of c.signals){const r=t.insertRow();r.append(el('td',score==null?'–':Math.round(score),'num'),el('td',label),el('td',why,'muted'))}box.append(t)}
if(d.metrics.length){box.append(el('h3','Collected data'));const t=el('table');for(const [label,value,source,url,date] of d.metrics){const r=t.insertRow();const s=el('td',null,'muted');if(url){const a=el('a',source);a.href=url;a.rel='noreferrer noopener';s.append(a,' '+date)}else s.textContent=source+' '+date;r.append(el('td',label),el('td',String(value)),s)}box.append(t)}
if(d.gaps.length){box.append(el('h3','Not available'));const u=el('ul');for(const [f,why,s] of d.gaps)u.append(el('li',f+': '+why.replaceAll('-',' ')+' ('+s+')'));box.append(u)}
dialog.showModal()});
dialog.addEventListener('click',e=>{if(e.target===dialog)dialog.close()});
})();
`;
