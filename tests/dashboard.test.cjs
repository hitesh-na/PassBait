// Optional Node test of the dashboard script with in-memory, inert UI doubles.
// No browser, event log, file picker or network requests are used.
const assert=require('node:assert/strict');
const vm=require('node:vm');
const fs=require('node:fs');
const path=require('node:path');
const file=fs.readFileSync(path.join(__dirname,'..','PassBait-Demo.html'),'utf8');
const source=file.split('<script id="app">')[1].split('</script>')[0];
const example=JSON.parse(file.split('id="initial">')[1].split('</script>')[0]);
class Element {
  set textContent(value){this._text=String(value)}
  get textContent(){return this._text}
  constructor(){
    this.hidden=false;this.innerHTML=this.textContent=this.value="";this.dataset={};this.attrs={};this.children={};
  }
  querySelector(which){return this.children[which]??=new Element()}
  querySelectorAll(){return []}
  setAttribute(k,v){this.attrs[k]=v}
  showModal(){this.open=true}
  close(){this.open=false}
  focus(){}
  click(){this.onclick?.()}
}
function fixture(data, key='',answer=example) {
 const nodes=Object.fromEntries([...file.matchAll(/\bid="([^"]+)"/g)].map(m=>[m[1],new Element()]));
 const cards=["High","Medium","Low"].map(risk=>Object.assign(new Element(),{dataset:{risk}}));
 const timers=[],calls=[];
 nodes.initial.textContent=JSON.stringify(data);
 for(const id of ["print","saveJson","saveHtml"])nodes[id]=new Element();
 const document={getElementById:id=>nodes[id],querySelectorAll:()=>cards};
 const globals={
  document, location:{hash:key?'#'+key:'',pathname:'/'}, sessionStorage:{setItem(){},getItem(){return ''}},
  history:{replaceState(){}},setInterval:fn=>timers.push(fn),setTimeout(){},clearTimeout(){},
  matchMedia(){return {matches:false}},AbortController,
  fetch:async (name,config)=>{calls.push([name,config]);return {ok:true,status:200,json:async()=>answer}}
 };
 vm.runInNewContext(source,globals,{timeout:3000});
 return {nodes,cards,timers,calls};
}
async function test(){
 const {nodes:n,cards}=fixture(example);
 assert.equal(n.count.textContent,'15');
 assert.match(n.detailbody.innerHTML,/invoice-viewer.exe/);
 assert.match(n.detailbody.innerHTML,/203.0.113.42:443/);
 assert.match(n.mode.innerHTML,/Simulation/);
 assert.equal(cards[0].children.strong.textContent,'2');
 cards[0].click();assert.equal(n.count.textContent,'2');
 n.clear.click();n.kind.value='share';n.kind.onchange();assert.equal(n.count.textContent,'1');
 n.clear.click();n.search.value='notepad.exe';n.search.oninput();assert.equal(n.count.textContent,'2');
 n.search.value='unfindable';n.search.oninput();assert.match(n.rows.innerHTML,/No matching activity/);
 n.clear.click();n.next.click();assert.equal(n.pageno.textContent,'2 / 2');
 n.prev.click();n.pause.click();assert.equal(n.step.disabled,true);
 n.pause.click();n.step.click();assert.equal(n.count.textContent,'16');
 n.zone.click();assert.equal(n.thtime.textContent,'UTC');
 n.status.click();assert.ok(n.dialog.open);n.close.click();
 n.guide.click();assert.match(n.dialogbody.innerHTML,/High/);n.close.click();
 n.export.click();assert.match(n.dialogbody.innerHTML,/Evidence JSON/);n.close.click();
 let altered=JSON.parse(JSON.stringify(example));
 altered.mode='report';altered.groups[0].name='<script>bad</script>';
 altered.groups[0].target='<img src="xx">';
 let offline=fixture(altered);
 assert.equal(offline.nodes.pause.hidden,true);
 assert.doesNotMatch(offline.nodes.rows.innerHTML,/<script>bad/);
 assert.doesNotMatch(offline.nodes.detailbody.innerHTML,/<img src/);
 const link=fixture({mode:"connect"},"unit-test-key",{...example,mode:"live"});
 await new Promise(r=>setImmediate(r));
 assert.equal(link.calls.length,1);assert.equal(link.calls[0][0],"/api/state");
 assert.equal(link.calls[0][1].headers.Authorization,"Bearer unit-test-key");
 assert.match(link.nodes.mode.innerHTML,/Live/);
 await link.timers[0]();assert.equal(link.calls.length,2);
 link.nodes.pause.click();await link.timers[0]();assert.equal(link.calls.length,2);
 const noKey=fixture({mode:"connect"});
 await new Promise(r=>setImmediate(r));
 assert.equal(noKey.calls.length,0);assert.match(noKey.nodes.mode.innerHTML,/Disconnected/);
 console.log("Dashboard script checks passed: demo, filters, details, risk, exports, pagination, pause, refresh, session handling and HTML escaping.");
}
test().catch(error=>{console.error(error);process.exitCode=1});
