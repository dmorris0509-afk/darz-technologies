const $ = (id) => document.getElementById(id);
let localMode=false;
let browserEvents=[
 {event_type:"ASSERTION_EVALUATED",occurred_at:"DEMO FIXTURE",payload:{assertion_id:"DARZ-DEMO-ASSERTION-001",finding:"HOLD",reason:"No explicit authorization credential is present.",execution_permitted:false},event_hash:"SYNTHETIC"},
 {event_type:"EVIDENCE_REGISTERED",occurred_at:"DEMO FIXTURE",payload:{digest:"sha256:synthetic-evidence-001",classification:"PUBLIC_DEMO"},event_hash:"SYNTHETIC"},
 {event_type:"DEMO_INITIALIZED",occurred_at:"DEMO FIXTURE",payload:{note:"Synthetic public demonstration only."},event_hash:"SYNTHETIC"}
];
function renderEvents(events){
 $("events").replaceChildren();
 for(const event of events.slice(0,8)){
  const row=document.createElement("div");row.className="event";
  const info=document.createElement("div");const title=document.createElement("strong");title.textContent=event.event_type||"EVENT";
  const desc=document.createElement("p");const payload=event.payload||{};
  desc.textContent=payload.finding?("Finding: "+payload.finding+" · "+(payload.reason||"")):
   payload.classification?("Evidence classification: "+payload.classification):
   payload.asset_alias?("Local asset: "+payload.asset_alias):"Integrity-linked register event";
  info.append(title,desc);const time=document.createElement("time");time.textContent=event.occurred_at||"";
  row.append(info,time);const status=document.createElement("div");status.className="state";
  status.textContent=event.event_hash==="SYNTHETIC"?"SYNTHETIC · BROWSER SESSION":"SHA-256 · "+String(event.event_hash||"").slice(0,16)+"…";
  row.append(status);$("events").append(row);
 }
}
function renderSummary(summary){
 $("event-count").textContent=summary.event_count??browserEvents.length;
 $("evidence-count").textContent=summary.evidence_count??"1+";
 const pass=summary.verification?.overall==="PASS";
 $("integrity").textContent=pass?"PASS":"DEMO";
 $("integrity").style.color=pass?"var(--green)":"var(--gold)";
 $("chain-status").textContent=pass?"CHAIN VERIFIED":"SYNTHETIC DEMO";
 $("mode").textContent=localMode?"Mac local registry · private":"Public browser demo · synthetic";
 $("disclaimer").textContent=localMode?
  "Local mode: records persist on this Mac under Application Support. This service is loopback-only.":
  "Public mode: synthetic data only. Actions stay in this browser session and are not sent to a server.";
}
async function refresh(){
 try{
  const health=await fetch("/api/health",{cache:"no-store"});if(!health.ok)throw new Error("no local API");
  const status=await health.json();if(status.mode!=="local-only")throw new Error("not local");localMode=true;
  const responses=await Promise.all([fetch("/api/summary"),fetch("/api/events")]);
  const summary=await responses[0].json();const data=await responses[1].json();
  renderSummary(summary);renderEvents(data.events||[]);
 }catch{
  localMode=false;renderSummary({event_count:browserEvents.length,evidence_count:1,verification:{overall:"DEMO"}});
  renderEvents(browserEvents);
 }
}
async function addEvent(){
 if(localMode){
  const response=await fetch("/api/demo-event",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
  if(!response.ok){alert("The local workstation could not add the synthetic event.");return;}
  await refresh();return;
 }
 browserEvents.unshift({event_type:"SYNTHETIC_EVIDENCE_ADDED",occurred_at:new Date().toLocaleString(),
  payload:{classification:"PUBLIC_DEMO",finding:"HOLD",reason:"Synthetic evidence only; no authority granted."},event_hash:"SYNTHETIC"});
 renderSummary({event_count:browserEvents.length,evidence_count:1,verification:{overall:"DEMO"}});renderEvents(browserEvents);
}
async function verify(){
 if(localMode){
  const response=await fetch("/api/verify",{cache:"no-store"});const result=await response.json();
  $("integrity").textContent=result.overall;$("chain-status").textContent=result.overall==="PASS"?"CHAIN VERIFIED":"CHAIN FAILED";
  $("chain-status").style.color=result.overall==="PASS"?"var(--green)":"var(--red)";
 }else{
  $("integrity").textContent="DEMO ONLY";$("chain-status").textContent="NO SERVER CLAIM";
  $("disclaimer").textContent="The public browser demo uses synthetic session data. Run the local Mac service to verify the actual local hash chain.";
 }
}
$("add-event").addEventListener("click",addEvent);$("verify").addEventListener("click",verify);refresh();
