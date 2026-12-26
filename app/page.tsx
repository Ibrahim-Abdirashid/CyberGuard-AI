"use client";
import { useEffect, useState } from "react";
import { Activity, ArrowDownToLine, ArrowRight, CheckCircle2, ChevronRight, CircleAlert, CircleHelp, Clock3, Database, ExternalLink, Globe2, History, Link2, Mail, Menu, Moon, Radio, ScanSearch, Settings, Shield, ShieldCheck, Sun, X } from "lucide-react";
import type { Config, Kind, Report } from "@/lib/types";
import { SAMPLES, validateInput } from "@/lib/analysis";
type View="investigate"|"history"|"settings";
const categories=[{kind:"email" as const,title:"Phishing email",sub:"Analyze message content",icon:Mail},{kind:"url" as const,title:"Suspicious URL",sub:"Inspect a web address",icon:Link2},{kind:"ip" as const,title:"IP reputation",sub:"Review an IPv4 or IPv6 address",icon:Globe2}];
const navigation=[{key:"investigate" as const,label:"Investigation",icon:ScanSearch},{key:"history" as const,label:"History",icon:History},{key:"settings" as const,label:"Integrations",icon:Settings}];
const initialConfig:Config={gemini:false,virustotal:false,abuseipdb:false,rdap:true,verified:{gemini:false,virustotal:false,abuseipdb:false,rdap:false},verification:"credentials-configured-only"};

export default function Home(){
  const [kind,setKind]=useState<Kind>("email");
  const [view,setView]=useState<View>("investigate");
  const [input,setInput]=useState("");
  const [consent,setConsent]=useState(false);
  const [config,setConfig]=useState(initialConfig);
  const [report,setReport]=useState<Report|null>(null);
  const [history,setHistory]=useState<Report[]>([]);
  const [error,setError]=useState("");
  const [loading,setLoading]=useState(false);
  const [theme,setTheme]=useState<"dark"|"light">("dark");
  const [mobileMenu,setMobileMenu]=useState(false);
  const [confirmClear,setConfirmClear]=useState(false);
  useEffect(()=>{fetch("/api/status").then(r=>r.json()).then(setConfig).catch(()=>{});},[]);
  const flagCount=report?.evidence.filter(e=>e.status==="warning"||e.status==="confirmed").length||0;
  async function investigate(){
    const issue=validateInput(kind,input);
    if(issue){setError(issue);return;}
    if(!consent){setError("Approve sending derived indicators to the configured live providers.");return;}
    setLoading(true);setError("");setReport(null);
    try{
      const response=await fetch("/api/investigate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({kind,input,consent})});
      const data=await response.json();
      if(!response.ok)throw new Error(data.error||"Investigation failed.");
      setReport(data);setHistory(old=>[data,...old]);
    }catch(e){setError(e instanceof Error?e.message:"Network error. Please try again.");}
    finally{setLoading(false);}
  }
  function exportReport(r:Report){
    const text=["CyberGuard AI | Live investigation report","Date: "+r.created,"Type: "+r.kind,"Risk: "+r.risk,"Confidence: "+(r.assessment?.confidence ?? 0)+"%",r.summary,"","AGENT TOOL CALLS",...(r.toolTrace||[]).map(call=>call.toolName+" ["+call.status+"] evidence IDs: "+call.evidenceIds.join(", ")),"","INVESTIGATION TIMELINE",...(r.timeline||[]).map(event=>event.timestamp+" | "+event.label+" ["+event.status+"]: "+event.detail),"","EVIDENCE",...r.evidence.map(e=>e.title+" ["+e.source+" / "+e.status+" / "+(e.confidence ?? 0)+"%] ID "+e.id+": "+(e.description||e.detail)+(e.rawResultReference?" ["+e.rawResultReference+"]":"")),"","LIMITATIONS",...(r.assessment?.limitations||["No assessment limitations were recorded."]),"","RECOMMENDATIONS",...r.actions,r.agentText?"\nAI evidence-linked guidance\n"+r.agentText:""].join("\n");
    const url=URL.createObjectURL(new Blob([text],{type:"text/plain"}));const a=document.createElement("a");a.href=url;a.download="cyberguard-"+r.id.slice(0,8)+".txt";a.click();URL.revokeObjectURL(url);
  }
  function openView(v:View){setView(v);setMobileMenu(false);setConfirmClear(false);}
  return <div className={"app "+theme}>
    <aside className={"sidebar "+(mobileMenu?"shown":"")}>
      <div className="brand"><div className="brand-icon"><ShieldCheck size={27} strokeWidth={2.2}/></div><div><strong>CyberGuard<span> AI</span></strong><small>Security workspace</small></div><button className="icon-button mobile-close" aria-label="Close menu" onClick={()=>setMobileMenu(false)}><X size={19}/></button></div>
      <div className="workspace-label"><div className="workspace-icon"><Shield size={17}/></div><div><b>Investigation lab</b><small>Personal workspace</small></div></div>
      <nav><div className="nav-label">WORKSPACE</div>{navigation.map(n=><button key={n.key} onClick={()=>openView(n.key)} className={view===n.key?"nav-item active":"nav-item"}><n.icon size={19}/>{n.label}{view===n.key&&<span className="nav-indicator"/>}</button>)}</nav>
      <div className="side-bottom"><div className="connection-card"><span className="dot"/><div><b>Live investigation</b><small>Gemini + passive intelligence</small></div></div><div className="side-foot"><span>Agent workspace</span><span>v0.2</span></div></div>
    </aside>
    {mobileMenu&&<button className="scrim" aria-label="Close menu" onClick={()=>setMobileMenu(false)}/>}
    <main>
      <header className="topbar"><div className="breadcrumb"><button className="icon-button mobile-menu" aria-label="Open navigation" onClick={()=>setMobileMenu(true)}><Menu size={21}/></button><Shield size={17}/><span>Workspace</span><ChevronRight size={14}/><b>{navigation.find(n=>n.key===view)?.label}</b></div><div className="header-actions"><span className="status-pill"><span className="dot"/> {config.verified?.gemini?"Gemini verified":config.gemini?"Gemini configured":"Local ready"}</span><button aria-label="Toggle theme" title="Toggle theme" className="icon-button" onClick={()=>setTheme(t=>t==="dark"?"light":"dark")}>{theme==="dark"?<Sun size={19}/>:<Moon size={19}/>}</button><div className="avatar" title="Investigator">IB</div></div></header>
      <div className="content">
      {view==="investigate"&&<>
        <div className="page-heading"><div><div className="eyebrow"><span className="dot"/> DEFENSIVE SECURITY</div><h1>Threat investigation</h1><p>Inspect suspicious messages, links, and IP addresses. Review evidence before taking action.</p></div><button className="secondary" onClick={()=>{setInput("");setReport(null);setError("");setConsent(false);}} disabled={loading}><ScanSearch size={17}/> New investigation</button></div>
        <section className="stats" aria-label="Investigation statistics">
          <div className="stat"><div className="stat-icon purple"><Activity size={20}/></div><div><span>Investigations</span><strong>{history.length}</strong></div><Clock3 className="stat-trail" size={16}/></div>
          <div className="stat"><div className="stat-icon amber"><CircleAlert size={20}/></div><div><span>High risk reports</span><strong>{history.filter(r=>r.risk==="High").length}</strong></div></div>
          <div className="stat"><div className="stat-icon green"><Radio size={20}/></div><div><span>Live services configured</span><strong>{[config.gemini,config.virustotal,config.abuseipdb,config.rdap].filter(Boolean).length}<small> / 4</small></strong></div></div>
          <div className="stat"><div className="stat-icon purple"><ShieldCheck size={20}/></div><div><span>Risk distribution</span><strong>{history.filter(r=>r.risk==="Critical"||r.risk==="High").length}<small> / {history.length} high+</small></strong></div></div>
        </section>
        <div className="workspace-grid">
          <section className="panel form-panel">
            <div className="panel-heading"><div className="panel-icon"><ScanSearch size={21}/></div><div><h2>New investigation</h2><p>Select a target type and submit the evidence.</p></div></div>
            <div className="field-label">Investigation type</div>
            <div className="categories">{categories.map(c=><button key={c.kind} onClick={()=>{setKind(c.kind);setInput("");setError("");setReport(null);}} disabled={loading} className={"category "+(kind===c.kind?"selected":"")}><c.icon size={22}/><strong>{c.title}</strong><small>{c.sub}</small></button>)}</div>
            <form onSubmit={e=>{e.preventDefault();investigate();}}>
              <div className="field-row"><label htmlFor="input">{kind==="email"?"Email content":kind==="url"?"URL address":"IP address"}</label><button type="button" className="text-button" onClick={()=>{setInput(SAMPLES[kind]);setConsent(false);setError("");}} disabled={loading}>Use synthetic test input <ChevronRight size={14}/></button></div>
              <textarea id="input" value={input} onChange={e=>setInput(e.target.value)} placeholder={kind==="email"?"Paste the email body or suspicious message here…":kind==="url"?"https://example.com/login":"8.8.8.8"} maxLength={12000} rows={6} disabled={loading}/>
              <div className="textarea-footer"><span>Do not enter passwords or confidential data.</span><span>{input.length}/12,000</span></div>
              <div className="mode-bar"><div><b>Live AI agent</b><small>Gemini chooses from only the passive tools relevant to this investigation.</small></div><span className="status-pill"><span className="dot"/> LIVE</span></div>
              <label className="consent"><input type="checkbox" checked={consent} onChange={e=>setConsent(e.target.checked)}/> I approve sending derived indicators to the configured services. Raw email text and URL query strings are not sent to Gemini; normalized URLs may be checked by VirusTotal.</label>
              {error&&<div role="alert" className="error"><CircleAlert size={17}/>{error}</div>}
              <button className="primary run-button" type="submit" disabled={loading||!input.trim()}>{loading?<span className="spinner"/>:<ScanSearch size={18}/>} {loading?"Analyzing evidence…":"Run investigation"} {!loading&&<ArrowRight size={18}/>}</button>
            </form>
          </section>
          <section className="panel results-panel" aria-live="polite">
            <div className="panel-heading"><div className="panel-icon"><ShieldCheck size={21}/></div><div><h2>Investigation report</h2><p>Risk signals, evidence and recommended actions.</p></div>{report&&<button aria-label="Download report" title="Download report" className="icon-button download" onClick={()=>exportReport(report)}><ArrowDownToLine size={19}/></button>}</div>
            {!report?<div className="empty-result"><div className="radar"><div/><div/><div/><ShieldCheck size={44}/></div><h3>{loading?"Investigation in progress":"Ready to investigate"}</h3><p>{loading?"Collecting and evaluating available evidence.":"Submit an email, URL or IP address to generate a structured security report."}</p><div className="steps"><span><CheckCircle2 size={15}/> Inspect input</span><span><CheckCircle2 size={15}/> Collect evidence</span><span><CheckCircle2 size={15}/> Recommend actions</span></div></div>:<>
              <div className={"risk-block "+report.risk.toLowerCase()}><div><small>LIVE AI INVESTIGATION</small><h3>{report.risk==="Critical"?"Critical risk":report.risk==="High"?"High risk":report.risk==="Medium"?"Medium risk":report.risk==="Low"?"Low risk":"Risk unknown"}</h3><p>{report.summary}</p></div><div className="risk-count"><strong>{flagCount}</strong><span>signals</span></div></div>
              {report.assessment&&<div className="assessment-meta"><span><b>Confidence</b> {report.assessment.confidence}%</span><span><b>Evidence sources</b> {report.assessment.evidenceSources.join(", ")||"None"}</span></div>}
              {report.timeline&&report.timeline.length>0&&<><div className="section-title">Investigation timeline <span>{report.timeline.length} steps</span></div><div className="timeline">{report.timeline.map(event=><div className={"timeline-event "+event.status} key={event.id}><span className="timeline-marker"/><div><b>{event.label}</b><p>{event.detail}</p><small>{new Date(event.timestamp).toLocaleTimeString()}</small></div></div>)}</div></>}
              <div className="section-title">Evidence <span>{report.evidence.length} findings</span></div>
              <div className="evidence-list">{report.evidence.map((e,i)=><div className="evidence" key={e.id||i}><span className={"evidence-icon "+e.status}>{e.status==="warning"||e.status==="confirmed"?<CircleAlert size={17}/>:e.status==="unavailable"?<CircleHelp size={17}/>:<CheckCircle2 size={17}/>}</span><div><b>{e.title}</b><p>{e.description||e.detail}</p><small>{e.source}{e.providerHttpStatus?" • HTTP "+e.providerHttpStatus:""} • confidence {e.confidence ?? 0}% • evidence {e.id}{e.rawResultReference?" • "+e.rawResultReference:""}</small></div></div>)}</div>
              {report.agentText&&<div className="agent-text"><div className="section-title">AI guidance</div><p>{report.agentText}</p></div>}
              {report.assessment&&<><div className="section-title">Investigation limitations</div><ul className="limitations">{report.assessment.limitations.map((limitation)=> <li key={limitation}>{limitation}</li>)}</ul></>}
              <div className="section-title">Recommended actions</div><ol className="actions">{report.actions.map(a=><li key={a}>{a}</li>)}</ol>
            </>}
          </section>
        </div>
        <div className="bottom-panel"><div className="panel-heading"><div className="panel-icon"><Database size={20}/></div><div><h2>Investigation tools</h2><p>Passive reputation sources and local inspection.</p></div><button className="text-button" onClick={()=>openView("settings")}>View integrations <ArrowRight size={15}/></button></div><div className="tools-grid">{[{name:"Local inspector",desc:"Input & phishing signals",active:true,verified:true},{name:"Google Gemini",desc:"Agent reasoning",active:config.gemini,verified:config.verified?.gemini},{name:"VirusTotal",desc:"URL reputation",active:config.virustotal,verified:config.verified?.virustotal},{name:"AbuseIPDB",desc:"IP reputation",active:config.abuseipdb,verified:config.verified?.abuseipdb},{name:"RDAP",desc:"Domain registration",active:config.rdap,verified:config.verified?.rdap}].map(t=><div className="tool-chip" key={t.name}><span className={t.active?"tool-dot ready":"tool-dot"}/><div><b>{t.name}</b><small>{t.desc}</small></div><span className="tool-state">{t.verified?"Verified":t.active?"Configured":"Setup"}</span></div>)}</div></div>
      </>}
      {view==="history"&&<><div className="page-heading"><div><h1>Investigation history</h1><p>Reports from this session. Raw inputs are not saved.</p></div>{history.length>0&&<button className="secondary" onClick={()=>setConfirmClear(true)}>Clear history</button>}</div>{confirmClear&&<div className="panel confirm"><b>Clear all session reports?</b><button className="secondary" onClick={()=>setConfirmClear(false)}>Cancel</button><button className="primary" onClick={()=>{setHistory([]);setReport(null);setConfirmClear(false);}}>Clear</button></div>}<section className="panel history-panel">{history.length===0?<div className="empty-result"><History size={42}/><h3>No reports yet</h3><p>Run an investigation to review your results here.</p><button className="primary" onClick={()=>openView("investigate")}>Start investigation <ArrowRight size={16}/></button></div>:history.map(r=><div className="history-row" key={r.id}><div className="panel-icon"><ShieldCheck size={19}/></div><div><b>{categories.find(c=>c.kind===r.kind)?.title}</b><small>{new Date(r.created).toLocaleString()} • {r.mode}</small></div><span className={"risk-tag "+r.risk.toLowerCase()}>{r.risk}</span><button className="secondary" onClick={()=>{setReport(r);setKind(r.kind);setInput("");openView("investigate");}}>View report</button><button className="icon-button" aria-label="Download report" onClick={()=>exportReport(r)}><ArrowDownToLine size={18}/></button></div>)}</section></>}
      {view==="settings"&&<><div className="page-heading"><div><h1>Integrations</h1><p>Credential setup and live verification are shown separately.</p></div></div><div className="integrations-grid">{[{name:"Google Gemini",desc:"AI reasoning and tool selection.",url:"https://aistudio.google.com/apikey",keys:"GOOGLE_GENERATIVE_AI_API_KEY, GEMINI_MODEL",ready:config.gemini,verified:config.verified?.gemini},{name:"VirusTotal",desc:"Read existing URL reputation reports.",url:"https://www.virustotal.com/",keys:"VIRUSTOTAL_API_KEY",ready:config.virustotal,verified:config.verified?.virustotal},{name:"AbuseIPDB",desc:"Check reported IP abuse history.",url:"https://www.abuseipdb.com/",keys:"ABUSEIPDB_API_KEY",ready:config.abuseipdb,verified:config.verified?.abuseipdb},{name:"RDAP",desc:"Public domain registration metadata.",url:"https://rdap.org/",keys:"No API key; public HTTPS lookup",ready:config.rdap,verified:config.verified?.rdap}].map(t=><section className="panel integration" key={t.name}><div className="panel-heading"><div className="panel-icon"><Globe2 size={22}/></div><div><h2>{t.name}</h2><p>{t.desc}</p></div></div><span className="status-pill"><span className={t.verified?"dot":t.ready?"dot off":"dot off"}/>{t.verified?"Verified live":t.ready?"Configured":"Not configured"}</span><label>Environment variables</label><code>{t.keys}</code><a className="secondary" href={t.url} target="_blank" rel="noreferrer">Provider website <ExternalLink size={15}/></a></section>)}</div><section className="panel setup"><h2>Local setup</h2><p>Copy .env.example to .env.local. Enter keys privately, select a Gemini model available to your account, then restart the development server. Never commit credentials. To protect API requests, set CYBERGUARD_API_KEY and send it as X-API-Key for external clients.</p><code>npm run dev</code><button className="secondary" onClick={()=>fetch("/api/status").then(r=>r.json()).then(setConfig).catch(()=>setError("Unable to check provider status."))}>{error?"Retry status check":"Refresh status"}</button>{error&&<p role="alert">{error}</p>}</section></>}
      <footer><span><ShieldCheck size={15}/> CyberGuard AI</span><span>Defensive investigations only • No targets are visited</span></footer>
      </div>
    </main>
  </div>;
}
