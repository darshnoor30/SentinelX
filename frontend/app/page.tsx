'use client';



import {useState} from 'react';



import {Research} from './research';
import {EvidenceGraph, Results, Inspector, Operations} from './panels';



type Data = Record<string, any>;



const tabs = ['Investigation', 'Detection lab', 'Integrity & audit', 'Rule regression', 'Investigation context', 'Threat intelligence', 'Response workflow', 'Administration', 'Datasets & EDA', 'Models & experiments'];



export default function Page() {



  const [loginName,setLoginName]=useState(''),[loginPassword,setLoginPassword]=useState('');



  const [token,setToken]=useState(''), [data,setData]=useState<Data|null>(null), [tab,setTab]=useState(tabs[0]);



  const [selected,setSelected]=useState(0), [detail,setDetail]=useState<Data|null>(null), [report,setReport]=useState<Data|null>(null);



  const [busy,setBusy]=useState(false), [error,setError]=useState(''), [threshold,setThreshold]=useState(7), [version,setVersion]=useState('1.1.0');



  const [question,setQuestion]=useState('What evidence supports this incident?'), [reason,setReason]=useState(''), [decision,setDecision]=useState('needs_investigation');



  async function request(path:string, body?:unknown) {



    const response=await fetch('/api/v1'+path,{method:body===undefined?'GET':'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)})});



    const result=await response.json(); if(!response.ok) throw Error(typeof result.detail==='string'?result.detail:JSON.stringify(result.detail));return result;



  }



  async function action(fn:()=>Promise<void>){setBusy(true);setError('');try{await fn()}catch(e){setError(e instanceof Error?e.message:'Request failed')}finally{setBusy(false)}}



  async function queue(offset=0, sort=data?.page?.sort || 'newest', scope=data?.page?.scope || 'all') {

    setData(await request(`/overview?offset=${offset}&limit=25&sort=${sort}&scope=${scope}`));setSelected(0);

  }

  const incident=data?.incidents[selected];



  const refs=(ids:string[])=><div className="refs">{ids.map(id=><button key={id} className="ref" disabled={busy} onClick={()=>action(async()=>setDetail(await request('/evidence/'+id)))}>{id.slice(0,10)} ↗</button>)}</div>;



  return <div className="shell">



    <aside><div className="brand"><span className="logo">S✦</span> SENTINEL<span>X</span></div><p className="eyebrow">SECURITY OPERATIONS</p><nav>{tabs.map(t=><button className={tab===t?'active':''} key={t} onClick={()=>{setTab(t);setReport(null)}}>{t}</button>)}</nav><div className="sidebar-note"><span className="dot"/> Evidence before conclusions<p>Reference implementation<br/>Evidence-backed investigations</p></div></aside>



    <main><header><div><p className="eyebrow">WORKSPACE / ANALYST CONSOLE</p><h1>{tab}</h1></div><span className="badge">{data?.deployment?.mode==='production'?'ORGANIZATION WORKSPACE':'LOCAL WORKSPACE • DEMO AVAILABLE'}</span></header>



    <section className="connect"><label>Access token<input type="password" value={token} autoComplete="off" onChange={e=>setToken(e.target.value)} placeholder="Enter a configured role token"/></label><button disabled={busy||!token} onClick={()=>action(async()=>{setData(await request('/overview'));setSelected(0)})}>Connect / refresh</button><small>Token stays in memory. Use TLS outside localhost.</small></section>



    <details className="login"><summary>Sign in with an individual analyst account</summary><div className="connect"><label>Username<input value={loginName} onChange={e=>setLoginName(e.target.value)} autoComplete="username"/></label><label>Password<input type="password" value={loginPassword} onChange={e=>setLoginPassword(e.target.value)} autoComplete="current-password"/></label><button disabled={busy} onClick={()=>action(async()=>{const session=await request('/auth/login',{username:loginName,password:loginPassword});setToken(session.token);setLoginPassword('');setData(null)})}>Sign in</button><button disabled={busy||!token} onClick={()=>action(async()=>{await request('/auth/logout',{});setToken('');setData(null)})}>Sign out</button></div><p>After signing in, click Connect / refresh. An administrator can create your account in Administration.</p></details>



    {error&&<p role="alert" className="error">{error}</p>}{busy&&<p role="status">Processing evidence…</p>}



    {!data?<section className="empty"><p className="eyebrow">YOUR EVIDENCE STARTS HERE</p><h2>From signals to a defensible investigation.</h2><p>Connect, then run the controlled lab to ingest synthetic events through the real pipeline. No incidents or metrics are prepopulated.</p></section>:<>



    <p role="status">Analysis queue: {data.processing?.pending_events ?? 0} events pending{data.processing?.configuration_pending ? ' · configuration replay pending' : ''}{data.processing?.last_error ? ' · '+data.processing.last_error : ''}. Refresh to see completed batches.</p>

    <div className="metrics">{[['Stored events',data.counts.events],['Investigations',data.counts.incidents],['Lab runs',data.counts.runs],['Intelligence',data.intelligence.status]].map(([label,value])=><section key={label}><span>{label}</span><strong>{value}</strong></section>)}</div>



    {tab==='Investigation'&&<div className="investigation"><section className="panel"><h2>Incident queue</h2><p className="muted">{data.page.total} matching investigations · showing {data.incidents.length ? data.page.offset+1 : 0}–{data.page.offset+data.incidents.length}</p>

      <label>Queue order<select aria-label="Queue order" value={data.page.sort} disabled={busy} onChange={e=>action(()=>queue(0,e.target.value))}><option value="newest">Newest event first</option><option value="risk">Highest triage index first</option></select></label>

      <label>Evidence scope<select aria-label="Evidence scope" value={data.page.scope} disabled={busy} onChange={e=>action(()=>queue(0,data.page.sort,e.target.value))}><option value="all">All evidence</option><option value="production">Ingested evidence</option><option value="lab">Simulation only</option></select></label>

      <div className="connect"><button disabled={busy||data.page.offset===0} onClick={()=>action(()=>queue(Math.max(0,data.page.offset-25)))}>Previous page</button><button disabled={busy||!data.page.has_more} onClick={()=>action(()=>queue(data.page.offset+25))}>Next page</button></div>{!data.incidents.length&&<p>No incidents yet. Run the detection lab.</p>}{data.incidents.map((i:Data,n:number)=><button disabled={busy} className={'incident '+(selected===n?'chosen':'')} key={i.id} onClick={()=>{setSelected(n);setDetail(null)}}><span className="badge">{i.data_mode==='historical replay'?'REPLAY':i.timeline[0]?.simulated?'SIMULATED':'INGESTED'}</span><b>{i.finding.entities.user || 'User unknown'} · {i.finding.name}</b><span>{i.finding.entities.ip || i.finding.entities.source_host || 'Source IP unknown'} → {i.finding.entities.asset}</span><small>Triage index {i.risk.score} / 100</small></button>)}</section>



    <div>{incident&&<><section className="panel"><div className="panel-title"><h2>Evidence-led assessment</h2><span className="badge amber">INTENT UNKNOWN</span></div><p>{incident.conclusion}</p><div className="risk"><strong>{incident.risk.score}<small>/100</small></strong><div>{incident.risk.factors.map((f:Data)=><p key={f.name}>+{f.points} {f.name}</p>)}<small>{incident.risk.formula}</small></div></div><p className="muted">{incident.finding.technique || 'No technique mapping claimed'} · {incident.finding.description}</p></section>



    <section className="panel"><h2>Competing hypotheses</h2><div className="hypotheses">{incident.hypotheses.map((h:Data)=><article key={h.name}><h3>{h.name}</h3><p className="badge">{h.assessment||'unresolved'}</p><b>Supporting evidence</b>{h.supports.length?h.supports.map((s:Data,n:number)=><div key={n}><p>{s.fact}</p>{refs(s.evidence)}{s.context_ids&&<small>Context: {s.context_ids.join(', ')}</small>}</div>):<p className="muted">None established</p>}<b>Weakening evidence</b>{h.weakens.length?h.weakens.map((s:Data,n:number)=><div key={n}><p>{s.fact}</p>{refs(s.evidence)}{s.context_ids&&<small>Context: {s.context_ids.join(', ')}</small>}</div>):<p className="muted">None established</p>}<b>Still needed</b><ul>{h.missing.map((s:string)=><li key={s}>{s}</li>)}</ul></article>)}</div></section>



    <section className="panel"><h2>Evidence graph</h2><p className="muted">Select a relationship’s evidence to inspect its raw bytes and provenance.</p><EvidenceGraph graph={incident.graph} inspect={id=>action(async()=>setDetail(await request('/evidence/'+id)))}/>



    <h3>Attack DNA</h3>{Object.entries(incident.attack_dna).map(([key,value])=><span key={key} className="dna">{key.replaceAll('_',' ')}: {(value as Data).status}{(value as Data).event_count?' · '+(value as Data).event_count+' events':''}</span>)}</section>



    <section className="panel"><h2>Observed timeline</h2>{incident.timeline.map((e:Data)=><div className="timeline" key={e.evidence_id}><time>{e.timestamp}</time><b>{e.action.replaceAll('_',' ')}</b>{refs([e.evidence_id])}</div>)}</section>



    <section className="panel"><h2>Investigation assistant</h2><p className="muted">Deterministic evidence fallback. No external AI provider configured.</p><label>Question<input value={question} onChange={e=>setQuestion(e.target.value)}/></label><button disabled={busy} onClick={()=>action(async()=>setDetail(await request('/incidents/'+incident.id+'/ask',{question})))}>Review stored evidence</button><h3>Intelligence matches</h3>{incident.intelligence?.length?incident.intelligence.map((i:Data)=><p key={i.id}>{i.value} · {i.reputation} · source: {i.source} · confidence {i.confidence}% · {i.expired?'EXPIRED — excluded':'current source observation'}</p>):<p className="muted">No matching source-attributed observations.</p>}<h3>Response preview</h3><p>{incident.recommendation.action}</p><p className="badge">DRY RUN • NO ACTION EXECUTED</p><p>{incident.recommendation.rollback}</p><h3>Analyst feedback</h3><label>Decision<select value={decision} onChange={e=>setDecision(e.target.value)}>{['needs_investigation','confirmed_threat','false_positive','benign'].map(d=><option key={d} value={d}>{d.replaceAll('_',' ')}</option>)}</select></label><label>Reason<input value={reason} onChange={e=>setReason(e.target.value)}/></label><button disabled={busy||reason.length<5} onClick={()=>action(async()=>setDetail(await request('/incidents/'+incident.id+'/feedback',{decision,reason})))}>Record feedback</button></section></>}</div></div>}



    {tab==='Detection lab'&&<section className="panel"><p className="eyebrow">PURPLE-TEAM VALIDATION</p><h2>Exercise the complete investigation path.</h2><p>Synthetic simulation → ingestion → detection → investigation → response recommendation → expected/actual validation.</p><p>Eight reproducible scenarios include repeated failures, possible compromise, user error, claimed testing, window boundaries, and unrelated accounts. No attack traffic is sent.</p><button disabled={busy||data.deployment?.lab_enabled===false} onClick={()=>action(async()=>{setReport(await request('/lab/runs',{}));setData(await request('/overview'))})}>Run controlled exercise</button> <button disabled={busy||data.deployment?.lab_enabled===false} onClick={()=>action(async()=>{setReport(await request('/lab/extended',{}));setData(await request('/overview'))})}>Run multisource exercise</button><p className="muted">Expanded suite: 17 semantic scenarios, nine rule families, and 170 deterministic transformed validation cases. Includes session-linked execution, spraying, distributed failures, discovery, DNS and transfers.</p><h3>Detection library</h3><p>Active authentication rule: v{data.rule.version} · {data.rule.threshold} failures / {data.rule.window_seconds} seconds</p><div className="rule-library">{data.rule_catalog?.map((r:Data)=><article key={r.id}><span className="badge">{r.id} · {r.version}</span><h3>{r.name}</h3><p>{r.enabled ? "Enabled" : "Disabled for production"}{r.active_config ? ` · active v${r.active_config.version}` : ""}</p><p>{r.description}</p><small>{r.technique||'No ATT&CK inference claimed'}</small></article>)}</div><h3>Recorded runs</h3>{data.runs.map((r:Data)=><button className="run" key={r.id} onClick={()=>setReport(r)}>{r.created_at} · {r.all_passed?'All scenario expectations passed':'Validation failed'} · {r.events} events</button>)}</section>}



    {tab==='Integrity & audit'&&<section className="panel"><h2>Verify the evidence ledger</h2><p>Checks raw-byte hashes, normalized envelopes, provenance, evidence references, and the audit hash chain.</p><p className="muted">An administrator who rewrites the complete database can replace this chain. Export checkpoints to an independent trusted system to detect anchored history changes. Hashes do not prove source truth or legal admissibility.</p><button disabled={busy} onClick={()=>action(async()=>setReport(await request('/integrity')))}>Verify all records</button> <button disabled={busy} onClick={()=>action(async()=>setDetail({audit:await request('/audit')}))}>Inspect first 50 audit records</button></section>}



    {tab==='Rule regression'&&<section className="panel"><h2>Change a rule. Measure the consequences.</h2><p>Baseline: five failures within 60 seconds, grouped by source IP, user and asset. Candidate versions are immutable and never activate automatically.</p><label>Candidate version<input value={version} onChange={e=>setVersion(e.target.value)}/></label><label>Failure threshold<input type="number" min="2" max="100" value={threshold} onChange={e=>setThreshold(Number(e.target.value))}/></label><button disabled={busy} onClick={()=>action(async()=>setReport(await request('/rules/candidates',{version,threshold,window_seconds:60})))}>Save candidate & rerun fixtures</button><p className="muted">Requires administrator role. Results describe pattern detection on synthetic fixtures, not real-world malicious activity classification.</p></section>}



    {['Investigation context','Threat intelligence','Response workflow','Administration'].includes(tab)&&<Operations tab={tab} request={request} run={action} incident={incident} onRefresh={async()=>setData(await request('/overview'))}/>}



    </>}



    {report&&<Results report={report}/>}



    {detail&&<section className="panel detail"><div className="panel-title"><h2>Evidence inspector</h2><button onClick={()=>setDetail(null)}>Close</button></div><Inspector detail={detail}/></section>}



    {data&&['Datasets & EDA','Models & experiments'].includes(tab)&&<Research request={request} token={token} mode={tab} onEvidence={id=>action(async()=>setDetail(await request('/evidence/'+id)))}/>}
    <footer>SentinelX 1.0 · Observed / Inferred / Unknown · No autonomous response</footer></main>



  </div>



}



