import React, { useEffect, useMemo, useState } from 'react'
import { createRoot } from 'react-dom/client'
import { ShieldCheck, Network, Search, Upload, ExternalLink, CircleAlert, PackageCheck, Activity, FileDown, RefreshCw } from 'lucide-react'
import './style.css'
import './components-v2.css'
import { ScanComposer } from './components/ScanComposer'
import { KpiStrip } from './components/KpiStrip'
import { FindingsTable } from './components/FindingsTable'
import { EvidenceDrawer } from './components/EvidenceDrawer'
import { DependencyGraph } from './components/DependencyGraph'
import { HistoryAndDiff } from './components/HistoryAndDiff'
import { ExportMenu } from './components/ExportMenu'

const API = 'http://127.0.0.1:8000/api'
const demo = { id: 0, name: 'NEXUS demo project', packages: [{key:'requests@2.31.0',name:'requests',version:'2.31.0'},{key:'urllib3@2.0.7',name:'urllib3',version:'2.0.7'},{key:'certifi@2024.2.2',name:'certifi',version:'2024.2.2'}], edges: [{source:'requests@2.31.0',target:'urllib3@2.0.7'},{source:'requests@2.31.0',target:'certifi@2024.2.2'}], findings: [] }

function safeAdvisoryLink(value) {
  if (typeof value !== 'string' || value.length > 2048 ||
      !value.startsWith('https://') || /[\s\p{Cc}\p{Cf}\\]/u.test(value)) return false
  if (value.slice(8).split(/[/?#]/, 1)[0].includes('@')) return false
  try {
    const url = new URL(value)
    return url.protocol === 'https:' && Boolean(url.hostname) && !url.username && !url.password && !url.port
  } catch {
    return false
  }
}

function App() {
  const [project, setProject] = useState(null), [projects, setProjects] = useState([]), [file, setFile] = useState(null), [name, setName] = useState('my-python-project'), [busy, setBusy] = useState(false), [message, setMessage] = useState(''), [query, setQuery] = useState(''), [selected, setSelected] = useState(null)
  const current = project || (projects.length ? null : demo)
  const shown = project || (projects.length ? null : demo)
  const findings = useMemo(() => (shown?.findings || [])
    .filter(f => `${f.package.name} ${f.advisory_id} ${f.summary}`.toLowerCase().includes(query.toLowerCase()))
    .map(f => ({ ...f, references: (f.references || []).filter(safeAdvisoryLink) })), [shown, query])
  const load = async id => { try { const data = await fetch(`${API}/projects/${id}`).then(r => r.json()); setProject(data); setSelected(null) } catch { setMessage('Could not reach the local NEXUS API.') } }
  useEffect(() => { fetch(`${API}/projects`).then(r => r.ok ? r.json() : []).then(rows => { setProjects(rows); if (rows.length) load(rows[0].id) }).catch(() => {}) }, [])
  const scan = async e => { e.preventDefault(); if (!file) return; setBusy(true); setMessage(''); const form = new FormData(); form.append('name', name); form.append('file', file); try { const response = await fetch(`${API}/scans`, {method:'POST',body:form}); const body = await response.json(); if (!response.ok) throw new Error(body.detail || 'Scan failed'); setProject(body.project); setProjects(await fetch(`${API}/projects`).then(r => r.json())); setMessage(body.warnings?.join(' · ') || 'Scan completed. Public advisory feeds were queried.'); } catch (err) { setMessage(err.message) } finally { setBusy(false) } }
  const exportAs = ext => shown?.id && window.open(`${API}/projects/${shown.id}/report.${ext}`, '_blank', 'noopener,noreferrer')
  const priority = value => `badge ${value || 'unknown'}`
  return <div className="shell">
    <aside className="rail"><div className="mark"><ShieldCheck size={21}/></div><span className="rail-line"/><div className="rail-dot active"><Activity size={18}/></div><div className="rail-dot"><Network size={18}/></div></aside>
    <main className="main">
      <header className="top"><div><div className="eyebrow">DEFENSIVE SOFTWARE SUPPLY CHAIN</div><div className="brand">NEXUS<span className="version">LOCAL · v0.1</span></div></div><div className="status"><span/>LOCAL ANALYSIS</div></header>
      <section className="intro"><div><div className="kicker"><span className="pulse"/> SECURITY POSTURE</div><h1>Know what ships<br/><em>inside your software.</em></h1><p>Inventory Python dependencies, correlate public vulnerability intelligence, and turn risk into clear next steps.</p></div><div className="orbit"><div className="orbit-ring r1"/><div className="orbit-ring r2"/><div className="orbit-core"><ShieldCheck size={38}/></div><span className="orb o1"/><span className="orb o2"/><span className="orb o3"/></div></section>
      <section className="upload-card"><div className="card-title"><div className="icon-box"><Upload size={18}/></div><div><h2>Run a dependency review</h2><p>Python manifests and CycloneDX SBOMs · up to 5 MiB</p></div></div><form onSubmit={scan} className="scan-form"><input value={name} onChange={e=>setName(e.target.value)} aria-label="Project name"/><label className="file-label"><input type="file" accept=".txt,.in,.toml,.json,.xml" onChange={e=>setFile(e.target.files?.[0])}/><span>{file ? file.name : 'Choose manifest or SBOM'}</span></label><button disabled={!file || busy}>{busy ? <><RefreshCw className="spin" size={15}/> ANALYZING</> : 'ANALYZE PROJECT'}</button></form>{message && <div className="message"><CircleAlert size={15}/>{message}</div>}<div className="source-note">Uses OSV.dev, FIRST EPSS and CISA KEV when network access is available.</div></section>
      <div className="section-head"><div><div className="kicker">OVERVIEW</div><h2>{shown?.name || 'Select a project'}</h2></div><div className="actions"><button className="ghost" onClick={()=>shown?.id && load(shown.id)}><RefreshCw size={15}/> Refresh</button><button className="ghost" onClick={()=>exportAs('json')}><FileDown size={15}/> JSON</button><button className="ghost" onClick={()=>exportAs('html')}><ExternalLink size={15}/> HTML report</button></div></div>
      {shown?.id > 0 && <div className="message" role="status">
        <CircleAlert size={15}/>
        <div>
          <div>Intelligence: {(shown.outcome || 'unknown').replaceAll('_', ' ')}</div>
          {typeof shown.confidence === 'number' && <div>Evidence confidence: {Math.round(shown.confidence * 100)}%</div>}
          {shown.data_gaps?.map((gap, index) => <div key={index}>{gap.source}: {gap.state.replaceAll('_', ' ')}</div>)}
        </div>
      </div>}
      {shown && <><div className="metrics"><div className="metric"><div className="metric-top"><span>COMPONENTS</span><PackageCheck size={16}/></div><strong>{shown.packages?.length || 0}</strong><small>Python packages</small></div><div className="metric"><div className="metric-top"><span>ADVISORIES</span><CircleAlert size={16}/></div><strong>{shown.findings?.length || 0}</strong><small>Matched by OSV</small></div><div className="metric"><div className="metric-top"><span>CRITICAL / HIGH</span><Activity size={16}/></div><strong>{(shown.findings || []).filter(f=>['critical','high'].includes(f.priority)).length}</strong><small>{(shown.findings || []).filter(f=>f.priority==='unknown').length ? `${(shown.findings || []).filter(f=>f.priority==='unknown').length} unknown · review these` : 'Prioritize review'}</small></div><div className="metric"><div className="metric-top"><span>DEPENDENCIES</span><Network size={16}/></div><strong>{shown.edges?.length || 0}</strong><small>Declared SBOM links</small></div></div>
      <KpiStrip project={shown}/><DependencyGraph packages={shown.packages || []} edges={shown.edges || []}/><FindingsTable findings={findings} onSelect={f=>setSelected(findings.indexOf(f))}/><EvidenceDrawer finding={selected !== null ? findings[selected] : null} onClose={()=>setSelected(null)}/><HistoryAndDiff scans={projects} /><ExportMenu projectId={shown.id}/>
      <div className="content-grid"><section className="panel findings"><div className="panel-head"><div><div className="kicker">RISK QUEUE</div><h3>Findings</h3></div><label className="search"><Search size={15}/><input placeholder="Search findings" value={query} onChange={e=>setQuery(e.target.value)}/></label></div>{findings.length ? <div className="finding-list">{findings.map((f,i)=><button className={`finding ${selected===i?'chosen':''}`} onClick={()=>setSelected(i)} key={`${f.advisory_id}-${f.package.key}`}><div className="finding-main"><span className={priority(f.priority)}>{f.priority}</span><b>{f.package.name}<small>@{f.package.version}</small></b><span className="advisory">{f.advisory_id}</span></div><div className="finding-right"><strong>{f.priority==='unknown'?'—':f.score}</strong><small>{f.priority==='unknown'?' unscored':'/ 100'}</small></div></button>)}</div> : <div className="empty"><ShieldCheck size={23}/><b>No findings in this project</b><span>Analysis results will appear here. Missing feed data is reported as unknown.</span></div>}{selected !== null && findings[selected] && <div className="detail"><b>{findings[selected].summary}</b><p>{(findings[selected].reasons || []).join(' · ')}</p><p>{findings[selected].fixed_versions?.length ? `Suggested fixed versions: ${findings[selected].fixed_versions.join(', ')}` : 'Confirm a patched version with the package maintainer.'}</p>{findings[selected].references?.map(url=><a key={url} href={url} target="_blank" rel="noreferrer">Advisory reference <ExternalLink size={12}/></a>)}</div>}</section>
      <section className="panel graph-panel"><div className="panel-head"><div><div className="kicker">DEPENDENCY MAP</div><h3>Package graph</h3></div><Network size={17}/></div><Graph packages={shown.packages || []} edges={shown.edges || []}/><div className="legend"><span/><i>Python component</i><span className="edge-key"/> <i>Declared dependency</i></div><div className="graph-note">Graph relationships appear when supplied by the CycloneDX SBOM.</div></section></div>
      <section className="panel model"><div><div className="kicker">EXPLAINABLE PRIORITIZATION</div><h3>Evidence before assumptions</h3><p>Score weights available signals: CVSS severity 45%, EPSS probability 25%, and CISA KEV inclusion 30%. Missing signals are omitted and remaining weights are normalized. Dependency reach adds up to 15%. The score is a triage aid, not exploitability proof.</p></div><div className="weights"><span><i className="w1"/>CVSS <b>45%</b></span><span><i className="w2"/>EPSS <b>25%</b></span><span><i className="w3"/>KEV <b>30%</b></span></div></section></>}
      <footer><span>NEXUS · LOCAL-FIRST SECURITY</span><span>Python ecosystem only · No credentials required</span></footer>
    </main>
  </div>
}

function Graph({packages,edges}) { const w=340,h=210; const nodes=packages.slice(0,8).map((pkg,i)=>({...pkg,x:40+(i%3)*125,y:34+Math.floor(i/3)*67})); const positions=Object.fromEntries(nodes.map(n=>[n.key,n])); return <svg className="graph" viewBox={`0 0 ${w} ${h}`} role="img" aria-label="Dependency graph"><defs><linearGradient id="line" gradientUnits="userSpaceOnUse" x1="0" y1="0" x2={w} y2={h}><stop stopColor="#39dfb1"/><stop offset="1" stopColor="#4c94ff"/></linearGradient></defs>{edges.map((e,i)=>positions[e.source]&&positions[e.target]?<line key={i} x1={positions[e.source].x} y1={positions[e.source].y} x2={positions[e.target].x} y2={positions[e.target].y} stroke="url(#line)" strokeWidth="1.8"/>:null)}{nodes.map(n=><g key={n.key}><circle cx={n.x} cy={n.y} r="6" fill="#50e0b6"/><text x={n.x+12} y={n.y+4}>{n.name.length>13?n.name.slice(0,12)+'…':n.name}</text><text className="node-version" x={n.x+12} y={n.y+18}>{n.version}</text></g>)}</svg> }

createRoot(document.getElementById('root')).render(<App/>);
