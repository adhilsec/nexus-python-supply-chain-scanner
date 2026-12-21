import React from 'react'
export function DependencyGraph({ packages = [], edges = [], provenance = 'Unknown', rootsTruncated = false }) {
  return <section className="v2-graph" aria-label="Dependency graph"><div className="graph-badges"><span>{provenance}</span>{rootsTruncated && <span>Roots Truncated</span>}</div><ul>{packages.map(p => <li key={p.key}><b>{p.name}</b><small>{p.version ? `@${p.version}` : 'version unresolved'}</small>{p.verification_status && <em>{p.verification_status.replaceAll('_',' ')}</em>}</li>)}</ul><small className="edge-count">{edges.length} declared edges</small></section>
}
