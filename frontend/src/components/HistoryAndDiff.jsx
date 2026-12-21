import React from 'react'
export function HistoryAndDiff({ scans = [], diff = null, onCompare }) {
  return <section className="history-panel" aria-label="Scan history"><h3>Scan history</h3><div className="history-list">{scans.map(scan => <button type="button" key={scan.id} onClick={() => onCompare?.(scan.id)}>{scan.name || `Scan ${scan.id}`}</button>)}</div>{diff && <div className="diff-panel"><p>Score delta: <b>{diff.score_delta ?? 0}</b></p><p>New findings: <b>{(diff.new_findings || []).length}</b></p><p>Resolved findings: <b>{(diff.resolved_findings || []).length}</b></p><p>New dependencies: <b>{(diff.new_dependencies || []).length}</b></p></div>}</section>
}
