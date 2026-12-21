import React from 'react'
export function FindingsTable({ findings = [], onSelect }) { return <div className="v2-findings" role="table">{findings.map((f, i) => <button type="button" key={`${f.advisory_id}-${f.package?.key || i}`} onClick={() => onSelect?.(f)}><b>{f.package?.name}@{f.package?.version}</b><span>{f.advisory_id}</span><em>{f.priority || 'unknown'}</em></button>)}</div> }
