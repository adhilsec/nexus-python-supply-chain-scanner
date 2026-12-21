import React from 'react'

export function ScanComposer({ presets = [], onSelect }) {
  return <div className="preset-row" aria-label="Offline sample presets">{presets.map(p => <button type="button" key={p.id} onClick={() => onSelect?.(p)}>{p.label}</button>)}</div>
}
