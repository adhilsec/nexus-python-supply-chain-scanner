import React from 'react'
export function EvidenceDrawer({ finding, onClose }) { if (!finding) return null; return <aside role="dialog"><button type="button" onClick={onClose}>Close</button><h3>{finding.advisory_id}</h3><p>{finding.summary}</p>{finding.is_malicious && <strong>Urgent removal and credential rotation required.</strong>}</aside> }
