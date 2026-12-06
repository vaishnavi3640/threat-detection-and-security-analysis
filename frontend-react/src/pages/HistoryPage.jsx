import { useEffect, useState } from 'react'
import { History, ExternalLink, RefreshCw, TrendingUp, TrendingDown, Minus } from 'lucide-react'
import { Link } from 'react-router-dom'
import api from '../api'
import '../components/shared.css'

function TrendBadge({ trend, delta }) {
  if (trend === 'improved') {
    return (
      <span style={{ display:'inline-flex', alignItems:'center', gap:4, padding:'3px 10px', borderRadius:999, fontSize:12, fontWeight:600, background:'rgba(34,197,94,.14)', color:'#22c55e' }}>
        <TrendingUp size={13} /> +{delta} Improved
      </span>
    )
  }
  if (trend === 'degraded') {
    return (
      <span style={{ display:'inline-flex', alignItems:'center', gap:4, padding:'3px 10px', borderRadius:999, fontSize:12, fontWeight:600, background:'rgba(239,68,68,.14)', color:'#ef4444' }}>
        <TrendingDown size={13} /> {delta} Degraded
      </span>
    )
  }
  if (trend === 'unchanged') {
    return (
      <span style={{ display:'inline-flex', alignItems:'center', gap:4, padding:'3px 10px', borderRadius:999, fontSize:12, fontWeight:600, background:'rgba(148,163,184,.14)', color:'#94a3b8' }}>
        <Minus size={13} /> 0.0 Unchanged
      </span>
    )
  }
  return null
}

export default function HistoryPage() {
  const [history, setHistory] = useState([])
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    api.getHistory().then(r => setHistory(r.data)).finally(() => setLoading(false))
  }, [])

  if (loading) return <div className="spinner" />

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title"><History size={26} /> Scan History</h1>
        <p className="page-subtitle">Your scanned websites and before/after quality trends</p>
      </div>
      {history.length === 0
        ? (
          <div className="empty-state">
            <History size={40}/>
            <h3>No history yet</h3>
            <p>Scan a website from Scan Website to build your personal history.</p>
          </div>
        )
        : history.map(site => (
          <div key={site.website_id || site.url} className="card" style={{ marginBottom:16 }}>
            <div style={{ display:'flex', justifyContent:'space-between', alignItems:'center', marginBottom:16, gap:12, flexWrap:'wrap' }}>
              <div>
                <div style={{ display:'flex', alignItems:'center', gap:10, flexWrap:'wrap' }}>
                  <span style={{ fontFamily:'JetBrains Mono', color:'var(--accent)', fontWeight:600, fontSize:16 }}>{site.domain}</span>
                  <TrendBadge trend={site.quality_trend} delta={site.trust_delta} />
                </div>
                <div style={{ fontSize:12, color:'var(--text-muted)', marginTop:4 }}>
                  {site.url} · {site.scan_count} scan(s) · Last: {site.last_scan ? new Date(site.last_scan).toLocaleString() : '—'}
                </div>
              </div>
              <div style={{ display:'flex', alignItems:'center', gap:12 }}>
                {site.scan_count >= 2 && (
                  <Link
                    to={`/reassess?url=${encodeURIComponent(site.url)}`}
                    className="btn btn-outline"
                    style={{ padding:'6px 12px', fontSize:12 }}
                  >
                    <RefreshCw size={13} /> Compare Before &amp; After
                  </Link>
                )}
                <span style={{ fontWeight:700, fontSize:22, color: site.last_trust_score >= 70 ? '#22c55e' : site.last_trust_score >= 40 ? '#eab308' : '#ef4444' }}>
                  {site.last_trust_score}
                </span>
              </div>
            </div>
            <div className="table-wrap">
              <table>
                <thead><tr><th>Scan</th><th>Security</th><th>Privacy</th><th>Trust</th><th>Rating</th><th>Findings</th><th>Date</th><th></th></tr></thead>
                <tbody>
                  {site.scans.map((s) => (
                    <tr key={s.scan_id}>
                      <td style={{ color:'var(--text-muted)', fontSize:12 }}>#{s.scan_id}</td>
                      <td style={{ color:'#3b82f6', fontWeight:600 }}>{s.security_score}</td>
                      <td style={{ color:'#a855f7', fontWeight:600 }}>{s.privacy_score}</td>
                      <td style={{ color:'#22c55e', fontWeight:600 }}>{s.trust_score}</td>
                      <td>{s.score_label}</td>
                      <td>{s.total_findings}</td>
                      <td style={{ fontSize:12, color:'var(--text-muted)' }}>{s.scan_date ? new Date(s.scan_date).toLocaleString() : '—'}</td>
                      <td>
                        <Link to={`/scan/${s.scan_id}`} className="btn btn-outline" style={{ padding:'4px 10px', fontSize:11 }}>
                          <ExternalLink size={11} /> View
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ))
      }
    </div>
  )
}
