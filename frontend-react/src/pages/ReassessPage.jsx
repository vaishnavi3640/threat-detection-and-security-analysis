import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { RefreshCw, ArrowRight, TrendingUp, TrendingDown, Minus, CheckCircle, AlertCircle, AlertTriangle } from 'lucide-react'
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Legend } from 'recharts'
import toast from 'react-hot-toast'
import api from '../api'
import '../components/shared.css'

export default function ReassessPage() {
  const [searchParams] = useSearchParams()
  const [websites, setWebsites] = useState([])
  const [url, setUrl] = useState('')
  const [scans, setScans] = useState([])
  const [scan1, setScan1] = useState('')
  const [scan2, setScan2] = useState('')
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)

  const runCompare = async (id1, id2) => {
    if (!id1 || !id2) return
    setLoading(true)
    try {
      const r = await api.compareScans(Number(id1), Number(id2))
      setResult(r.data)
    } catch (e) {
      toast.error(e?.response?.data?.error || 'Comparison failed')
    } finally {
      setLoading(false)
    }
  }

  const loadScansForUrl = async (targetUrl, autoCompare = true) => {
    const clean = (targetUrl || '').trim()
    if (!clean) { toast.error('Enter a URL'); return }
    setUrl(clean)
    setLoading(true)
    setResult(null)
    try {
      const r = await api.getReassessScans(clean)
      const s = r.data.scans || []
      if (s.length < 2) {
        toast('Need at least 2 scans of this website to compare before & after', { icon: 'ℹ️' })
        setScans(s)
        setScan1('')
        setScan2('')
        return
      }
      // Scans come back newest first: s[1] is Before (previous), s[0] is After (latest)
      setScans(s)
      const beforeId = String(s[1].scan_id)
      const afterId = String(s[0].scan_id)
      setScan1(beforeId)
      setScan2(afterId)
      if (autoCompare) {
        const compRes = await api.compareScans(Number(beforeId), Number(afterId))
        setResult(compRes.data)
      }
    } catch {
      toast.error('Failed to fetch scans')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    api.getReassessWebsites()
      .then((r) => setWebsites(r.data || []))
      .catch(() => {})

    const initialUrl = searchParams.get('url')
    if (initialUrl) {
      loadScansForUrl(initialUrl, true)
    }
  }, [searchParams])

  const comparableSites = websites.filter(w => w.scan_count >= 2)

  const scoreChartData = result ? [
    { metric: 'Security', Before: result.old_scan?.security_score ?? 0, After: result.new_scan?.security_score ?? 0 },
    { metric: 'Privacy',  Before: result.old_scan?.privacy_score ?? 0,  After: result.new_scan?.privacy_score ?? 0 },
    { metric: 'Trust',    Before: result.old_scan?.trust_score ?? 0,    After: result.new_scan?.trust_score ?? 0 },
  ] : []

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title"><RefreshCw size={26} /> Before &amp; After Reassessment</h1>
        <p className="page-subtitle">Compare quality between scans of the same website over time</p>
      </div>

      <div className="card" style={{ marginBottom:20 }}>
        <h3 className="card-title">Step 1 — Select or Enter a Website URL</h3>

        {comparableSites.length > 0 && (
          <div style={{ display:'flex', gap:8, flexWrap:'wrap', marginBottom:14 }}>
            <span style={{ fontSize:12, color:'var(--text-muted)', alignSelf:'center' }}>Your rescanned sites:</span>
            {comparableSites.map(w => (
              <button
                key={w.website_id}
                type="button"
                className="btn btn-outline"
                style={{ padding:'5px 12px', fontSize:12, borderColor: url === w.url ? 'var(--accent)' : undefined, color: url === w.url ? 'var(--accent)' : undefined }}
                onClick={() => loadScansForUrl(w.url, true)}
                disabled={loading}
              >
                {w.domain} ({w.scan_count} scans)
              </button>
            ))}
          </div>
        )}

        <div style={{ display:'flex', gap:10 }}>
          <input
            className="input-field"
            style={{ flex:1 }}
            placeholder="https://example.com"
            value={url}
            onChange={e => setUrl(e.target.value)}
          />
          <button className="btn btn-primary" onClick={() => loadScansForUrl(url, true)} disabled={loading}>
            Load Scans
          </button>
        </div>
      </div>

      {scans.length >= 2 && (
        <div className="card" style={{ marginBottom:20 }}>
          <h3 className="card-title">Step 2 — Select Before &amp; After Scans</h3>
          <div style={{ display:'flex', gap:16, alignItems:'center', flexWrap:'wrap' }}>
            <div style={{ flex:1, minWidth:220 }}>
              <div style={{ fontSize:11, color:'var(--text-muted)', marginBottom:4, textTransform:'uppercase' }}>Before Scan</div>
              <select
                style={{ width:'100%', background:'var(--bg-hover)', border:'1px solid var(--border)', color:'var(--text-prim)', padding:'10px 14px', borderRadius:8, fontSize:13 }}
                value={scan1}
                onChange={e => setScan1(e.target.value)}
              >
                {scans.map(s => (
                  <option key={s.scan_id} value={s.scan_id}>
                    Scan #{s.scan_id} · Trust {s.trust_score} · {s.scan_date ? new Date(s.scan_date).toLocaleString() : ''}
                  </option>
                ))}
              </select>
            </div>
            <ArrowRight size={20} style={{ color:'var(--text-muted)', marginTop:18 }} />
            <div style={{ flex:1, minWidth:220 }}>
              <div style={{ fontSize:11, color:'var(--text-muted)', marginBottom:4, textTransform:'uppercase' }}>After Scan</div>
              <select
                style={{ width:'100%', background:'var(--bg-hover)', border:'1px solid var(--border)', color:'var(--text-prim)', padding:'10px 14px', borderRadius:8, fontSize:13 }}
                value={scan2}
                onChange={e => setScan2(e.target.value)}
              >
                {scans.map(s => (
                  <option key={s.scan_id} value={s.scan_id}>
                    Scan #{s.scan_id} · Trust {s.trust_score} · {s.scan_date ? new Date(s.scan_date).toLocaleString() : ''}
                  </option>
                ))}
              </select>
            </div>
            <button
              className="btn btn-primary"
              style={{ marginTop:18 }}
              onClick={() => runCompare(scan1, scan2)}
              disabled={loading}
            >
              Compare Quality
            </button>
          </div>
        </div>
      )}

      {result && !result.error && (
        <div>
          {/* Overall Quality Verdict Banner */}
          <div
            className={`alert ${result.quality_status === 'improved' ? 'alert-success' : result.quality_status === 'degraded' ? 'alert-error' : 'alert-info'}`}
            style={{ marginBottom: 20, alignItems:'center' }}
          >
            {result.quality_status === 'improved' && <TrendingUp size={20} />}
            {result.quality_status === 'degraded' && <TrendingDown size={20} />}
            {result.quality_status === 'unchanged' && <Minus size={20} />}
            <div>
              <div style={{ fontWeight:700, textTransform:'capitalize' }}>
                Quality {result.quality_status}: {result.old_scan?.rating} → {result.new_scan?.rating}
              </div>
              <div style={{ fontSize:13 }}>{result.quality_summary}</div>
            </div>
          </div>

          {/* Score Deltas */}
          <div className="grid-3" style={{ marginBottom:20 }}>
            {[
              { label:'Security Δ', before: result.old_scan?.security_score, after: result.new_scan?.security_score, delta: result.security_delta },
              { label:'Privacy Δ',  before: result.old_scan?.privacy_score,  after: result.new_scan?.privacy_score,  delta: result.privacy_delta },
              { label:'Trust Δ',    before: result.old_scan?.trust_score,    after: result.new_scan?.trust_score,    delta: result.trust_delta },
            ].map(d => (
              <div key={d.label} className="card card-sm" style={{ textAlign:'center' }}>
                <div className="card-title">{d.label}</div>
                <div style={{ fontSize:32, fontWeight:800, color: d.delta > 0 ? '#22c55e' : d.delta < 0 ? '#ef4444' : '#94a3b8' }}>
                  {d.delta > 0 ? '+' : ''}{d.delta}
                </div>
                <div style={{ fontSize:12, color:'var(--text-muted)', marginTop:4 }}>
                  Before: {d.before} → After: {d.after}
                </div>
              </div>
            ))}
          </div>

          {/* Before vs After Chart & Severity Table */}
          <div className="grid-2" style={{ marginBottom:20 }}>
            <div className="card">
              <h3 className="card-title">Before vs After Score Chart</h3>
              <ResponsiveContainer width="100%" height={220}>
                <BarChart data={scoreChartData}>
                  <XAxis dataKey="metric" tick={{ fill:'#94a3b8', fontSize:12 }} />
                  <YAxis domain={[0, 100]} tick={{ fill:'#94a3b8', fontSize:12 }} />
                  <Tooltip contentStyle={{ background:'#0d1f38', border:'1px solid #1e3a5f', color:'#e2e8f0' }} />
                  <Legend />
                  <Bar dataKey="Before" fill="#64748b" radius={[4,4,0,0]} />
                  <Bar dataKey="After" fill="#3b82f6" radius={[4,4,0,0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>

            <div className="card">
              <h3 className="card-title">Severity Breakdown (Before vs After)</h3>
              <div className="table-wrap">
                <table>
                  <thead><tr><th>Severity</th><th>Before (#{result.old_scan?.id})</th><th>After (#{result.new_scan?.id})</th><th>Change</th></tr></thead>
                  <tbody>
                    {['Critical', 'High', 'Medium', 'Low', 'Informational'].map(sev => {
                      const beforeCnt = result.old_severity_counts?.[sev] ?? 0
                      const afterCnt = result.new_severity_counts?.[sev] ?? 0
                      const diff = afterCnt - beforeCnt
                      return (
                        <tr key={sev}>
                          <td><span className={`sev-badge sev-${sev}`}>{sev}</span></td>
                          <td>{beforeCnt}</td>
                          <td>{afterCnt}</td>
                          <td style={{ fontWeight:600, color: sev === 'Informational' ? 'var(--text-muted)' : diff < 0 ? '#22c55e' : diff > 0 ? '#ef4444' : 'var(--text-muted)' }}>
                            {diff > 0 ? `+${diff}` : diff}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>

          {/* Changed findings (severity or evidence changed) */}
          {(result.changed || []).length > 0 && (
            <div className="card" style={{ marginBottom:20 }}>
              <h3 className="card-title">Modified Findings ({result.changed.length})</h3>
              {result.changed.map((c, idx) => (
                <div key={idx} style={{ padding:'10px 0', borderBottom:'1px solid var(--border-dim)', fontSize:13 }}>
                  <div style={{ display:'flex', justifyContent:'space-between', alignItems:'center', gap:8 }}>
                    <b style={{ color:'var(--text-prim)' }}>{c.finding_name}</b>
                    <span>
                      <span className={`sev-badge sev-${c.before_severity}`}>{c.before_severity}</span>
                      {' → '}
                      <span className={`sev-badge sev-${c.after_severity}`}>{c.after_severity}</span>
                    </span>
                  </div>
                  <div style={{ fontSize:12, color:'var(--text-muted)', marginTop:4 }}>
                    Before: {c.before_evidence || '—'}<br />
                    After: {c.after_evidence || '—'}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Resolved / New / Remaining Findings */}
          <div className="grid-3">
            {[
              { label:'Resolved', icon: <CheckCircle size={15} style={{ color:'#22c55e' }} />, items: result.resolved || [] },
              { label:'New Findings', icon: <AlertCircle size={15} style={{ color:'#ef4444' }} />, items: result.new_findings || [] },
              { label:'Remaining', icon: <AlertTriangle size={15} style={{ color:'#f97316' }} />, items: result.remaining || [] },
            ].map(col => (
              <div key={col.label} className="card">
                <h3 className="card-title" style={{ display:'flex', alignItems:'center', gap:6 }}>{col.icon} {col.label} ({col.items.length})</h3>
                {col.items.length === 0
                  ? <p style={{ color:'var(--text-muted)', fontSize:13 }}>None</p>
                  : col.items.map((f,i) => (
                    <div key={i} style={{ display:'flex', justifyContent:'space-between', alignItems:'center', gap:8, padding:'8px 0', borderBottom:'1px solid var(--border-dim)', fontSize:13 }}>
                      <span style={{ color:'var(--text-sec)' }}>{f.finding_name}</span>
                      {f.severity && <span className={`sev-badge sev-${f.severity}`}>{f.severity}</span>}
                    </div>
                  ))
                }
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
