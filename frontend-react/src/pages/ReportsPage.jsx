import { useEffect, useState } from 'react'
import { FileText, Download } from 'lucide-react'
import toast from 'react-hot-toast'
import api from '../api'
import { downloadScanPdf } from '../utils/downloadPdf'
import '../components/shared.css'

export default function ReportsPage() {
  const [scans, setScans] = useState([])
  const [loading, setLoading] = useState(true)
  const [generating, setGenerating] = useState({})

  useEffect(() => {
    api.listScans().then(r => setScans(r.data)).finally(() => setLoading(false))
  }, [])

  const handleDownload = async (scan) => {
    setGenerating(g => ({ ...g, [scan.scan_id]: true }))
    try {
      const filename = await downloadScanPdf(scan.scan_id, scan.domain)
      toast.success(`Downloaded ${filename}`)
    } catch {
      toast.error('PDF report generation failed')
    } finally {
      setGenerating(g => ({ ...g, [scan.scan_id]: false }))
    }
  }

  if (loading) return <div className="spinner" />

  return (
    <div>
      <div className="page-header">
        <h1 className="page-title"><FileText size={26} /> Reports</h1>
        <p className="page-subtitle">Download genuine PDF security &amp; privacy reports for your scans</p>
      </div>
      {scans.length === 0
        ? <div className="empty-state"><FileText size={40}/><h3>No scans available</h3><p>Run a scan first</p></div>
        : (
          <div className="card">
            <div className="table-wrap">
              <table>
                <thead><tr><th>Domain</th><th>Trust Score</th><th>Rating</th><th>Findings</th><th>Scan Date</th><th>Report</th></tr></thead>
                <tbody>
                  {scans.map(s => (
                    <tr key={s.scan_id}>
                      <td><span style={{ fontFamily:'JetBrains Mono', color:'var(--accent)' }}>{s.domain}</span></td>
                      <td><span style={{ color: s.trust_score >= 70 ? '#22c55e' : s.trust_score >= 40 ? '#eab308' : '#ef4444', fontWeight:600 }}>{s.trust_score}</span></td>
                      <td>{s.score_label}</td>
                      <td>{s.total_findings}</td>
                      <td style={{ fontSize:12, color:'var(--text-muted)' }}>{s.scan_date ? new Date(s.scan_date).toLocaleString() : '—'}</td>
                      <td>
                        <button className="btn btn-primary" style={{ padding:'6px 14px', fontSize:12 }}
                          disabled={generating[s.scan_id]} onClick={() => handleDownload(s)}>
                          <Download size={13} /> {generating[s.scan_id] ? 'Preparing PDF…' : 'Download PDF'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )
      }
      <div className="alert alert-info" style={{ marginTop:16 }}>
        Reports include your account details, executive summary, severity breakdown, before/after comparison (when rescanned), and all detected findings.
      </div>
    </div>
  )
}
