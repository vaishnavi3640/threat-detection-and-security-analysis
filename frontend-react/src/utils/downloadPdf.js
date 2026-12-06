import api from '../api'

export async function downloadScanPdf(scanId, domain = 'website') {
  const response = await api.downloadReport(scanId)
  const blob = new Blob([response.data], { type: 'application/pdf' })

  let filename = `threatguard_report_${domain}_scan${scanId}.pdf`
  const disposition = response.headers?.['content-disposition'] || ''
  const match = disposition.match(/filename\*?=(?:UTF-8'')?["']?([^"';]+)["']?/i)
  if (match && match[1]) {
    filename = decodeURIComponent(match[1])
  }

  const url = window.URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.setAttribute('download', filename)
  document.body.appendChild(link)
  link.click()
  link.remove()
  window.URL.revokeObjectURL(url)
  return filename
}
