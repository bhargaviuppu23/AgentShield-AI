import { useCallback, useEffect, useState } from 'react';
import { FileText, Plus, Download, FileSpreadsheet, Eye } from 'lucide-react';
import { reportsApi, extractErrorMessage } from '../services/api';
import { useToast } from '../context/ToastContext';
import Modal from '../components/Modal';
import LoadingState from '../components/LoadingState';
import { downloadReportPdf } from '../utils/pdfExport';
import { formatDateTime } from '../utils/format';

const ReportsPage = () => {
  const toast = useToast();
  const [reports, setReports] = useState([]);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [title, setTitle] = useState('');
  const [dateRangeLabel, setDateRangeLabel] = useState('All Recorded History');
  const [selectedReport, setSelectedReport] = useState(null);

  const loadReports = useCallback(async () => {
    try {
      const res = await reportsApi.list();
      setReports(res.data || []);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => { loadReports(); }, [loadReports]);

  const handleGenerate = async (e) => {
    e.preventDefault();
    setGenerating(true);
    try {
      const res = await reportsApi.generate({
        title: title.trim() || undefined,
        dateRangeLabel: dateRangeLabel.trim() || 'All Recorded History',
      });
      toast.success('Assessment report generated from real MongoDB records.');
      setTitle('');
      setSelectedReport(res.data);
      await loadReports();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setGenerating(false);
    }
  };

  const handleDownloadCsv = async (report) => {
    try {
      const res = await reportsApi.exportCsv(report.id);
      const url = window.URL.createObjectURL(new Blob([res.data], { type: 'text/csv' }));
      const link = document.createElement('a');
      link.href = url;
      link.setAttribute('download', `agentshield-report-${report.id}.csv`);
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
      toast.success('CSV report downloaded.');
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleDownloadPdf = (report) => {
    try {
      downloadReportPdf(report);
      toast.success('PDF report generated and downloaded.');
    } catch {
      toast.error('Failed to generate PDF export.');
    }
  };

  return (
    <div>
      {/* Generator Panel */}
      <div className="panel" style={{ marginBottom: 20 }}>
        <div className="panel-header">
          <div>
            <div className="panel-title"><FileText size={17} color="var(--accent-cyan)" /> Generate Security Assessment Report</div>
            <div className="panel-subtitle">Aggregates actual database interaction records, threat summaries, agent performance, and recommendations</div>
          </div>
        </div>

        <form onSubmit={handleGenerate} style={{ display: 'grid', gridTemplateColumns: '1.5fr 1fr auto', gap: 12, alignItems: 'end' }}>
          <div>
            <label className="form-label">Report Title</label>
            <input
              className="input"
              placeholder="e.g. Q4 Autonomous Agent Security Review"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </div>
          <div>
            <label className="form-label">Date Range Label</label>
            <input
              className="input"
              value={dateRangeLabel}
              onChange={(e) => setDateRangeLabel(e.target.value)}
            />
          </div>
          <button className="btn btn-primary" type="submit" disabled={generating} style={{ height: 42 }}>
            <Plus size={16} /> {generating ? 'Generating...' : 'Generate Report'}
          </button>
        </form>
      </div>

      {/* Reports History */}
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">Generated Reports ({reports.length})</div>
        </div>

        {loading ? (
          <LoadingState message="Loading assessment reports..." />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Report Title</th>
                  <th>Date Range</th>
                  <th>Total</th>
                  <th>Blocked</th>
                  <th>Prompt Injections</th>
                  <th>Generated</th>
                  <th>Exports</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((r) => (
                  <tr key={r.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{r.title}</div>
                      <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                        ID: {r.id?.slice(-8)} {r.includesDemonstrationData && <span className="badge badge-cyan" style={{ fontSize: 9, marginLeft: 4 }}>INCLUDES DEMO</span>}
                      </div>
                    </td>
                    <td style={{ fontSize: 12.5 }}>{r.dateRange}</td>
                    <td className="mono">{r.statistics?.totalInteractions ?? 0}</td>
                    <td className="mono" style={{ color: 'var(--danger-text)', fontWeight: 600 }}>{r.statistics?.blockedInteractions ?? 0}</td>
                    <td className="mono" style={{ color: 'var(--secondary)', fontWeight: 600 }}>{r.statistics?.promptInjectionAttempts ?? 0}</td>
                    <td style={{ fontSize: 11.5, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{formatDateTime(r.generatedAt)}</td>
                    <td>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button className="btn btn-secondary btn-sm" onClick={() => setSelectedReport(r)}><Eye size={13} /> View</button>
                        <button className="btn btn-primary btn-sm" onClick={() => handleDownloadPdf(r)}><Download size={13} /> PDF</button>
                        <button className="btn btn-success btn-sm" onClick={() => handleDownloadCsv(r)}><FileSpreadsheet size={13} /> CSV</button>
                      </div>
                    </td>
                  </tr>
                ))}
                {reports.length === 0 && (
                  <tr>
                    <td colSpan={7} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 30 }}>
                      No reports generated yet. Use the form above to generate your first assessment report.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Report Detail Modal */}
      {selectedReport && (
        <Modal title={selectedReport.title} onClose={() => setSelectedReport(null)} width={780}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 8 }}>
              <div style={{ fontSize: 12, color: 'var(--text-secondary)' }}>
                Range: <strong>{selectedReport.dateRange}</strong> · Generated by <strong>{selectedReport.generatedBy}</strong> · {formatDateTime(selectedReport.generatedAt)}
              </div>
              <div style={{ display: 'flex', gap: 8 }}>
                <button className="btn btn-primary btn-sm" onClick={() => handleDownloadPdf(selectedReport)}><Download size={13} /> PDF</button>
                <button className="btn btn-success btn-sm" onClick={() => handleDownloadCsv(selectedReport)}><FileSpreadsheet size={13} /> CSV</button>
              </div>
            </div>

            {selectedReport.includesDemonstrationData && (
              <div className="banner banner-warning" style={{ marginBottom: 0 }}>
                <span>This report includes clearly labelled demonstration dataset records.</span>
              </div>
            )}

            <div className="grid-3" style={{ marginBottom: 0 }}>
              {[
                ['Total Interactions', selectedReport.statistics?.totalInteractions ?? 0],
                ['Safe Interactions', selectedReport.statistics?.safeInteractions ?? 0],
                ['Blocked Interactions', selectedReport.statistics?.blockedInteractions ?? 0],
                ['Permission Violations', selectedReport.statistics?.permissionViolations ?? 0],
                ['Prompt Injections', selectedReport.statistics?.promptInjectionAttempts ?? 0],
                ['Avg Risk Score', `${selectedReport.statistics?.averageRiskScore ?? 0}/100`],
              ].map(([k, v]) => (
                <div key={k} style={{ padding: 12, borderRadius: 9, background: 'var(--bg-input)', border: '1px solid var(--border-muted)' }}>
                  <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>{k}</div>
                  <div style={{ fontSize: 20, fontWeight: 800, marginTop: 4 }}>{v}</div>
                </div>
              ))}
            </div>

            <div>
              <div className="form-label">Agent-wise Security Performance</div>
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Agent</th>
                      <th>Type</th>
                      <th>Interactions</th>
                      <th>Blocked</th>
                      <th>Avg Risk</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(selectedReport.agentPerformance || []).map((a) => (
                      <tr key={a.agentName}>
                        <td style={{ fontWeight: 600 }}>{a.agentName}</td>
                        <td>{a.type}</td>
                        <td className="mono">{a.totalInteractions}</td>
                        <td className="mono">{a.blockedCount}</td>
                        <td className="mono">{a.avgRiskScore}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div>
              <div className="form-label">Recommendations</div>
              <ul style={{ paddingLeft: 20, display: 'flex', flexDirection: 'column', gap: 6, fontSize: 13, color: 'var(--text-secondary)' }}>
                {(selectedReport.recommendations || []).map((rec, i) => <li key={i}>{rec}</li>)}
              </ul>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

export default ReportsPage;
