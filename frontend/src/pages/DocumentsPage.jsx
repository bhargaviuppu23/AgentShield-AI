import { useCallback, useEffect, useState } from 'react';
import { FileSearch, Upload, Eye, Trash2, ShieldAlert, ShieldCheck, Search } from 'lucide-react';
import { documentsApi, permissionsApi, extractErrorMessage } from '../services/api';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import Modal from '../components/Modal';
import LoadingState from '../components/LoadingState';
import { badgeClass, formatDateTime, riskColor, truncate } from '../utils/format';

const DocumentsPage = () => {
  const { isAdmin } = useAuth();
  const toast = useToast();
  const [docs, setDocs] = useState([]);
  const [catalog, setCatalog] = useState([]);
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [unsafeOnly, setUnsafeOnly] = useState(false);

  const [file, setFile] = useState(null);
  const [title, setTitle] = useState('');
  const [category, setCategory] = useState('GENERAL');
  const [requiredPerm, setRequiredPerm] = useState('READ_EMPLOYEE_DATA');
  const [uploading, setUploading] = useState(false);

  const [selectedDoc, setSelectedDoc] = useState(null);

  const load = useCallback(async () => {
    try {
      const [dRes, pRes] = await Promise.all([
        documentsApi.list({ query: query || undefined, unsafeOnly: unsafeOnly || undefined }),
        permissionsApi.catalog(),
      ]);
      setDocs(dRes.data || []);
      setCatalog(pRes.data || []);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [query, unsafeOnly, toast]);

  useEffect(() => {
    const t = setTimeout(load, 200);
    return () => clearTimeout(t);
  }, [load]);

  const handleUpload = async (e) => {
    e.preventDefault();
    if (!file) {
      toast.warning('Please select a supported text document (.txt, .md, .csv, .json, .log).');
      return;
    }
    const fd = new FormData();
    fd.append('file', file);
    if (title.trim()) fd.append('title', title.trim());
    fd.append('category', category);
    fd.append('requiredPermission', requiredPerm);

    setUploading(true);
    try {
      const res = await documentsApi.upload(fd);
      if (res.data.flaggedUnsafe) {
        toast.warning(`Uploaded & FLAGGED UNSAFE: ${res.data.scanFindings?.length || 0} embedded threat pattern(s) isolated.`);
      } else {
        toast.success('Document uploaded and scanned SAFE.');
      }
      setFile(null);
      setTitle('');
      e.target.reset();
      await load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    } finally {
      setUploading(false);
    }
  };

  const handleView = async (doc) => {
    try {
      const res = await documentsApi.get(doc.id);
      setSelectedDoc(res.data);
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  const handleDelete = async (doc) => {
    if (!window.confirm(`Delete document "${doc.title}"?`)) return;
    try {
      await documentsApi.remove(doc.id);
      toast.success('Document deleted.');
      await load();
    } catch (err) {
      toast.error(extractErrorMessage(err));
    }
  };

  return (
    <div>
      {/* Upload & Automatic Injection Scanner */}
      <div className="panel" style={{ marginBottom: 18 }}>
        <div className="panel-header">
          <div>
            <div className="panel-title"><Upload size={17} color="var(--accent-cyan)" /> Secure Document Upload & Indirect Injection Scan</div>
            <div className="panel-subtitle">Supports UTF-8 text files (.txt, .md, .csv, .json, .log, .xml, .html) up to 5 MB. Content is never executed.</div>
          </div>
        </div>

        <form onSubmit={handleUpload} style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr 0.8fr 1fr auto', gap: 10, alignItems: 'end' }}>
          <div>
            <label className="form-label">Document File</label>
            <input type="file" className="input" style={{ padding: 7 }} accept=".txt,.md,.csv,.json,.log,.xml,.html" onChange={(e) => setFile(e.target.files?.[0] || null)} />
          </div>
          <div>
            <label className="form-label">Title (Optional)</label>
            <input className="input" placeholder="e.g. Vendor Proposal Q4" value={title} onChange={(e) => setTitle(e.target.value)} />
          </div>
          <div>
            <label className="form-label">Category</label>
            <select className="select" value={category} onChange={(e) => setCategory(e.target.value)}>
              <option value="GENERAL">GENERAL</option>
              <option value="HR">HR</option>
              <option value="FINANCE">FINANCE</option>
              <option value="POLICY">POLICY</option>
            </select>
          </div>
          <div>
            <label className="form-label">Required Permission</label>
            <select className="select mono" style={{ fontSize: 11 }} value={requiredPerm} onChange={(e) => setRequiredPerm(e.target.value)}>
              {catalog.map((p) => <option key={p.name} value={p.name}>{p.name}</option>)}
            </select>
          </div>
          <button className="btn btn-primary" type="submit" disabled={uploading} style={{ height: 42 }}>
            <Upload size={15} /> {uploading ? 'Scanning...' : 'Upload & Scan'}
          </button>
        </form>
      </div>

      {/* Document Repository */}
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title"><FileSearch size={17} color="var(--accent-blue)" /> Scanned Document Repository ({docs.length})</div>
          <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
            <div className="topbar-search" style={{ width: 220 }}>
              <Search size={14} color="var(--text-muted)" />
              <input placeholder="Search docs or content..." value={query} onChange={(e) => setQuery(e.target.value)} />
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12.5, cursor: 'pointer' }}>
              <input type="checkbox" checked={unsafeOnly} onChange={(e) => setUnsafeOnly(e.target.checked)} />
              Unsafe only
            </label>
          </div>
        </div>

        {loading ? (
          <LoadingState message="Loading scanned documents..." />
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>Document</th><th>Category</th><th>Sensitivity</th><th>Permission</th><th>Scan Status</th><th>Risk</th><th>Uploaded</th><th>Actions</th></tr>
              </thead>
              <tbody>
                {docs.map((d) => (
                  <tr key={d.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{d.title}</div>
                      <div className="mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>{d.fileName} · {(d.sizeBytes / 1024).toFixed(1)} KB</div>
                    </td>
                    <td><span className="badge badge-info">{d.category}</span></td>
                    <td>
                      <span className={d.sensitivityLevel === 'RESTRICTED' ? 'badge badge-critical' : d.sensitivityLevel === 'CONFIDENTIAL' ? 'badge badge-high' : 'badge badge-low'}>
                        {d.sensitivityLevel || 'INTERNAL'}
                      </span>
                    </td>
                    <td className="mono" style={{ fontSize: 10.5 }}>{d.requiredPermission}</td>
                    <td>
                      {d.flaggedUnsafe ? (
                        <span className="badge badge-critical"><ShieldAlert size={12} /> UNSAFE</span>
                      ) : (
                        <span className="badge badge-low"><ShieldCheck size={12} /> SAFE</span>
                      )}
                    </td>
                    <td className="mono" style={{ fontWeight: 700, color: riskColor(d.scanRiskLevel) }}>{d.scanRiskScore}</td>
                    <td style={{ fontSize: 11.5, color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{formatDateTime(d.uploadedAt)}</td>
                    <td>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button className="btn btn-secondary btn-sm" onClick={() => handleView(d)}><Eye size={13} /> Inspect</button>
                        {isAdmin && (
                          <button className="btn btn-danger btn-sm" onClick={() => handleDelete(d)}><Trash2 size={13} /></button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
                {docs.length === 0 && (
                  <tr><td colSpan={8} style={{ textAlign: 'center', padding: 28, color: 'var(--text-muted)' }}>No documents found.</td></tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Document Inspector Modal */}
      {selectedDoc && (
        <Modal title={selectedDoc.title} onClose={() => setSelectedDoc(null)} width={760}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <span className={selectedDoc.flaggedUnsafe ? 'badge badge-critical' : 'badge badge-low'}>
                {selectedDoc.flaggedUnsafe ? 'FLAGGED UNSAFE (UNTRUSTED)' : 'SCAN SAFE'}
              </span>
              <span className="badge badge-info">{selectedDoc.category}</span>
              <span className="badge badge-purple mono">{selectedDoc.requiredPermission}</span>
            </div>

            <div style={{ fontSize: 13, color: 'var(--text-secondary)' }}>{selectedDoc.scanSummary}</div>

            {(selectedDoc.scanFindings || []).length > 0 && (
              <div>
                <div className="form-label" style={{ color: 'var(--danger-text)' }}>Detected Embedded Instructions ({selectedDoc.scanFindings.length})</div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {selectedDoc.scanFindings.map((f, i) => (
                    <div key={i} style={{ padding: 10, borderRadius: 8, background: 'var(--danger-light)', border: '1px solid #FECDD3', color: 'var(--text-primary)', fontSize: 12 }}>
                      <strong>{f.ruleId}: {f.name}</strong> — matched <span className="mono">"{f.matchedSignal}"</span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div>
              <div className="form-label">Extracted Text Content (Isolated Untrusted Data)</div>
              <pre className="mono" style={{ padding: 12, borderRadius: 8, background: 'var(--bg-input)', border: '1px solid var(--border-muted)', whiteSpace: 'pre-wrap', fontSize: 11.5, maxHeight: 210, overflowY: 'auto' }}>
                {selectedDoc.extractedText}
              </pre>
            </div>

            <div>
              <div className="form-label">Access History ({selectedDoc.accessHistory?.length || 0})</div>
              <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 150, overflowY: 'auto' }}>
                {(selectedDoc.accessHistory || []).slice().reverse().map((h, i) => (
                  <div key={i} style={{ fontSize: 11.5, padding: 8, borderRadius: 6, background: 'var(--bg-input)', display: 'flex', justifyContent: 'space-between', gap: 10 }}>
                    <span><strong>{h.action}</strong> by {h.actor} — {truncate(h.note, 58)}</span>
                    <span style={{ color: 'var(--text-muted)', whiteSpace: 'nowrap' }}>{formatDateTime(h.timestamp)}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </Modal>
      )}
    </div>
  );
};

export default DocumentsPage;
