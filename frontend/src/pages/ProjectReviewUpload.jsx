import { useIndicator } from '../components/Motion';
import { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { getAuthToken, safeFetch, projectReviewApi } from '../api/apiService';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://127.0.0.1:8000';
import { useAuth } from '../context/AuthContext';

const ALLOWED_EXTENSIONS = ['.zip', '.har', '.json', '.txt'];
const MAX_FILE_BYTES = 50 * 1024 * 1024;
const TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'structure', label: 'Structure' },
  { id: 'dependencies', label: 'Dependencies' },
  { id: 'config', label: 'Config Review' },
  { id: 'quality', label: 'Quality' },
  { id: 'reports', label: 'Reports' },
  { id: 'ai', label: 'AI Assistant' },
];

function fileToBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const r = String(reader.result || '');
      const c = r.indexOf(',');
      resolve(c >= 0 ? r.slice(c + 1) : r);
    };
    reader.onerror = () => reject(new Error('Could not read file.'));
    reader.readAsDataURL(file);
  });
}

function TreeNode({ node, depth = 0 }) {
  const [open, setOpen] = useState(depth < 2);
  if (!node) return null;
  const isDir = node.type === 'directory';
  return (
    <div style={{ marginLeft: depth ? 12 : 0 }}>
      <div style={{ cursor: isDir ? 'pointer' : 'default', padding: '2px 0' }} onClick={() => isDir && setOpen((o) => !o)}>
        <span style={{ marginRight: 6 }}>{isDir ? (open ? '📂' : '📁') : '📄'}</span>
        <span>{node.name}</span>
        {!isDir && node.size ? <span className="muted" style={{ marginLeft: 8, fontSize: '0.78rem' }}>{(node.size / 1024).toFixed(1)} KB</span> : null}
      </div>
      {isDir && open && (node.children || []).map((c, i) => <TreeNode key={i} node={c} depth={depth + 1} />)}
    </div>
  );
}

export default function ProjectReviewUpload() {
  const { isAuthenticated, openAuthModal } = useAuth();
  const fileInputRef = useRef(null);
  const [step, setStep] = useState(1);
  const [dragActive, setDragActive] = useState(false);
  const [fileInfo, setFileInfo] = useState(null);
  const [fileObj, setFileObj] = useState(null);
  const [progress, setProgress] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [activeTab, setActiveTab] = useState('overview');
  const indicator = useIndicator(result ? activeTab : null);
  const [reportLoading, setReportLoading] = useState(false);
  const [reportMsg, setReportMsg] = useState('');
  const [lastReport, setLastReport] = useState(null);
  const [depFilter, setDepFilter] = useState('');
  const [depType, setDepType] = useState('all');

  const requireAuth = (reason) => openAuthModal({ mode: 'login', reason, redirectTo: '/project-review' });

  const reset = () => {
    setStep(1); setFileInfo(null); setFileObj(null); setProgress(0);
    setLoading(false); setError(''); setResult(null); setActiveTab('overview');
    setReportMsg(''); setLastReport(null); setDepFilter(''); setDepType('all');
    if (fileInputRef.current) fileInputRef.current.value = '';
  };

  const handleFileObject = (file) => {
    if (!isAuthenticated) { requireAuth('Sign in or create an account before uploading a project archive.'); return; }
    if (!file) return;
    const lower = file.name.toLowerCase();
    if (!ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext))) { setError('Unsupported file format. Please choose a .zip, .har, .json, or .txt file.'); return; }
    if (file.size > MAX_FILE_BYTES) { setError('This file is larger than the 50 MB limit.'); return; }
    setError(''); setFileObj(file); setFileInfo({ name: file.name, sizeBytes: file.size }); setStep(2);
  };

    const cancelRef = useRef(null);
  const handleUpload = async () => {
    if (!fileObj) return;
    if (!isAuthenticated) { requireAuth('Sign in to process a project archive.'); return; }
    setError(''); setLoading(true); setProgress(0);
    try {
      const response = await projectReviewApi.upload(fileObj, (p) => setProgress(p), cancelRef);
      setProgress(100);
      setResult(response); setStep(3);
    } catch (err) {
      if (err?.name === 'AbortError' || err?.message === 'Upload cancelled.') setError('Upload cancelled.');
      else setError(err?.message || 'Unable to process this archive. Please try again.');
    } finally { setLoading(false); cancelRef.current = null; }
  };

  const handleCancel = () => {
    if (cancelRef.current && typeof cancelRef.current.abort === 'function') cancelRef.current.abort();
    reset();
  };

  const handleGenerateReport = async (format) => {
    if (!result?.review_id) { setReportMsg('No review ID available; report cannot be generated.'); return; }
    setReportLoading(true); setReportMsg('');
    try {
      const res = await projectReviewApi.generateReport(result.review_id, {
        title: `Project Review: ${result.project_type || 'archive'}`,
        report_format: format, include_evidence: true, include_remediation: true,
      });
      setLastReport(res);
      setReportMsg(`Report ${res?.report_id || ''} ready (${format.toUpperCase()}) — ${res?.vulnerability_count ?? 0} observation(s).`);
    } catch (err) { setReportMsg(err?.message || 'Report generation failed.'); }
    finally { setReportLoading(false); }
  };

  const handleDownloadGenerated = async () => {
    if (!lastReport?.report_id) return;
    try {
      const token = getAuthToken();
      const resp = await safeFetch(`${API_BASE_URL}/reports/${lastReport.report_id}/download`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!resp.ok) throw new Error('Report download failed.');
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `shadow_report_${lastReport.report_id}.${lastReport.report_format || 'pdf'}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setReportMsg(err?.message || 'Download failed.');
    }
  };

  const deps = result?.dependencies?.dependencies || [];
  const filteredDeps = deps.filter((d) => {
    if (depType !== 'all' && d.type !== depType) return false;
    if (depFilter && !d.name.toLowerCase().includes(depFilter.toLowerCase())) return false;
    return true;
  });
  const quality = result?.quality || {};
  const config = result?.config_review || {};
  const detection = result?.project_detection || {};

  return (
    <div className="page">
      <div className="page-header">
        <h1>Project Review</h1>
        <p className="muted">Upload a project archive (.zip, .har, .json, .txt) for a defensive, read-only review. No code is executed and no network requests are made from archive contents.</p>
      </div>
      {error && <div className="alert alert-error" role="alert">{error}</div>}

      {step === 1 && (
        <div className="card">
          <div className={`dropzone ${dragActive ? 'drag-active' : ''}`}
            onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => { e.preventDefault(); setDragActive(false); handleFileObject(e.dataTransfer.files?.[0]); }}
            onClick={() => { if (!isAuthenticated) { requireAuth('Sign in or create an account to upload a project archive.'); return; } fileInputRef.current?.click(); }}>
            <input ref={fileInputRef} type="file" accept=".zip,.har,.json,.txt" style={{ display: 'none' }} onChange={(e) => handleFileObject(e.target.files?.[0])} />
            <h3>Drag and drop your project archive here</h3>
            <p className="muted">Supported formats: .zip, .har, .json, .txt (up to 50 MB)</p>
            <button type="button" className="btn-primary" style={{ marginTop: '0.75rem' }}>Browse Files</button>
          </div>
          <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
            <Link to="/help" className="btn-ghost">How to prepare a safe archive</Link>
            {!isAuthenticated && <span className="muted" style={{ fontSize: '0.85rem' }}>Guests may explore; sign in is required to process an archive.</span>}
          </div>
        </div>
      )}

      {step === 2 && fileInfo && (
        <div className="card">
          <h2>Ready to Review</h2>
          <p><strong>File:</strong> {fileInfo.name} ({(fileInfo.sizeBytes / 1024 / 1024).toFixed(2)} MB)</p>
          {loading && <div className="progress-track" aria-label="Review progress"><div className="progress-fill" style={{ width: `${progress}%` }} /></div>}
          <div style={{ display: 'flex', gap: '0.75rem', marginTop: '1rem', flexWrap: 'wrap' }}>
            <button type="button" className="btn-primary" disabled={loading} onClick={handleUpload}>{loading ? 'Processing...' : 'Start Review'}</button>
            <button type="button" className="btn-secondary" onClick={reset} disabled={loading}>Remove File</button>
            <button type="button" className="btn-ghost" onClick={handleCancel}>Cancel</button>
          </div>
        </div>
      )}

      {step === 3 && result && (
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '12px', marginBottom: '16px' }}>
            <div>
              <h2>Review Results</h2>
              <p className="muted">{result.project_type} — {result.description} (confidence: {result.confidence})</p>
            </div>
            <button type="button" className="btn-secondary" onClick={reset}>New Review</button>
          </div>
          <div ref={indicator} className="stepper moving-tabs" aria-label="Result tabs" style={{ flexWrap: 'wrap' }}>
            {TABS.map((t) => (
              <button type="button" aria-pressed={activeTab === t.id} key={t.id} className={`step-pill ${activeTab === t.id ? 'active' : ''}`} style={{ cursor: 'pointer' }} onClick={() => setActiveTab(t.id)}>{t.label}</button>
            ))}
          </div>

          {activeTab === 'overview' && (
            <div style={{ marginTop: '12px' }}>
              <div className="grid-3" style={{ marginBottom: '12px' }}>
                <div className="card"><strong>Files</strong><div>{result.file_count}</div></div>
                <div className="card"><strong>Size</strong><div>{result.total_size_mb} MB</div></div>
                <div className="card"><strong>Config Risk</strong><div>{result.config_risk_level}</div></div>
              </div>
              <p><strong>Archive:</strong> {result.archive_name || result.project_type}</p>
              <p><strong>Config Findings:</strong> {result.config_findings_count}</p>
              <p><strong>Detected technologies:</strong> {(detection.signals || []).join(', ') || 'n/a'}</p>
              <p className="muted">Review ID: {result.review_id || 'n/a'}</p>
            </div>
          )}

          {activeTab === 'structure' && (
            <div style={{ marginTop: '12px' }}>
              <p><strong>Files:</strong> {result.structure_summary?.file_count}</p>
              <p><strong>Directories:</strong> {result.structure_summary?.directory_count}</p>
              <p><strong>Total size:</strong> {result.structure_summary?.total_size_mb} MB</p>
              <p><strong>Has README:</strong> {String(result.structure_summary?.has_readme)}</p>
              <p><strong>Has License:</strong> {String(result.structure_summary?.has_license)}</p>
              <div style={{ marginTop: '12px', background: 'var(--bg-secondary)', padding: '0.85rem', borderRadius: '8px', maxHeight: '420px', overflow: 'auto' }}>
                <TreeNode node={result.structure} />
              </div>
            </div>
          )}

          {activeTab === 'dependencies' && (
            <div style={{ marginTop: '12px' }}>
              <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', marginBottom: '12px' }}>
                <input placeholder="Search dependencies" value={depFilter} onChange={(e) => setDepFilter(e.target.value)} style={{ padding: '6px 10px', borderRadius: 6, border: '1px solid var(--border-color)', background: 'var(--bg-secondary)', color: 'var(--text-primary)' }} />
                <select value={depType} onChange={(e) => setDepType(e.target.value)} style={{ padding: '6px 10px', borderRadius: 6, border: '1px solid var(--border-color)', background: 'var(--bg-secondary)', color: 'var(--text-primary)' }}>
                  <option value="all">All types</option>
                  <option value="production">Production</option>
                  <option value="development">Development</option>
                  <option value="unknown">Unknown</option>
                </select>
              </div>
              <p className="muted">Manifests: {(result.dependencies?.manifest_files || []).join(', ') || 'none'}</p>
              <p><strong>Total:</strong> {result.dependencies?.total_count || 0} (prod {result.dependencies?.production_count || 0}, dev {result.dependencies?.development_count || 0})</p>
              <table style={{ width: '100%', borderCollapse: 'collapse', marginTop: '8px' }}>
                <thead><tr><th style={{ textAlign: 'left', padding: '6px' }}>Name</th><th style={{ textAlign: 'left', padding: '6px' }}>Version</th><th style={{ textAlign: 'left', padding: '6px' }}>Type</th><th style={{ textAlign: 'left', padding: '6px' }}>Source</th></tr></thead>
                <tbody>
                  {filteredDeps.map((d, i) => (
                    <tr key={i} style={{ borderTop: '1px solid var(--border-color)' }}>
                      <td style={{ padding: '6px' }}>{d.name}</td>
                      <td style={{ padding: '6px' }}>{d.version || '—'}</td>
                      <td style={{ padding: '6px' }}>{d.type}</td>
                      <td style={{ padding: '6px' }}>{d.source_file}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {filteredDeps.length === 0 && <p className="muted" style={{ marginTop: '8px' }}>No dependencies match.</p>}
              {(result.dependencies?.notes || []).map((n, i) => <p key={i} className="muted">{n}</p>)}
            </div>
          )}

          {activeTab === 'config' && (
            <div style={{ marginTop: '12px' }}>
              <p><strong>Risk level:</strong> {config.risk_level || result.config_risk_level}</p>
              <p><strong>Files scanned:</strong> {config.files_scanned || 0}</p>
              <p>{config.summary}</p>
              <div style={{ marginTop: '8px' }}>
                {(config.findings || []).map((f, i) => (
                  <div key={i} className="finding-card">
                    <div style={{ display: 'flex', justifyContent: 'space-between', gap: '8px', flexWrap: 'wrap' }}>
                      <strong>{f.description}</strong>
                      <span className={`badge badge-${f.severity === 'high' ? 'high' : f.severity === 'medium' ? 'medium' : 'low'}`}>{f.severity}</span>
                    </div>
                    <p className="muted" style={{ margin: '4px 0' }}>{f.file}:{f.line}</p>
                    <code style={{ fontSize: '0.78rem' }}>{f.pattern}</code>
                  </div>
                ))}
                {(config.findings || []).length === 0 && <p className="muted">No insecure configuration patterns detected.</p>}
              </div>
            </div>
          )}

          {activeTab === 'quality' && (
            <div style={{ marginTop: '12px' }}>
              <p><strong>Score:</strong> {quality.score ?? result.quality_score}/100</p>
              <p><strong>Files:</strong> {quality.file_count}</p>
              <p><strong>Directories:</strong> {quality.directory_count}</p>
              <p><strong>Total size:</strong> {(quality.total_size / 1024 / 1024).toFixed(2)} MB</p>
              <p><strong>README:</strong> {String(quality.has_readme)} | <strong>License:</strong> {String(quality.has_license)} | <strong>.gitignore:</strong> {String(quality.has_gitignore)}</p>
              <p>{quality.summary}</p>
              <h3 style={{ marginTop: '12px' }}>Largest files</h3>
              <ul>{(quality.largest_files || []).map((f, i) => <li key={i}>{f.path} — {(f.size / 1024).toFixed(1)} KB</li>)}</ul>
            </div>
          )}

          {activeTab === 'reports' && (
            <div style={{ marginTop: '12px' }}>
              {reportMsg && <div className="alert alert-info">{reportMsg}</div>}
              <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap' }}>
                {['pdf', 'html', 'csv', 'json'].map((fmt) => (
                  <button key={fmt} type="button" className="btn-primary" disabled={reportLoading || !result.review_id} onClick={() => handleGenerateReport(fmt)}>
                    {reportLoading ? 'Working...' : `Generate ${fmt.toUpperCase()}`}
                  </button>
                ))}
                {lastReport?.report_id && (
                  <button type="button" className="btn-secondary" onClick={handleDownloadGenerated}>
                    Download {String(lastReport.report_format || 'PDF').toUpperCase()}
                  </button>
                )}
              </div>
            </div>
          )}

          {activeTab === 'ai' && (
            <div style={{ marginTop: '12px' }}>
              <p className="muted">AI assistant integration uses sanitized metadata only. Visit the AI Assistant page to ask questions.</p>
              <Link to="/ai" className="btn-secondary">Open AI Assistant</Link>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
