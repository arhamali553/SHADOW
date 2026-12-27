/**
 * Guided 3-Step Analysis Workflow (Upload -> Analyze -> Plain-English Results).
 * Automatically runs relevant offline analyzers without requiring manual module config.
 */

import { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { nativeApi } from '../api/apiService';
import { useAuth } from '../context/AuthContext';

const ALLOWED_EXTENSIONS = ['.json', '.har', '.txt'];
const MAX_FILE_BYTES = 2 * 1024 * 1024;

const EXAMPLE_HAR = {
  log: {
    version: '1.2',
    entries: [
      {
        request: {
          method: 'GET',
          url: 'https://example.local/',
          headers: [],
        },
        response: {
          status: 200,
          headers: [
            { name: 'Server', value: 'nginx/1.24.0' },
            { name: 'Set-Cookie', value: 'session=example_placeholder; Path=/' },
          ],
          content: { mimeType: 'text/html', size: 1024 },
        },
        time: 24,
      },
    ],
  },
};

function friendlyLabel(severity) {
  const s = String(severity || '').toLowerCase();
  if (s === 'critical') return { text: 'Needs Immediate Attention', cls: 'badge-critical' };
  if (s === 'high') return { text: 'Important', cls: 'badge-high' };
  if (s === 'medium' || s === 'low') return { text: 'Recommended Improvement', cls: 'badge-medium' };
  return { text: 'Information', cls: 'badge-info' };
}

export default function NativeAnalysis() {
  const { isAuthenticated, openAuthModal } = useAuth();
  const fileInputRef = useRef(null);

  const [step, setStep] = useState(1);
  const [dragActive, setDragActive] = useState(false);
  const [fileInfo, setFileInfo] = useState(null);
  const [parsedPayload, setParsedPayload] = useState(null);
  const [previewText, setPreviewText] = useState('');
  const [progress, setProgress] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);
  const [expandedTech, setExpandedTech] = useState({});

  const requireAuth = (reason) => {
    openAuthModal({ mode: 'login', reason, redirectTo: '/analysis' });
  };

  const handleDownloadExample = () => {
    const blob = new Blob([JSON.stringify(EXAMPLE_HAR, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'shadow-example.har';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleFileObject = (file) => {
    if (!isAuthenticated) {
      requireAuth('Sign in or create an account before uploading a file.');
      return;
    }
    if (!file) return;
    const lower = file.name.toLowerCase();
    if (!ALLOWED_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
      setError('Unsupported file format. Please choose a .har, .json, or .txt file.');
      return;
    }
    if (file.size > MAX_FILE_BYTES) {
      setError('This file is larger than the 2 MB limit.');
      return;
    }
    setError('');
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const raw = String(reader.result || '{}');
        const parsed = JSON.parse(raw);
        setParsedPayload(parsed);
        setFileInfo({ name: file.name, sizeKb: Math.max(1, Math.ceil(file.size / 1024)) });
        setPreviewText(JSON.stringify(parsed, null, 2).slice(0, 420));
        setStep(2);
      } catch {
        setError('Could not read this file as valid JSON or HAR.');
      }
    };
    reader.readAsText(file);
  };

  const handleStartAnalysis = async () => {
    if (!isAuthenticated) {
      requireAuth('Sign in to run your security analysis.');
      return;
    }
    if (!parsedPayload) return;
    setError('');
    setLoading(true);
    setProgress(35);
    try {
      let response;
      if (parsedPayload.log && Array.isArray(parsedPayload.log.entries)) {
        setProgress(65);
        response = await nativeApi.analyzeHar(parsedPayload, 50);
      } else {
        setProgress(65);
        response = await nativeApi.analyze({
          url: parsedPayload.url || '',
          headers: parsedPayload.headers || parsedPayload,
          set_cookies: parsedPayload.set_cookies || [],
          certificate: parsedPayload.certificate || null,
          configuration: parsedPayload.configuration || null,
        });
      }
      setProgress(100);
      setResult(response);
      setStep(3);
    } catch (err) {
      setError(err.message || 'Unable to analyze this file. Please try again.');
    } finally {
      setLoading(false);
    }
  };

  const handleReset = () => {
    setStep(1);
    setFileInfo(null);
    setParsedPayload(null);
    setPreviewText('');
    setProgress(0);
    setResult(null);
    setError('');
    setExpandedTech({});
  };

  return (
    <div className="page">
      <div className="page-header">
        <h1>New Analysis</h1>
        <p className="muted">Upload a sanitized file to receive clear, plain-English recommendations.</p>
      </div>

      <div className="stepper" aria-label="Analysis steps">
        <span className={`step-pill ${step === 1 ? 'active' : 'done'}`}>1. Upload</span>
        <span className={`step-pill ${step === 2 ? 'active' : step > 2 ? 'done' : ''}`}>2. Analyze</span>
        <span className={`step-pill ${step === 3 ? 'active' : ''}`}>3. Results</span>
      </div>

      {error && <div className="alert alert-error" role="alert">{error}</div>}

      {step === 1 && (
        <div className="card">
          <div
            className={`dropzone ${dragActive ? 'drag-active' : ''}`}
            onDragOver={(e) => { e.preventDefault(); setDragActive(true); }}
            onDragLeave={() => setDragActive(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragActive(false);
              handleFileObject(e.dataTransfer.files?.[0]);
            }}
            onClick={() => {
              if (!isAuthenticated) {
                requireAuth('Sign in or create an account to upload a file.');
                return;
              }
              fileInputRef.current?.click();
            }}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.har,.txt"
              style={{ display: 'none' }}
              onChange={(e) => handleFileObject(e.target.files?.[0])}
            />
            <h3>Drag and drop your file here</h3>
            <p className="muted">Supported formats: .har, .json, .txt (up to 2 MB)</p>
            <button type="button" className="btn-primary" style={{ marginTop: '0.75rem' }}>
              Browse Files
            </button>
          </div>

          <div style={{ display: 'flex', gap: '0.75rem', flexWrap: 'wrap', alignItems: 'center' }}>
            <button type="button" className="btn-secondary" onClick={handleDownloadExample}>
              Download Safe Example File
            </button>
            <Link to="/project-review" className="btn-secondary">Upload Complete Project (.zip)</Link>
            <Link to="/help" className="btn-ghost">How to prepare a safe file</Link>
          </div>
        </div>
      )}

      {step === 2 && fileInfo && (
        <div className="card">
          <h2>Ready to Analyze</h2>
          <p>
            <strong>File:</strong> {fileInfo.name} ({fileInfo.sizeKb} KB)
          </p>
          {previewText && (
            <pre style={{ background: 'var(--bg-secondary)', padding: '0.85rem', borderRadius: '8px', overflowX: 'auto', fontSize: '0.82rem' }}>
              {previewText}
            </pre>
          )}

          {loading && (
            <div className="progress-track" aria-label="Analysis progress">
              <div className="progress-fill" style={{ width: `${progress}%` }} />
            </div>
          )}

          <div style={{ display: 'flex', gap: '0.75rem', marginTop: '1rem', flexWrap: 'wrap' }}>
            <button type="button" className="btn-primary" disabled={loading} onClick={handleStartAnalysis}>
              {loading ? 'Analyzing...' : 'Start Analysis'}
            </button>
            <button type="button" className="btn-secondary" onClick={handleReset} disabled={loading}>
              Remove File
            </button>
            <button type="button" className="btn-ghost" onClick={handleReset}>
              Cancel
            </button>
          </div>
        </div>
      )}

      {step === 3 && result && (
        <div className="card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px', marginBottom: '20px' }}>
            <div>
              <h2>Analysis Summary</h2>
              <p className="muted">
                Overall priority: <strong>{friendlyLabel(result.risk_summary?.overall_risk).text}</strong> • Found <strong>{result.findings?.length || 0}</strong> item(s) to review.
              </p>
            </div>
            <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
              <Link to="/reports" className="btn-primary">Download Report</Link>
              <Link to="/ai" className="btn-secondary">Ask AI for Help</Link>
              <button type="button" className="btn-secondary" onClick={handleReset}>Start New Analysis</button>
            </div>
          </div>

          {(result.findings || []).length === 0 ? (
            <div className="alert alert-info">
              No issues were detected in the uploaded file. Note: reviewing a single file does not guarantee complete website security.
            </div>
          ) : (
            ['Needs Immediate Attention', 'Important', 'Recommended Improvement', 'Information'].map((groupName) => {
              const grouped = result.findings.filter((f) => friendlyLabel(f.severity).text === groupName);
              if (grouped.length === 0) return null;
              return (
                <div key={groupName} style={{ marginBottom: '20px' }}>
                  <h3 style={{ marginBottom: '12px', fontSize: '1rem', color: 'var(--text-secondary)' }}>
                    {groupName} ({grouped.length})
                  </h3>
                  {grouped.map((f, idx) => {
                    const key = f.fingerprint || `${groupName}-${idx}`;
                    const label = friendlyLabel(f.severity);
                    const isOpen = !!expandedTech[key];
                    return (
                      <div key={key} className="finding-card">
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
                          <strong>{f.title}</strong>
                          <span className={`badge ${label.cls}`}>{label.text}</span>
                        </div>
                        <p style={{ margin: '8px 0' }}>
                          <strong>Why it matters:</strong> {f.description}
                        </p>
                        <p style={{ margin: '8px 0' }}>
                          <strong>How to fix it:</strong> {f.remediation}
                        </p>
                        <button
                          type="button"
                          className="btn-ghost"
                          aria-expanded={isOpen} onClick={() => setExpandedTech((p) => ({ ...p, [key]: !p[key] }))}
                        >
                          {isOpen ? 'Hide Technical Details' : 'Show Technical Details'}
                        </button>
                        <div className="fold" inert={!isOpen} data-open={isOpen}><div>
                          <div style={{ marginTop: '8px', fontSize: '0.85rem' }} className="muted">
                            <div>Severity: {f.severity} | Reference: {f.cwe || 'N/A'} | {f.owasp || ''}</div>
                            {f.evidence && <div>Evidence: <code>{f.evidence}</code></div>}
                          </div>
                        </div></div>
                      </div>
                    );
                  })}
                </div>
              );
            })
          )}
        </div>
      )}
    </div>
  );
}
