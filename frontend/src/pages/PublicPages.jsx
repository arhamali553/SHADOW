/**
 * Public Guest-Accessible Pages for SHADOW:
 * Getting Started, Knowledge Base, Documentation, About, Help, and Sample Report Preview.
 */

import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export function GettingStarted() {
  return (
    <div className="page">
      <div className="page-header">
        <h1>Getting Started</h1>
        <p className="muted">How to use SHADOW safely in guest or authenticated mode.</p>
      </div>
      <div className="grid-3">
        <div className="feature-card">
          <h3>Step 1: Explore as Guest</h3>
          <p>Browse the dashboard, module descriptions, knowledge base, documentation, and example report without signing in.</p>
        </div>
        <div className="feature-card">
          <h3>Step 2: Sign In When Ready</h3>
          <p>Uploading files, submitting analysis data, saving assessments, and generating personal reports prompt the Sign In modal.</p>
        </div>
        <div className="feature-card">
          <h3>Step 3: Analyze Offline</h3>
          <p>Provide sanitized HTTP headers, Set-Cookie headers, certificate metadata, config flags, or HAR exports to review findings locally.</p>
        </div>
      </div>
      <div style={{ marginTop: '1.5rem' }}>
        <Link to="/native" className="btn btn-primary">Go to New Analysis</Link>
      </div>
    </div>
  );
}

export function KnowledgeBase() {
  const topics = [
    { title: 'Content-Security-Policy (CSP)', desc: 'Restrict script, style, and frame sources to mitigate XSS and clickjacking.' },
    { title: 'Strict-Transport-Security (HSTS)', desc: 'Instruct browsers to connect exclusively over HTTPS with max-age=31536000; includeSubDomains.' },
    { title: 'Cookie Attributes', desc: 'Protect session cookies with Secure, HttpOnly, and SameSite=Lax or Strict. Never store raw cookie values.' },
    { title: 'TLS Certificate Hygiene', desc: 'Track certificate expiry, SAN hostname matching, and trusted CA signing.' },
    { title: 'Cross-Origin Policies', desc: 'Review CORS Allow-Origin, CORP, COEP, and COOP headers to isolate browser contexts.' },
    { title: 'Error & Debug Hardening', desc: 'Disable debug mode and verbose stack traces in production configurations.' },
  ];
  return (
    <div className="page">
      <div className="page-header">
        <h1>Security Knowledge Base</h1>
        <p className="muted">Defensive reference guides — publicly accessible to guests and logged-in users.</p>
      </div>
      <div className="grid-3">
        {topics.map((t) => (
          <div key={t.title} className="feature-card">
            <h3>{t.title}</h3>
            <p>{t.desc}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

export function DocumentationPage() {
  return (
    <div className="page">
      <div className="page-header">
        <h1>Documentation</h1>
        <p className="muted">Architecture, privacy guarantees, and supported offline formats.</p>
      </div>
      <div className="grid-2">
        <div className="card">
          <h2>Supported Offline Inputs</h2>
          <ul>
            <li>HTTP response headers (JSON object)</li>
            <li>Set-Cookie header lines (values automatically redacted)</li>
            <li>SSL/TLS certificate metadata (JSON — no live TLS handshake)</li>
            <li>Application configuration flags (debug, verbose errors, HTTPS-only, CORS)</li>
            <li>Sanitized HAR JSON files (size-limited and redacted)</li>
          </ul>
        </div>
        <div className="card">
          <h2>Safety & Limitations</h2>
          <ul>
            <li>No Java or Docker required.</li>
            <li>No active exploitation, brute force, or external network scanning.</li>
            <li>Zero findings does not guarantee security; only supplied data is reviewed.</li>
            <li>Certificate review evaluates supplied metadata only, not live trust chains.</li>
          </ul>
        </div>
      </div>
    </div>
  );
}

export function AboutPage() {
  return (
    <div className="page">
      <div className="page-header">
        <h1>About SHADOW</h1>
        <p className="muted">Standalone Defensive Security Assessment Platform</p>
      </div>
      <div className="card">
        <p>
          SHADOW helps teams and learners review defensive web security posture offline using user-supplied, authorized metadata. It combines a FastAPI backend, React frontend, MongoDB persistence, Argon2 + JWT authentication, and a modular native passive analysis engine.
        </p>
      </div>
    </div>
  );
}

export function HelpPage() {
  return (
    <div className="page">
      <div className="page-header">
        <h1>Help & Troubleshooting</h1>
        <p className="muted">Common questions and local startup tips.</p>
      </div>
      <div className="card">
        <ul>
          <li><strong>Server unavailable:</strong> Run <code>START_SHADOW.bat</code> from <code>D:\SHADOW</code> and check status with <code>CHECK_SHADOW.bat</code>.</li>
          <li><strong>Python environment:</strong> The project virtual environment is <code>D:\SHADOW\.venv\Scripts\python.exe</code>.</li>
          <li><strong>Protected actions as Guest:</strong> Sign in through the modal to upload data, save assessments, or download reports.</li>
          <li><strong>Shutdown:</strong> Run <code>STOP_SHADOW.bat</code> to stop only SHADOW backend and frontend processes.</li>
        </ul>
      </div>
    </div>
  );
}

export function SampleReportPreview() {
  const { openAuthModal, isAuthenticated } = useAuth();
  return (
    <div className="page">
      <div className="page-header">
        <h1>Example Report Preview</h1>
        <p className="alert alert-info">
          STATIC EXAMPLE ONLY — Illustrative sample layout for guest preview. Contains no real user or production data.
        </p>
      </div>
      <div className="card" style={{ marginBottom: '1rem' }}>
        <h2>SHADOW Security Assessment Report (Sample)</h2>
        <p className="muted">Mode: Offline Passive Review | Scope: Supplied sanitized fixture (example.local)</p>
        <h3>Executive Summary</h3>
        <p>This example illustrates how SHADOW presents security header observations, redacted cookie attribute checks, certificate expiry warnings, and CWE/OWASP remediation guidance.</p>
        <div className="table-container" style={{ marginTop: '1rem' }}>
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Example Observation</th>
                <th>CWE</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><span className="badge badge-medium">medium</span></td>
                <td>Missing Content-Security-Policy header (example)</td>
                <td>CWE-693</td>
                <td>Open</td>
              </tr>
              <tr>
                <td><span className="badge badge-medium">medium</span></td>
                <td>Cookie missing Secure attribute: sessionid (value redacted)</td>
                <td>CWE-614</td>
                <td>Under Review</td>
              </tr>
              <tr>
                <td><span className="badge badge-low">low</span></td>
                <td>Missing X-Frame-Options header (example)</td>
                <td>CWE-1021</td>
                <td>Open</td>
              </tr>
            </tbody>
          </table>
        </div>
        <div style={{ marginTop: '1.25rem' }}>
          {isAuthenticated ? (
            <Link to="/reports" className="btn btn-primary">Open My Reports</Link>
          ) : (
            <button
              type="button"
              className="btn btn-primary"
              onClick={() =>
                openAuthModal({
                  mode: 'register',
                  reason: 'Sign in or create an account to generate and download personal PDF, HTML, CSV, and JSON reports.',
                  redirectTo: '/reports',
                })
              }
            >
              Sign In to Generate Personal Reports
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
