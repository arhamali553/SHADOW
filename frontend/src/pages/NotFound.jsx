/**
 * Professional 404 Not Found page.
 */

import { Link } from 'react-router-dom';

export default function NotFound() {
  return (
    <div className="auth-page">
      <div className="auth-card" style={{ textAlign: 'center' }}>
        <div className="brand" style={{ justifyContent: 'center', marginBottom: '1rem' }}>
          <span className="brand-icon">▲</span>
          <span className="brand-text">SHADOW</span>
        </div>
        <h1>404 — Page Not Found</h1>
        <p className="muted">The requested page does not exist or has moved.</p>
        <div style={{ display: 'flex', gap: '0.75rem', justifyContent: 'center', marginTop: '1rem' }}>
          <Link to="/" className="btn btn-primary">Home</Link>
          <Link to="/dashboard" className="btn-secondary">Explore Dashboard</Link>
        </div>
      </div>
    </div>
  );
}
