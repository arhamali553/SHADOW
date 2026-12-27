import ShieldArt from '../components/ShieldArt';
/**
 * Polished Minimalist SHADOW Landing Page with 64px Mobile Hamburger Navigation.
 */

import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Menu, Moon, Sun, X, ArrowRight, ShieldCheck, Lock, FileCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { ShadowLogo } from '../components/ShadowLogo';

export default function LandingPage() {
  const { isAuthenticated, user, theme, toggleTheme, openAuthModal } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  return (
    <div className="landing">
      <header className="landing-nav">
        <Link to="/" style={{ textDecoration: 'none' }}>
          <ShadowLogo size={26} />
        </Link>

        <nav className="landing-nav-links" aria-label="Primary navigation">
          <Link to="/">Home</Link>
          <a href="#how-it-works">How It Works</a>
          <a href="#features">Features</a>
          <button
            type="button"
            className="icon-btn"
            onClick={toggleTheme}
            aria-label="Toggle theme"
          >
            <span className="swap" data-alt={theme !== 'dark'} aria-hidden="true"><Sun size={18}/><Moon size={18}/></span>
          </button>
          {isAuthenticated && user ? (
            <Link to="/dashboard" className="btn-primary">
              Open App
            </Link>
          ) : (
            <>
              <button
                type="button"
                className="btn-secondary"
                onClick={() =>
                  openAuthModal({
                    mode: 'login',
                    reason: 'Sign in to access your saved analyses and reports.',
                    redirectTo: '/dashboard',
                  })
                }
              >
                Sign In
              </button>
              <button
                type="button"
                className="btn-primary"
                onClick={() =>
                  openAuthModal({
                    mode: 'register',
                    reason: 'Create an account to upload files and save reports.',
                    redirectTo: '/analysis',
                  })
                }
              >
                Get Started
              </button>
            </>
          )}
        </nav>

        <button
          type="button"
          className="mobile-menu-btn"
          onClick={() => setMobileOpen((v) => !v)}
          aria-label="Toggle navigation menu"
          aria-expanded={mobileOpen}
        >
          <span className="swap" data-alt={mobileOpen} aria-hidden="true"><Menu size={20}/><X size={20}/></span>
        </button>
      </header>

      {mobileOpen && (
        <div className="mobile-drawer" role="navigation" aria-label="Mobile navigation">
          <Link to="/" onClick={() => setMobileOpen(false)}>Home</Link>
          <a href="#how-it-works" onClick={() => setMobileOpen(false)}>How It Works</a>
          <a href="#features" onClick={() => setMobileOpen(false)}>Features</a>
          <Link to="/dashboard" onClick={() => setMobileOpen(false)}>Dashboard</Link>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => {
              toggleTheme();
              setMobileOpen(false);
            }}
          >
            {theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
          </button>
          {isAuthenticated && user ? (
            <Link to="/dashboard" className="btn-primary" onClick={() => setMobileOpen(false)}>
              Open App
            </Link>
          ) : (
            <>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => {
                  setMobileOpen(false);
                  openAuthModal({
                    mode: 'login',
                    reason: 'Sign in to access your saved analyses and reports.',
                    redirectTo: '/dashboard',
                  });
                }}
              >
                Sign In
              </button>
              <button
                type="button"
                className="btn-primary"
                onClick={() => {
                  setMobileOpen(false);
                  openAuthModal({
                    mode: 'register',
                    reason: 'Create an account to upload files and save reports.',
                    redirectTo: '/analysis',
                  });
                }}
              >
                Get Started
              </button>
            </>
          )}
        </div>
      )}

      <section className="hero">
        <div className="intro">
        <div className="eyebrow"><ShieldCheck size={16}/> Website security review</div>
        <h1>Security <span>Made Simple.</span></h1>
        <p>
          Review your security files, understand what matters, and get clear steps to fix each issue.
        </p>
        <div className="hero-actions">
          <Link to="/analysis" className="btn-primary">
            <span>Start Analysis <ArrowRight size={17} /></span>
          </Link>
          <Link to="/sample-report" className="btn-secondary">
            View Sample Report
          </Link>
        </div>

        </div>
        <ShieldArt />
        <div className="preview-frame">
          <div className="grid-3">
            <div className="feature-card">
              <ShieldCheck size={20} color="var(--accent-primary)" style={{ marginBottom: '8px' }} />
              <h3>Plain-English Findings</h3>
              <p>See what was found, why it matters, and how to fix it without security jargon.</p>
            </div>
            <div className="feature-card">
              <Lock size={20} color="var(--accent-primary)" style={{ marginBottom: '8px' }} />
              <h3>Private by Design</h3>
              <p>Sensitive tokens and cookies are automatically hidden before results appear.</p>
            </div>
            <div className="feature-card">
              <FileCheck size={20} color="var(--accent-primary)" style={{ marginBottom: '8px' }} />
              <h3>Ready-to-Share Reports</h3>
              <p>Download clean PDF, HTML, CSV, or JSON reports whenever you need them.</p>
            </div>
          </div>
        </div>
      </section>

      <section id="how-it-works" className="landing-section">
        <h2>How It Works</h2>
        <div className="grid-3" style={{ marginTop: '16px' }}>
          <div className="feature-card">
            <h3>1. Upload your file</h3>
            <p>Drop a sanitized HAR or JSON export, or download a safe example file.</p>
          </div>
          <div className="feature-card">
            <h3>2. Let SHADOW analyze it</h3>
            <p>SHADOW checks your headers, cookies, certificates, and settings offline.</p>
          </div>
          <div className="feature-card">
            <h3>3. Understand and improve your security</h3>
            <p>Follow clear recommendations or ask the AI Assistant for help.</p>
          </div>
        </div>
      </section>

      <section id="features" className="landing-section">
        <h2>Essential Features</h2>
        <div className="grid-3" style={{ marginTop: '16px' }}>
          <div className="feature-card">
            <h3>Automatic Offline Checks</h3>
            <p>No complicated setup or manual module configuration required.</p>
          </div>
          <div className="feature-card">
            <h3>Clear Priority Labels</h3>
            <p>Issues are grouped into Needs Immediate Attention, Important, and Recommended Improvement.</p>
          </div>
          <div className="feature-card">
            <h3>AI Assistant</h3>
            <p>Ask questions about your results in everyday language whenever you need clarity.</p>
          </div>
        </div>
      </section>

      <section className="landing-section">
        <h2>Frequently Asked Questions</h2>
        <details className="faq-item">
          <summary>Do I need an account just to look around?</summary>
          <p>No. You can explore the dashboard and view the sample report as a guest. Sign in only when you are ready to upload a file or save a report.</p>
        </details>
        <details className="faq-item">
          <summary>Does SHADOW scan my live website over the internet?</summary>
          <p>No. SHADOW analyzes only the files and metadata you choose to upload.</p>
        </details>
      </section>

      <footer className="landing-footer">
        <div>SHADOW</div>
        <div style={{ marginTop: '8px', display: 'flex', gap: '20px', justifyContent: 'center' }}>
          <Link to="/help" style={{ color: 'inherit' }}>Help</Link>
          <Link to="/documentation" style={{ color: 'inherit' }}>Documentation</Link>
          <Link to="/about" style={{ color: 'inherit' }}>About</Link>
        </div>
      </footer>
    </div>
  );
}
