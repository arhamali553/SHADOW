/**
 * Top Navigation Bar with Theme Toggle, Notifications, Profile, and Single Auth Action.
 * Zero duplicate SHADOW branding on desktop.
 */

import { useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { Bell, LogOut, Menu, Moon, Sun, User } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { notificationApi } from '../api/apiService';

const PAGE_TITLES = {
  '/dashboard': 'Home',
  '/analysis': 'New Analysis',
  '/native': 'New Analysis',
  '/reports': 'My Reports',
  '/ai': 'AI Assistant',
  '/settings': 'Settings',
  '/admin': 'Admin Panel',
  '/notifications': 'Notifications',
  '/help': 'Help & Docs',
  '/sample-report': 'Sample Report',
};

export function TopNav({ setIsOpen }) {
  const location = useLocation();
  const { user, isAuthenticated, theme, toggleTheme, openAuthModal, logout } = useAuth();
  const [unread, setUnread] = useState(0);

  useEffect(() => {
    if (!isAuthenticated) {
      setUnread(0);
      return;
    }
    notificationApi
      .unreadCount()
      .then((res) => setUnread(res?.unread_count || 0))
      .catch(() => {});
  }, [isAuthenticated, location.pathname]);

  const title = PAGE_TITLES[location.pathname] || 'Workspace';

  return (
    <header className="top-nav">
      <div className="nav-content">
        <button
          type="button"
          className="sidebar-toggle"
          onClick={() => setIsOpen((prev) => !prev)}
          aria-label="Toggle sidebar"
        >
          <Menu size={20} />
        </button>
        <div className="nav-title">{title}</div>
        <div className="nav-actions" style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
          <button
            type="button"
            className="icon-btn"
            onClick={toggleTheme}
            aria-label="Toggle theme"
          >
            <span className="swap" data-alt={theme !== 'dark'} aria-hidden="true"><Sun size={18}/><Moon size={18}/></span>
          </button>
          {isAuthenticated && user ? (
            <>
              <Link
                to="/notifications"
                className="icon-btn"
                aria-label="Notifications"
                style={{ textDecoration: 'none', display: 'inline-flex', alignItems: 'center', gap: '6px' }}
              >
                <Bell size={18} />
                {unread > 0 && <span>{unread}</span>}
              </Link>
              <Link
                to="/settings" aria-label="Account settings"
                className="btn-secondary"
                style={{ textDecoration: 'none' }}
              >
                <User size={16} />
                <span>{user.username}</span>
              </Link>
              <button type="button" className="btn-secondary" aria-label="Sign Out" onClick={logout}>
                <LogOut size={16} />
                <span>Sign Out</span>
              </button>
            </>
          ) : (
            <button
              type="button"
              className="btn-primary"
              onClick={() =>
                openAuthModal({
                  mode: 'login',
                  reason: 'Sign in to save your analyses, access AI help, and download reports.',
                  redirectTo: location.pathname,
                })
              }
            >
              Sign In
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
