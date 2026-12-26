/**
 * Clean SHADOW Sidebar with Lucide SVG icons and zero duplicate auth buttons.
 */

import { NavLink, Link } from 'react-router-dom';
import {
  Home,
  Search,
  FileText,
  FolderSearch,
  MessageSquare,
  Settings,
  ShieldCheck,
  HelpCircle,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { ShadowLogo } from './ShadowLogo';

const NAV_ITEMS = [
  { path: '/dashboard', label: 'Home', Icon: Home },
  { path: '/analysis', label: 'New Analysis', Icon: Search },
  { path: '/project-review', label: 'Project Review', Icon: FolderSearch },
  { path: '/reports', label: 'My Reports', Icon: FileText },
  { path: '/ai', label: 'AI Assistant', Icon: MessageSquare },
  { path: '/settings', label: 'Settings', Icon: Settings },
];

export function Sidebar({ isOpen, setIsOpen }) {
  const { user, isAuthenticated } = useAuth();
  const isAdmin = isAuthenticated && user?.role === 'admin';

  return (
    <aside className={`sidebar ${isOpen ? 'open' : ''}`}>
      <div className="sidebar-header">
        <Link to="/" style={{ textDecoration: 'none' }} onClick={() => setIsOpen(false)}>
          <ShadowLogo size={24} />
        </Link>
        <button
          type="button"
          className="close-btn"
          onClick={() => setIsOpen(false)}
          aria-label="Close sidebar"
        >
          <X size={18} />
        </button>
      </div>

      <nav className="sidebar-nav" aria-label="Sidebar navigation">
        {NAV_ITEMS.map(({ path, label, Icon }) => (
          <NavLink
            key={path}
            to={path}
            className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
            onClick={() => setIsOpen(false)}
          >
            <Icon size={18} className="nav-icon" aria-hidden="true" />
            <span className="nav-label">{label}</span>
          </NavLink>
        ))}

        {isAdmin && (
          <NavLink
            to="/admin"
            className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
            onClick={() => setIsOpen(false)}
          >
            <ShieldCheck size={18} className="nav-icon" aria-hidden="true" />
            <span className="nav-label">Admin Panel</span>
          </NavLink>
        )}

        <div style={{ marginTop: 'auto', paddingTop: '12px', borderTop: '1px solid var(--border-color)' }}>
          <NavLink
            to="/help"
            className={({ isActive }) => `nav-item ${isActive ? 'active' : ''}`}
            onClick={() => setIsOpen(false)}
          >
            <HelpCircle size={18} className="nav-icon" aria-hidden="true" />
            <span className="nav-label">Help & Docs</span>
          </NavLink>
        </div>
      </nav>

      {isAuthenticated && user && (
        <div className="sidebar-footer">
          <div className="user-info">
            <div className="user-avatar">
              {user.username.charAt(0).toUpperCase()}
            </div>
            <div className="user-details">
              <div className="user-name">{user.username}</div>
              <div className="user-role">{user.role}</div>
            </div>
          </div>
        </div>
      )}
    </aside>
  );
}

export function SidebarToggle({ setIsOpen }) {
  return (
    <button
      type="button"
      className="sidebar-toggle"
      onClick={() => setIsOpen((prev) => !prev)}
      aria-label="Toggle sidebar"
    >
      ☰
    </button>
  );
}
