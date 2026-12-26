/**
 * Main layout component with sidebar, top navigation, and global AuthModal.
 * Accessible to both Guests and Authenticated users.
 */

import { useState } from 'react';
import { Outlet } from 'react-router-dom';
import { Sidebar } from './Sidebar';
import { TopNav } from './TopNav';
import { AuthModal } from './AuthModal';

export function Layout() {
  const [sidebarOpen, setSidebarOpen] = useState(false);

  return (
    <div className="layout">
      <Sidebar isOpen={sidebarOpen} setIsOpen={setSidebarOpen} />
      {sidebarOpen && (
        <div className="layout-overlay" onClick={() => setSidebarOpen(false)} />
      )}
      <div className="layout-body">
        <TopNav setIsOpen={setSidebarOpen} />
        <main className="layout-main">
          <Outlet />
        </main>
      </div>
      <AuthModal />
    </div>
  );
}
