import { Motion } from './components/Motion';
/**
 * SHADOW - Main Application Router (Guest-First Architecture)
 * - Root (/) renders the public LandingPage (no forced login).
 * - Public pages & dashboard shell are accessible to guests.
 * - Private account/data routes use ProtectedRoute.
 * - Admin console (/admin) requires the admin role.
 */

import {
  BrowserRouter as Router,
  Routes,
  Route,
  Navigate,
} from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import { Layout } from './components/Layout';
import { ProtectedRoute } from './components/ProtectedRoute';
import { AuthModal } from './components/AuthModal';
import { ErrorBoundary } from './components/ErrorBoundary';

// Public & Guest-First Pages
import LandingPage from './pages/LandingPage';
import Login from './pages/Login';
import Register from './pages/Register';
import ForgotPassword from './pages/ForgotPassword';
import ResetPassword from './pages/ResetPassword';
import NotFound from './pages/NotFound';
import NotificationsPage from './pages/NotificationsPage';
import Dashboard from './pages/Dashboard';
import NativeAnalysis from './pages/NativeAnalysis';
import ProjectReviewUpload from './pages/ProjectReviewUpload';
import RemediationCenter from './pages/RemediationCenter';
import AdminPanel from './pages/AdminPanel';
import {
  GettingStarted,
  KnowledgeBase,
  DocumentationPage,
  AboutPage,
  HelpPage,
  SampleReportPreview,
} from './pages/PublicPages';

// Existing Platform Pages
import Reconnaissance from './pages/Reconnaissance';
import ScanHistory from './pages/ScanHistory';
import Profile from './pages/Profile';
import Settings from './pages/Settings';
import Targets from './pages/Targets';
import Assessments from './pages/Assessments';
import AssessmentDetail from './pages/AssessmentDetail';
import ReconDetail from './pages/ReconDetail';
import AssetInventory from './pages/AssetInventory';
import AssetGraph from './pages/AssetGraph';
import VulnerabilityAssessment from './pages/VulnerabilityAssessment';
import VulnerabilityDetail from './pages/VulnerabilityDetail';
import AIAssistant from './pages/AIAssistant';
import Reports from './pages/Reports';
import ReportDetail from './pages/ReportDetail';
import Analytics from './pages/Analytics';

function App() {
  return (
    <ErrorBoundary>
      <Router>
        <AuthProvider>
          <Motion />
          <Routes>
          {/* Public Landing Page (NO forced login on startup) */}
          <Route
            path="/"
            element={
              <>
                <LandingPage />
                <AuthModal />
              </>
            }
          />
          <Route path="/login" element={<Login />} />
          <Route path="/register" element={<Register />} />
          <Route path="/forgot-password" element={<ForgotPassword />} />
          <Route path="/reset-password" element={<ResetPassword />} />

          {/* Main Application Shell — Guest-First Accessible */}
          <Route element={<Layout />}>
            <Route path="/dashboard" element={<Dashboard />} />
            <Route path="/getting-started" element={<GettingStarted />} />
            <Route path="/knowledge-base" element={<KnowledgeBase />} />
            <Route path="/documentation" element={<DocumentationPage />} />
            <Route path="/about" element={<AboutPage />} />
            <Route path="/help" element={<HelpPage />} />
            <Route path="/sample-report" element={<SampleReportPreview />} />

            {/* Guided 3-Step Analysis (Guest explorable, auth required to upload/run) */}
            <Route path="/analysis" element={<NativeAnalysis />} />
            <Route path="/native" element={<NativeAnalysis />} />
            <Route path="/project-review" element={<ProjectReviewUpload />} />
            <Route path="/native/*" element={<Navigate to="/analysis" replace />} />
            <Route path="/remediation" element={<RemediationCenter />} />

            {/* Protected Personal Data Routes */}
            <Route path="/profile" element={<ProtectedRoute><Profile /></ProtectedRoute>} />
            <Route path="/notifications" element={<ProtectedRoute><NotificationsPage /></ProtectedRoute>} />
            <Route path="/settings" element={<ProtectedRoute><Settings /></ProtectedRoute>} />
            <Route path="/targets" element={<ProtectedRoute><Targets /></ProtectedRoute>} />
            <Route path="/assessments" element={<ProtectedRoute><Assessments /></ProtectedRoute>} />
            <Route path="/assessments/:assessmentId" element={<ProtectedRoute><AssessmentDetail /></ProtectedRoute>} />
            <Route path="/scan-history" element={<ProtectedRoute><ScanHistory /></ProtectedRoute>} />
            <Route path="/reconnaissance" element={<ProtectedRoute><Reconnaissance /></ProtectedRoute>} />
            <Route path="/recon/:resultId" element={<ProtectedRoute><ReconDetail /></ProtectedRoute>} />
            <Route path="/assets" element={<ProtectedRoute><AssetInventory /></ProtectedRoute>} />
            <Route path="/assets/graph" element={<ProtectedRoute><AssetGraph /></ProtectedRoute>} />
            <Route path="/vulnerabilities" element={<ProtectedRoute><VulnerabilityAssessment /></ProtectedRoute>} />
            <Route path="/vulnerabilities/:vulnId" element={<ProtectedRoute><VulnerabilityDetail /></ProtectedRoute>} />
            <Route path="/ai" element={<AIAssistant />} />
            <Route path="/reports" element={<ProtectedRoute><Reports /></ProtectedRoute>} />
            <Route path="/reports/:reportId" element={<ProtectedRoute><ReportDetail /></ProtectedRoute>} />
            <Route path="/analytics" element={<ProtectedRoute><Analytics /></ProtectedRoute>} />

            {/* Admin-Only Console */}
            <Route
              path="/admin"
              element={
                <ProtectedRoute allowedRoles={['admin']}>
                  <AdminPanel />
                </ProtectedRoute>
              }
            />
          </Route>

          {/* 404 Not Found */}
          <Route path="*" element={<NotFound />} />
        </Routes>
        </AuthProvider>
      </Router>
    </ErrorBoundary>
  );
}

export default App;
