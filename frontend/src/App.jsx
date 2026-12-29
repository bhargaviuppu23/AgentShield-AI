import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import { ToastProvider } from './context/ToastContext';
import ProtectedRoute from './components/ProtectedRoute';
import AppLayout from './layouts/AppLayout';

import LoginPage from './pages/LoginPage';
import RegisterPage from './pages/RegisterPage';
import DashboardPage from './pages/DashboardPage';
import AgentsPage from './pages/AgentsPage';
import SimulatorPage from './pages/SimulatorPage';
import SecurityAnalysisPage from './pages/SecurityAnalysisPage';
import PermissionsPage from './pages/PermissionsPage';
import MonitoringPage from './pages/MonitoringPage';
import AlertsPage from './pages/AlertsPage';
import ReportsPage from './pages/ReportsPage';
import TestingLabPage from './pages/TestingLabPage';
import SettingsPage from './pages/SettingsPage';
import WorkspacePage from './pages/WorkspacePage';
import GatewayMonitorPage from './pages/GatewayMonitorPage';
import ApprovalsPage from './pages/ApprovalsPage';
import DocumentsPage from './pages/DocumentsPage';
import InvestigationPage from './pages/InvestigationPage';
import BehaviourPage from './pages/BehaviourPage';
import PreviewDashboardPage from './pages/PreviewDashboardPage';

function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/preview" element={<PreviewDashboardPage />} />

            <Route
              element={
                <ProtectedRoute>
                  <AppLayout />
                </ProtectedRoute>
              }
            >
              <Route path="/" element={<Navigate to="/dashboard" replace />} />
              <Route path="/dashboard" element={<DashboardPage />} />
              <Route path="/workspace" element={<WorkspacePage />} />
              <Route path="/gateway" element={<GatewayMonitorPage />} />
              <Route path="/approvals" element={<ApprovalsPage />} />
              <Route path="/documents" element={<DocumentsPage />} />
              <Route path="/investigation" element={<InvestigationPage />} />
              <Route path="/behaviour" element={<BehaviourPage />} />
              <Route path="/agents" element={<AgentsPage />} />
              <Route path="/simulator" element={<SimulatorPage />} />
              <Route path="/analysis" element={<SecurityAnalysisPage />} />
              <Route path="/permissions" element={<PermissionsPage />} />
              <Route path="/monitoring" element={<MonitoringPage />} />
              <Route path="/alerts" element={<AlertsPage />} />
              <Route path="/reports" element={<ReportsPage />} />
              <Route path="/testing-lab" element={<TestingLabPage />} />
              <Route path="/settings" element={<SettingsPage />} />
            </Route>

            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ToastProvider>
  );
}

export default App;
