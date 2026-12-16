import React from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { ThemeProvider } from './context/ThemeContext';
import { AuthProvider } from './context/AuthContext';
import { ProtectedRoute } from './components/ProtectedRoute';
import { Layout } from './components/Layout';
import { LoginPage } from './pages/LoginPage';
import { DashboardPage } from './pages/DashboardPage';
import { ScansPage } from './pages/ScansPage';
import { FindingsPage } from './pages/FindingsPage';
import { ProvidersPage } from './pages/ProvidersPage';
import { AIAdvisorPage } from './pages/AIAdvisorPage';
import { RemediationHistoryPage } from './pages/RemediationHistoryPage';
import { ChecksCatalogPage } from './pages/ChecksCatalogPage';

function App() {
  return (
    <ThemeProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            {/* Public Authentication Route */}
            <Route path="/login" element={<LoginPage />} />

            {/* Protected SaaS Layout Routes */}
            <Route
              path="/"
              element={
                <ProtectedRoute>
                  <Layout />
                </ProtectedRoute>
              }
            >
              {/* Default redirect to Dashboard */}
              <Route index element={<Navigate to="/dashboard" replace />} />
              
              {/* Overview */}
              <Route path="dashboard" element={<DashboardPage />} />

              {/* Security & Audits */}
              <Route path="scans" element={<ScansPage />} />
              <Route path="findings" element={<FindingsPage />} />
              <Route path="remediations" element={<RemediationHistoryPage />} />
              <Route path="catalog" element={<ChecksCatalogPage />} />
              <Route path="ai-advisor" element={<AIAdvisorPage />} />

              {/* Configurations */}
              <Route path="configurations/providers" element={<ProvidersPage />} />
            </Route>

            {/* Catch-all unmatched routes */}
            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ThemeProvider>
  );
}

export default App;
