import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout.jsx';
import { ProtectedRoute } from './components/ProtectedRoute.jsx';
import { AuthProvider } from './context/AuthContext.jsx';
import { AdminBirthdaysPage } from './pages/AdminBirthdaysPage.jsx';
import { AdminDashboardPage } from './pages/AdminDashboardPage.jsx';
import { AdminMembersPage } from './pages/AdminMembersPage.jsx';
import { LoginPage } from './pages/LoginPage.jsx';
import { MemberLandingPage } from './pages/MemberLandingPage.jsx';
import { MemberProfilePage } from './pages/MemberProfilePage.jsx';
import { RegisterPage } from './pages/RegisterPage.jsx';
import { UnauthorizedPage } from './pages/UnauthorizedPage.jsx';

export function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Layout>
          <Routes>
            <Route path="/" element={<RegisterPage />} />
            <Route path="/register" element={<RegisterPage />} />
            <Route path="/login" element={<LoginPage />} />
            <Route
              path="/member"
              element={
                <ProtectedRoute>
                  <MemberLandingPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/dashboard"
              element={
                <ProtectedRoute requireAdmin>
                  <AdminDashboardPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/members"
              element={
                <ProtectedRoute requireAdmin>
                  <AdminMembersPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/members/:id"
              element={
                <ProtectedRoute requireAdmin>
                  <MemberProfilePage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/birthdays"
              element={
                <ProtectedRoute requireAdmin>
                  <AdminBirthdaysPage />
                </ProtectedRoute>
              }
            />
            <Route path="/unauthorized" element={<UnauthorizedPage />} />
            <Route path="*" element={<Navigate to="/register" replace />} />
          </Routes>
        </Layout>
      </AuthProvider>
    </BrowserRouter>
  );
}

export default App;
