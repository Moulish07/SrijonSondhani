import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout.jsx';
import { ProtectedRoute } from './components/ProtectedRoute.jsx';
import { AuthProvider, useAuth } from './context/AuthContext.jsx';
import { AdminBirthdaysPage } from './pages/AdminBirthdaysPage.jsx';
import { AdminCategoriesPage } from './pages/AdminCategoriesPage.jsx';
import { AdminDashboardPage } from './pages/AdminDashboardPage.jsx';
import { AdminManageCategoriesPage } from './pages/AdminManageCategoriesPage.jsx';
import { AdminMembersPage } from './pages/AdminMembersPage.jsx';
import { LoginPage } from './pages/LoginPage.jsx';
import { MemberLandingPage } from './pages/MemberLandingPage.jsx';
import { MemberProfilePage } from './pages/MemberProfilePage.jsx';
import { RegisterPage } from './pages/RegisterPage.jsx';
import { ResetPasswordPage } from './pages/ResetPasswordPage.jsx';
import { UnauthorizedPage } from './pages/UnauthorizedPage.jsx';

function RecoveryGuard({ children }) {
  const { passwordRecoveryPending } = useAuth();
  if (passwordRecoveryPending) {
    return <Navigate to="/reset-password" replace />;
  }
  return children;
}

export function App() {
  return (
    <BrowserRouter>
      <AuthProvider>
        <Layout>
          <Routes>
            <Route
              path="/"
              element={
                <RecoveryGuard>
                  <RegisterPage />
                </RecoveryGuard>
              }
            />
            <Route
              path="/register"
              element={
                <RecoveryGuard>
                  <RegisterPage />
                </RecoveryGuard>
              }
            />
            <Route path="/login" element={<LoginPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />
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
              path="/admin/categories"
              element={
                <ProtectedRoute requireAdmin>
                  <AdminCategoriesPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/categories/:categoryId"
              element={
                <ProtectedRoute requireAdmin>
                  <AdminCategoriesPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/admin/manage-categories"
              element={
                <ProtectedRoute requireAdmin>
                  <AdminManageCategoriesPage />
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
