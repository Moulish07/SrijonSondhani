import {
  Cake,
  FolderKanban,
  LayoutDashboard,
  LogOut,
  SlidersHorizontal,
  Users,
} from 'lucide-react';
import { NavLink, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext.jsx';

export function AdminLayout({ children }) {
  const { signOut } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const isMembersActive =
    location.pathname === '/admin/members' ||
    location.pathname.startsWith('/admin/members/');

  const isCategoriesActive =
    location.pathname === '/admin/categories' ||
    location.pathname.startsWith('/admin/categories/');

  async function handleLogout() {
    await signOut();
    navigate('/login');
  }

  return (
    <div className="admin-shell">
      <aside className="admin-sidebar" aria-label="Administrator navigation">
        <div className="admin-sidebar-label">Administration</div>
        <nav className="admin-sidebar-nav">
          <NavLink
            to="/admin/dashboard"
            className={({ isActive }) =>
              `admin-nav-link ${isActive ? 'is-active' : ''}`
            }
          >
            <LayoutDashboard size={16} />
            Overview
          </NavLink>

          <NavLink
            to="/admin/members"
            className={`admin-nav-link ${isMembersActive ? 'is-active' : ''}`}
          >
            <Users size={16} />
            All Members
          </NavLink>

          <NavLink
            to="/admin/categories"
            className={`admin-nav-link ${isCategoriesActive ? 'is-active' : ''}`}
          >
            <FolderKanban size={16} />
            Member Categories
          </NavLink>

          <NavLink
            to="/admin/manage-categories"
            className={({ isActive }) =>
              `admin-nav-link ${isActive ? 'is-active' : ''}`
            }
          >
            <SlidersHorizontal size={16} />
            Manage Categories
          </NavLink>

          <NavLink
            to="/admin/birthdays"
            className={({ isActive }) =>
              `admin-nav-link ${isActive ? 'is-active' : ''}`
            }
          >
            <Cake size={16} />
            Birthdays
          </NavLink>

          <hr className="admin-sidebar-divider" />

          <button
            type="button"
            className="admin-nav-link admin-nav-logout"
            onClick={handleLogout}
          >
            <LogOut size={16} />
            Logout
          </button>
        </nav>
      </aside>

      <div className="admin-main">{children}</div>
    </div>
  );
}
