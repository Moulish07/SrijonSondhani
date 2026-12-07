import { useEffect, useState } from 'react';
import {
  Cake,
  FolderKanban,
  LayoutDashboard,
  LogIn,
  LogOut,
  Menu,
  SlidersHorizontal,
  UserCheck,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import { Link, NavLink, useLocation, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext.jsx';

export function Layout({ children }) {
  const { user, isAdmin, signOut } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const isMembersActive =
    location.pathname === '/admin/members' ||
    location.pathname.startsWith('/admin/members/');

  const isCategoriesActive =
    location.pathname === '/admin/categories' ||
    location.pathname.startsWith('/admin/categories/');

  useEffect(() => {
    setMobileMenuOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    if (!mobileMenuOpen) return undefined;
    function onKeyDown(event) {
      if (event.key === 'Escape') {
        setMobileMenuOpen(false);
      }
    }
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  async function handleSignOut() {
    setMobileMenuOpen(false);
    await signOut();
    navigate('/login');
  }

  return (
    <div className="app-shell">
      <header className="site-header">
        <div className="header-inner">
          <Link to="/" className="brand-link">
            <span className="brand-bengali">সৃজন সন্ধানী</span>
            <span className="brand-english">
              Srijon Sondhani · Members Portal
            </span>
          </Link>

          <nav className="header-nav" aria-label="Primary navigation">
            <NavLink
              to="/register"
              className={({ isActive }) =>
                `nav-link ${isActive || location.pathname === '/' ? 'is-active' : ''}`
              }
            >
              Register
            </NavLink>

            {user && !isAdmin && (
              <NavLink
                to="/member"
                className={({ isActive }) =>
                  `nav-link ${isActive ? 'is-active' : ''}`
                }
              >
                My Membership
              </NavLink>
            )}

            {isAdmin && (
              <NavLink
                to="/admin/dashboard"
                className={() =>
                  `nav-link ${
                    location.pathname.startsWith('/admin') ? 'is-active' : ''
                  }`
                }
              >
                Dashboard
              </NavLink>
            )}

            {user ? (
              <>
                <span className="nav-user-pill" title={user.email}>
                  {user.email}
                </span>
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="btn btn-secondary btn-sm"
                >
                  <LogOut size={14} />
                  Sign out
                </button>
              </>
            ) : (
              <NavLink
                to="/login"
                className={({ isActive }) =>
                  `nav-link ${isActive ? 'is-active' : ''}`
                }
              >
                Sign in
              </NavLink>
            )}
          </nav>

          <button
            type="button"
            className="mobile-menu-toggle"
            aria-expanded={mobileMenuOpen}
            aria-controls="mobile-nav-drawer"
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            onClick={() => setMobileMenuOpen((prev) => !prev)}
          >
            {mobileMenuOpen ? <X size={20} /> : <Menu size={20} />}
          </button>
        </div>

        <nav
          id="mobile-nav-drawer"
          className={`mobile-nav-drawer ${mobileMenuOpen ? 'is-open' : ''}`}
          aria-label="Mobile navigation"
        >
          <div className="mobile-nav-list">
            <NavLink
              to="/register"
              className={({ isActive }) =>
                `mobile-nav-item ${isActive || location.pathname === '/' ? 'is-active' : ''}`
              }
            >
              <UserPlus size={16} />
              Register
            </NavLink>

            {user && !isAdmin && (
              <NavLink
                to="/member"
                className={({ isActive }) =>
                  `mobile-nav-item ${isActive ? 'is-active' : ''}`
                }
              >
                <UserCheck size={16} />
                My Membership
              </NavLink>
            )}

            {isAdmin && (
              <>
                <div className="mobile-nav-section-title">Administration</div>
                <NavLink
                  to="/admin/dashboard"
                  className={({ isActive }) =>
                    `mobile-nav-item ${isActive ? 'is-active' : ''}`
                  }
                >
                  <LayoutDashboard size={16} />
                  Overview
                </NavLink>

                <NavLink
                  to="/admin/members"
                  className={`mobile-nav-item ${isMembersActive ? 'is-active' : ''}`}
                >
                  <Users size={16} />
                  All Members
                </NavLink>

                <NavLink
                  to="/admin/categories"
                  className={`mobile-nav-item ${isCategoriesActive ? 'is-active' : ''}`}
                >
                  <FolderKanban size={16} />
                  Member Categories
                </NavLink>

                <NavLink
                  to="/admin/manage-categories"
                  className={({ isActive }) =>
                    `mobile-nav-item ${isActive ? 'is-active' : ''}`
                  }
                >
                  <SlidersHorizontal size={16} />
                  Manage Categories
                </NavLink>

                <NavLink
                  to="/admin/birthdays"
                  className={({ isActive }) =>
                    `mobile-nav-item ${isActive ? 'is-active' : ''}`
                  }
                >
                  <Cake size={16} />
                  Birthdays
                </NavLink>
              </>
            )}

            <hr className="mobile-nav-divider" />

            {user ? (
              <>
                <div className="mobile-nav-user">{user.email}</div>
                <button
                  type="button"
                  onClick={handleSignOut}
                  className="mobile-nav-item admin-nav-logout"
                >
                  <LogOut size={16} />
                  Logout
                </button>
              </>
            ) : (
              <NavLink
                to="/login"
                className={({ isActive }) =>
                  `mobile-nav-item ${isActive ? 'is-active' : ''}`
                }
              >
                <LogIn size={16} />
                Sign in
              </NavLink>
            )}
          </div>
        </nav>
      </header>

      <main className="main-content">{children}</main>

      <footer className="site-footer">
        সৃজন সন্ধানী (Srijon Sondhani) · Literary &amp; Creative Society
      </footer>
    </div>
  );
}
