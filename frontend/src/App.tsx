import { BrowserRouter, Routes, Route, NavLink } from 'react-router-dom';
import { Shield, LayoutDashboard, Search, BookOpen, Swords } from 'lucide-react';
import Dashboard from './pages/Dashboard';
import Detector from './pages/Detector';
import HowItWorks from './pages/HowItWorks';
import ExploitDemo from './pages/ExploitDemo';

const links = [
  { to: '/', label: 'Dashboard', icon: LayoutDashboard },
  { to: '/detect', label: 'Detector', icon: Search },
  { to: '/how', label: 'How It Works', icon: BookOpen },
  { to: '/exploit', label: 'Exploit Demo', icon: Swords },
];

export default function App() {
  return (
    <BrowserRouter>
      <div className="flex min-h-screen">
        {/* Sidebar */}
        <aside className="w-64 bg-gray-950 border-r border-gray-800 flex flex-col">
          <div className="p-6 flex items-center gap-3">
            <Shield className="w-8 h-8 text-starknet" />
            <div>
              <h1 className="text-lg font-bold tracking-tight">ZeroIntent</h1>
              <p className="text-xs text-gray-500">Starknet Attestation</p>
            </div>
          </div>
          <nav className="flex-1 px-3 space-y-1">
            {links.map(({ to, label, icon: Icon }) => (
              <NavLink
                key={to}
                to={to}
                end={to === '/'}
                className={({ isActive }) =>
                  `flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors ${
                    isActive
                      ? 'bg-starknet/20 text-starknet-light'
                      : 'text-gray-400 hover:text-gray-200 hover:bg-gray-800'
                  }`
                }
              >
                <Icon className="w-4 h-4" />
                {label}
              </NavLink>
            ))}
          </nav>
          <div className="p-4 mx-3 mb-4 rounded-lg bg-gray-800/50 text-xs text-gray-500">
            <p>Bridge: <span className="text-gray-300">localhost:3000</span></p>
            <p>Network: <span className="text-starknet-light">Sepolia</span></p>
          </div>
        </aside>

        {/* Main content */}
        <main className="flex-1 overflow-y-auto p-8">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/detect" element={<Detector />} />
            <Route path="/how" element={<HowItWorks />} />
            <Route path="/exploit" element={<ExploitDemo />} />
          </Routes>
        </main>
      </div>
    </BrowserRouter>
  );
}
