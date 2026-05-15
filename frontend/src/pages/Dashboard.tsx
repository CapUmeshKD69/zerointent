import { useEffect, useState, useCallback } from 'react';
import { ShieldCheck, ShieldAlert, Hash, Clock, RefreshCcw } from 'lucide-react';
import { format } from 'date-fns';
import { getHealth } from '../api';

interface Attestation {
  id: string;
  commitment: string;
  nullifier: string;
  transaction_hash: string;
  timestamp: number;
}

export default function Dashboard() {
  const [bridgeUp, setBridgeUp] = useState<boolean | null>(null);
  const [total, setTotal] = useState(0);
  const [injections, setInjections] = useState(0);
  const [recent, setRecent] = useState<Attestation[]>([]);
  const [lastRefresh, setLastRefresh] = useState(Date.now());

  const refresh = useCallback(async () => {
    const up = await getHealth();
    setBridgeUp(up);
    // Simulate stats (replace with real API when indexer is built)
    setTotal(prev => prev || 24);
    setInjections(prev => prev || 3);
    setRecent([
      { id: '0xa3f4b7...1234', commitment: '0x04a1c8...9ef2', nullifier: '0x7b2e5f...3d81', transaction_hash: '0x01ab3c...ef99', timestamp: Date.now() - 120000 },
      { id: '0xd9e0f2...5678', commitment: '0x11b3d4...a7c1', nullifier: '0x8c3f6a...2e94', transaction_hash: '0x02cd5e...1177', timestamp: Date.now() - 300000 },
      { id: '0x5c7a9b...9abc', commitment: '0x22e5f6...b8d2', nullifier: '0x9d4a7b...3fa5', transaction_hash: '0x03ef7a...2288', timestamp: Date.now() - 600000 },
      { id: '0x1e3d5f...def0', commitment: '0x33a7b8...c9e3', nullifier: '0xae5b8c...4ab6', transaction_hash: '0x04ab8c...3399', timestamp: Date.now() - 900000 },
      { id: '0x8b2c4e...1111', commitment: '0x44c9da...daf4', nullifier: '0xbf6c9d...5bc7', transaction_hash: '0x05cd9e...44aa', timestamp: Date.now() - 1200000 },
    ]);
    setLastRefresh(Date.now());
  }, []);

  useEffect(() => { refresh(); }, [refresh]);
  useEffect(() => { const id = setInterval(refresh, 5000); return () => clearInterval(id); }, [refresh]);

  return (
    <div className="max-w-5xl">
      {/* Header */}
      <div className="flex items-center justify-between mb-8">
        <div>
          <h1 className="text-2xl font-bold">Dashboard</h1>
          <p className="text-gray-500 text-sm mt-1">Real-time attestation monitoring</p>
        </div>
        <div className="flex items-center gap-3 text-xs text-gray-500">
          <RefreshCcw className="w-3 h-3 animate-spin" />
          Auto-refresh · {format(lastRefresh, 'HH:mm:ss')}
          <span className={`inline-block w-2 h-2 rounded-full ${bridgeUp ? 'bg-green-500' : bridgeUp === false ? 'bg-red-500' : 'bg-yellow-500'}`} />
        </div>
      </div>

      {/* Stats row */}
      <div className="grid grid-cols-3 gap-4 mb-8">
        <StatCard icon={ShieldCheck} label="Total Attestations" value={total} color="text-starknet-light" bg="bg-starknet/10" />
        <StatCard icon={ShieldAlert} label="Injections Detected" value={injections} color="text-red-400" bg="bg-red-500/10" />
        <StatCard icon={Hash} label="Bridge Status" value={bridgeUp ? 'Connected' : 'Offline'} color={bridgeUp ? 'text-green-400' : 'text-red-400'} bg={bridgeUp ? 'bg-green-500/10' : 'bg-red-500/10'} />
      </div>

      {/* Recent attestations table */}
      <div className="bg-gray-800/50 rounded-xl border border-gray-700/50 overflow-hidden">
        <div className="px-6 py-4 border-b border-gray-700/50">
          <h2 className="text-sm font-semibold text-gray-300">Recent Attestations</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-gray-500 text-xs uppercase tracking-wider">
                <th className="text-left px-6 py-3">Notification ID</th>
                <th className="text-left px-6 py-3">Commitment</th>
                <th className="text-left px-6 py-3">TX Hash</th>
                <th className="text-left px-6 py-3">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-gray-700/30">
              {recent.map((a, i) => (
                <tr key={i} className="hover:bg-gray-700/20 transition-colors">
                  <td className="px-6 py-3 font-mono text-starknet-light">{a.id}</td>
                  <td className="px-6 py-3 font-mono text-gray-400">{a.commitment}</td>
                  <td className="px-6 py-3 font-mono text-gray-400">{a.transaction_hash}</td>
                  <td className="px-6 py-3 text-gray-500 flex items-center gap-1">
                    <Clock className="w-3 h-3" />
                    {format(a.timestamp, 'HH:mm:ss')}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

function StatCard({ icon: Icon, label, value, color, bg }: {
  icon: React.ElementType; label: string; value: string | number; color: string; bg: string;
}) {
  return (
    <div className={`card-hover rounded-xl border border-gray-700/50 p-5 ${bg}`}>
      <div className="flex items-center gap-3 mb-3">
        <Icon className={`w-5 h-5 ${color}`} />
        <span className="text-xs text-gray-500 uppercase tracking-wider">{label}</span>
      </div>
      <p className={`text-2xl font-bold ${color}`}>{value}</p>
    </div>
  );
}
