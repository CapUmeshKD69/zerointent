import { useState } from 'react';
import { Search, ShieldCheck, ShieldAlert, Info, ExternalLink } from 'lucide-react';
import { checkAttestation, AttestationResult } from '../api';

export default function Detector() {
  const [hash, setHash] = useState('');
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<AttestationResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleCheck = async () => {
    if (!hash.trim()) return;
    setLoading(true);
    setResult(null);
    setError(null);
    try {
      const r = await checkAttestation(hash.trim());
      setResult(r);
    } catch (e: any) {
      setError(e.message || 'Failed to check attestation');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="max-w-2xl">
      <h1 className="text-2xl font-bold mb-2">Injection Detector</h1>
      <p className="text-gray-500 text-sm mb-8">
        Check whether a notification interaction was initiated by a human or injected by malware.
      </p>

      {/* Input */}
      <div className="flex gap-3 mb-6">
        <div className="flex-1 relative">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500" />
          <input
            id="notification-hash-input"
            type="text"
            placeholder="Enter notification ID hash (0x...)"
            value={hash}
            onChange={e => setHash(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && handleCheck()}
            className="w-full pl-10 pr-4 py-3 bg-gray-800 border border-gray-700 rounded-xl text-sm font-mono focus:border-starknet focus:ring-1 focus:ring-starknet outline-none transition-colors placeholder-gray-600"
          />
        </div>
        <button
          id="check-button"
          onClick={handleCheck}
          disabled={loading || !hash.trim()}
          className="px-6 py-3 bg-starknet hover:bg-starknet-dark disabled:opacity-40 rounded-xl text-sm font-semibold transition-colors"
        >
          {loading ? 'Checking...' : 'Check'}
        </button>
      </div>

      {/* Result card — GREEN */}
      {result?.success && (
        <div className="rounded-xl border-2 border-green-500/50 bg-green-500/10 p-6 mb-6 animate-in">
          <div className="flex items-center gap-3 mb-4">
            <ShieldCheck className="w-8 h-8 text-green-400" />
            <div>
              <h2 className="text-lg font-bold text-green-300">✅ Human Origin Verified</h2>
              <p className="text-green-400/70 text-sm">This notification was tapped by a real human.</p>
            </div>
          </div>
          <div className="space-y-2 text-sm font-mono bg-gray-900/50 rounded-lg p-4">
            <Row label="Commitment" value={result.commitment} />
            <Row label="Nullifier" value={result.nullifier} />
            {result.transaction_hash && <Row label="TX Hash" value={result.transaction_hash} />}
          </div>
        </div>
      )}

      {/* Result card — RED */}
      {result && !result.success && (
        <div className="rounded-xl border-2 border-red-500/50 bg-red-500/10 p-6 mb-6 animate-in">
          <div className="flex items-center gap-3 mb-4">
            <ShieldAlert className="w-8 h-8 text-red-400" />
            <div>
              <h2 className="text-lg font-bold text-red-300">🚨 Injection Detected</h2>
              <p className="text-red-400/70 text-sm">No human-origin attestation exists for this notification.</p>
            </div>
          </div>
          <p className="text-red-300/80 text-sm">{result.error}</p>
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-yellow-500/30 bg-yellow-500/10 p-4 mb-6 text-yellow-300 text-sm">
          {error}
        </div>
      )}

      {/* Explanation */}
      <div className="rounded-xl border border-gray-700/50 bg-gray-800/30 p-6">
        <div className="flex items-center gap-2 mb-4">
          <Info className="w-4 h-4 text-starknet-light" />
          <h3 className="text-sm font-semibold text-gray-300">How the Starknet check works</h3>
        </div>
        <ol className="space-y-3 text-sm text-gray-400">
          <li className="flex gap-3">
            <span className="w-6 h-6 rounded-full bg-starknet/20 text-starknet-light flex items-center justify-center text-xs font-bold shrink-0">1</span>
            <span>The notification ID hash is sent to the bridge server, which queries the <strong className="text-gray-300">AttestationRegistry</strong> contract on Starknet Sepolia.</span>
          </li>
          <li className="flex gap-3">
            <span className="w-6 h-6 rounded-full bg-starknet/20 text-starknet-light flex items-center justify-center text-xs font-bold shrink-0">2</span>
            <span>The contract checks its <code className="text-starknet-light bg-starknet/10 px-1 rounded">attestations</code> storage map for a record matching the hash.</span>
          </li>
          <li className="flex gap-3">
            <span className="w-6 h-6 rounded-full bg-starknet/20 text-starknet-light flex items-center justify-center text-xs font-bold shrink-0">3</span>
            <span>If an attestation exists → a human physically tapped the reply button, generating a hardware-signed ZK proof that was posted on-chain.</span>
          </li>
          <li className="flex gap-3">
            <span className="w-6 h-6 rounded-full bg-starknet/20 text-starknet-light flex items-center justify-center text-xs font-bold shrink-0">4</span>
            <span>If <strong className="text-red-400">no attestation exists</strong> → the reply was likely triggered by a silent <code className="text-red-400 bg-red-500/10 px-1 rounded">PendingIntent</code> injection. No human was near the screen.</span>
          </li>
        </ol>
        <a href="https://docs.starknet.io/" target="_blank" rel="noopener" className="inline-flex items-center gap-1 mt-4 text-xs text-starknet-light hover:underline">
          Learn about Starknet <ExternalLink className="w-3 h-3" />
        </a>
      </div>
    </div>
  );
}

function Row({ label, value }: { label: string; value: string | null }) {
  if (!value) return null;
  return (
    <div className="flex">
      <span className="text-gray-500 w-28 shrink-0">{label}:</span>
      <span className="text-gray-300 truncate">{value}</span>
    </div>
  );
}
