import { Fingerprint, Key, Lock, Globe, CheckCircle, ArrowRight, Smartphone } from 'lucide-react';

const steps = [
  { icon: Fingerprint, title: 'Touch Event', desc: 'onMotionEvent() captures raw (x,y) coordinates.', color: 'text-blue-400', bg: 'bg-blue-500/10', border: 'border-blue-500/30' },
  { icon: Smartphone, title: 'AccessibilityService', desc: 'Correlates touch to button bounds within 200ms.', color: 'text-cyan-400', bg: 'bg-cyan-500/10', border: 'border-cyan-500/30' },
  { icon: Key, title: 'Hardware Keystore', desc: 'Signs with TEE/StrongBox EC P-256 key.', color: 'text-yellow-400', bg: 'bg-yellow-500/10', border: 'border-yellow-500/30' },
  { icon: Lock, title: 'ZK Proof', desc: 'Poseidon commitment + nullifier computed.', color: 'text-starknet-light', bg: 'bg-starknet/10', border: 'border-starknet/30' },
  { icon: Globe, title: 'Starknet Registry', desc: 'post_attestation() with replay protection.', color: 'text-purple-400', bg: 'bg-purple-500/10', border: 'border-purple-500/30' },
  { icon: CheckCircle, title: 'Verification', desc: 'prove_non_membership() detects injection.', color: 'text-green-400', bg: 'bg-green-500/10', border: 'border-green-500/30' },
];

export default function HowItWorks() {
  return (
    <div className="max-w-3xl">
      <h1 className="text-2xl font-bold mb-2">How It Works</h1>
      <p className="text-gray-500 text-sm mb-10">End-to-end flow from screen tap to on-chain attestation.</p>
      <div className="space-y-4">
        {steps.map((s, i) => (
          <div key={i} className="flex items-start gap-4">
            <div className="flex flex-col items-center">
              <div className={`w-12 h-12 rounded-xl ${s.bg} border ${s.border} flex items-center justify-center`}>
                <s.icon className={`w-6 h-6 ${s.color}`} />
              </div>
              {i < steps.length - 1 && <div className="w-px h-8 bg-gray-700/50 my-1"><ArrowRight className="w-3 h-3 text-gray-600 rotate-90 -ml-1 mt-2" /></div>}
            </div>
            <div className={`flex-1 rounded-xl ${s.bg} border ${s.border} p-5 card-hover`}>
              <span className="text-xs text-gray-600 font-mono">STEP {i + 1}</span>
              <h3 className={`font-semibold ${s.color} mt-1`}>{s.title}</h3>
              <p className="text-sm text-gray-400 mt-1">{s.desc}</p>
            </div>
          </div>
        ))}
      </div>
      <div className="mt-10 rounded-xl border border-gray-700/50 bg-gray-800/30 p-6">
        <h3 className="text-sm font-semibold text-gray-300 mb-3">Security Properties</h3>
        <div className="grid grid-cols-2 gap-4 text-sm">
          {[
            ['Soundness', 'Forged proofs cannot pass verification.'],
            ['Zero-Knowledge', 'Raw coordinates never leave the device.'],
            ['Device Binding', 'TEE key is non-exportable.'],
            ['Replay Protection', 'Nullifier consumed once on-chain.'],
          ].map(([l, d]) => (
            <div key={l} className="p-3 rounded-lg bg-gray-900/50">
              <span className="text-starknet-light font-medium">{l}</span>
              <p className="text-gray-500 text-xs mt-1">{d}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
