import axios from 'axios';

const API = axios.create({ baseURL: 'http://localhost:3000' });

export interface AttestationResult {
  success: boolean;
  commitment: string | null;
  nullifier: string | null;
  transaction_hash: string | null;
  error: string | null;
  timestamp?: number;
}

export async function checkAttestation(hash: string): Promise<AttestationResult> {
  const { data } = await API.get<AttestationResult>(`/check/${hash}`);
  return data;
}

export async function getHealth(): Promise<boolean> {
  try { await API.get('/api/v1/health'); return true; } catch { return false; }
}
