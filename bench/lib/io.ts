import { mkdirSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { CKKS_CONFIG } from './config.js';

export const RESULTS_DIR = fileURLToPath(new URL('../results', import.meta.url));

export interface MachineMetadata {
  recorded_at: string;
  platform: string;
  arch: string;
  os_release: string;
  cpu_model: string;
  cpu_cores: number;
  total_memory_gib: number;
  node_version: string;
  library: typeof CKKS_CONFIG.library;
  percentile_method: string;
}

export function getMachineMetadata(): MachineMetadata {
  const cpus = os.cpus();
  return {
    recorded_at: new Date().toISOString(),
    platform: os.platform(),
    arch: os.arch(),
    os_release: os.release(),
    cpu_model: cpus[0]?.model ?? 'unknown',
    cpu_cores: cpus.length,
    total_memory_gib: Number((os.totalmem() / 1024 ** 3).toFixed(2)),
    node_version: process.version,
    library: CKKS_CONFIG.library,
    percentile_method: 'nearest-rank (ceil(0.95 * n), 1-based)',
  };
}

function escapeCsvCell(value: unknown): string {
  const text = value === null || value === undefined ? '' : String(value);
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

export function writeCsv(filePath: string, headers: readonly string[], rows: readonly (readonly unknown[])[]): void {
  mkdirSync(path.dirname(filePath), { recursive: true });
  const lines = [
    headers.map(escapeCsvCell).join(','),
    ...rows.map((row) => row.map(escapeCsvCell).join(',')),
  ];
  writeFileSync(filePath, `${lines.join('\n')}\n`, 'utf8');
}

export function writeJson(filePath: string, data: unknown): void {
  mkdirSync(path.dirname(filePath), { recursive: true });
  writeFileSync(filePath, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
}
