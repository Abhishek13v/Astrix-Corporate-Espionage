import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { EvidenceArtifact, ForensicEvent, SourceType } from '../../types/forensics.ts';

const STORE_DIR = path.resolve(process.cwd(), '.forensic-store', 'artifacts');

export function ensureArtifactStore(): void {
  fs.mkdirSync(STORE_DIR, { recursive: true });
}

export function computeSha256(content: string | Buffer): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

export function writeReadOnlyArtifact(filename: string, sha256: string, content: string): string {
  ensureArtifactStore();
  const safeName = filename.replace(/[^a-zA-Z0-9._-]/g, '_');
  const destPath = path.join(STORE_DIR, `${sha256.slice(0, 12)}_${safeName}`);
  if (fs.existsSync(destPath)) {
    try {
      fs.chmodSync(destPath, 0o644);
    } catch {
      // ignore chmod errors on restricted filesystems
    }
  }
  fs.writeFileSync(destPath, content, 'utf8');
  try {
    fs.chmodSync(destPath, 0o444);
  } catch {
    // ignore chmod errors
  }
  return path.relative(process.cwd(), destPath);
}

export function verifyArtifactFileHash(artifact: EvidenceArtifact): boolean {
  const fullPath = path.resolve(process.cwd(), artifact.read_only_path);
  if (!fs.existsSync(fullPath)) {
    return false;
  }
  const diskBytes = fs.readFileSync(fullPath);
  const currentHash = computeSha256(diskBytes);
  return currentHash === artifact.sha256;
}

export function simulateArtifactTamperOnDisk(artifact: EvidenceArtifact): void {
  const fullPath = path.resolve(process.cwd(), artifact.read_only_path);
  if (!fs.existsSync(fullPath)) {
    throw new Error('Artifact file missing from read-only store.');
  }
  try {
    fs.chmodSync(fullPath, 0o644);
  } catch {
    // ignore chmod restrictions
  }
  const current = fs.readFileSync(fullPath, 'utf8');
  fs.writeFileSync(fullPath, `${current}\n# TAMPERED_BYTE_INJECTION`, 'utf8');
}

export function restoreArtifactOnDisk(artifact: EvidenceArtifact, originalContent: string): void {
  const fullPath = path.resolve(process.cwd(), artifact.read_only_path);
  try {
    fs.chmodSync(fullPath, 0o644);
  } catch {
    // ignore chmod restrictions
  }
  fs.writeFileSync(fullPath, originalContent, 'utf8');
  try {
    fs.chmodSync(fullPath, 0o444);
  } catch {
    // ignore chmod restrictions
  }
}

function inferSourceType(filename: string, hint?: SourceType | 'mixed'): SourceType {
  if (hint && hint !== 'mixed') return hint;
  const lower = filename.toLowerCase();
  if (lower.includes('email') || lower.includes('mail') || lower.endsWith('.eml')) return 'email';
  if (lower.includes('auth') || lower.includes('vpn') || lower.includes('login')) return 'auth';
  if (lower.includes('net') || lower.includes('proxy') || lower.includes('flow')) return 'network';
  if (lower.includes('file') || lower.includes('internal') || lower.includes('audit')) return 'file_activity';
  return 'file_activity';
}

function parseCsvLine(line: string): string[] {
  const result: string[] = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const char = line[i];
    if (char === '"') {
      inQuotes = !inQuotes;
    } else if (char === ',' && !inQuotes) {
      result.push(current.trim());
      current = '';
    } else {
      current += char;
    }
  }
  result.push(current.trim());
  return result;
}

function normalizeRecord(
  raw: Record<string, unknown>,
  artifactId: string,
  index: number,
  defaultSource: SourceType
): ForensicEvent {
  const str = (key: string, fallback = ''): string => {
    const v = raw[key];
    return typeof v === 'string' ? v.trim() : v !== undefined && v !== null ? String(v) : fallback;
  };
  const num = (key: string): number | undefined => {
    const v = raw[key];
    if (typeof v === 'number' && !Number.isNaN(v)) return v;
    if (typeof v === 'string' && v.trim() !== '' && !Number.isNaN(Number(v))) return Number(v);
    return undefined;
  };

  const sourceCandidate = str('source_type', defaultSource) as SourceType;
  const source_type: SourceType =
    sourceCandidate === 'email' ||
    sourceCandidate === 'auth' ||
    sourceCandidate === 'network' ||
    sourceCandidate === 'file_activity'
      ? sourceCandidate
      : defaultSource;

  const timestamp =
    str('timestamp') || str('time') || str('date') || new Date(Date.now() - index * 60000).toISOString();
  const actor_user =
    str('actor_user') || str('user') || str('employee') || str('sender') || 'unknown.user';
  const actor_ip = str('actor_ip') || str('ip') || str('src_ip') || '10.20.0.1';
  const target_resource =
    str('target_resource') ||
    str('resource') ||
    str('recipient') ||
    str('dest_domain') ||
    str('file') ||
    'unknown-resource';
  const action = str('action') || str('event_type') || str('method') || 'ACTIVITY';

  const riskFlagsRaw = raw['risk_flags'];
  const risk_flags = Array.isArray(riskFlagsRaw)
    ? riskFlagsRaw.map((x) => String(x))
    : typeof riskFlagsRaw === 'string' && riskFlagsRaw.length > 0
      ? riskFlagsRaw.split(';').map((s) => s.trim())
      : [];

  return {
    event_id: str('event_id') || `EVT-${artifactId.slice(-4)}-${String(index + 1).padStart(3, '0')}`,
    artifact_id: artifactId,
    timestamp,
    actor_user,
    actor_ip,
    source_type,
    target_resource,
    action,
    payload: {
      summary:
        str('summary') ||
        str('subject') ||
        `${action} on ${target_resource} by ${actor_user}`,
      bytes: num('bytes') ?? num('bytes_out') ?? num('size_bytes'),
      department: str('department') || undefined,
      device_id: str('device_id') || str('host') || undefined,
      subject: str('subject') || undefined,
      recipient: str('recipient') || str('to') || undefined,
      sender: str('sender') || str('from') || undefined,
      status: str('status') || undefined,
      location: str('location') || undefined,
      attachment: str('attachment') || undefined,
      raw_snippet: JSON.stringify(raw).slice(0, 320),
    },
    risk_flags,
  };
}

export function ingestAndNormalizeArtifact(params: {
  filename: string;
  content: string;
  sourceHint?: SourceType | 'mixed';
}): { artifact: EvidenceArtifact; events: ForensicEvent[] } {
  const { filename, content, sourceHint } = params;
  const sha256 = computeSha256(content);
  const artifact_id = `ART-${sha256.slice(0, 8).toUpperCase()}`;
  const read_only_path = writeReadOnlyArtifact(filename, sha256, content);
  const defaultSource = inferSourceType(filename, sourceHint);
  const trimmed = content.trim();
  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const records: Record<string, unknown>[] = [];

  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        for (const item of parsed) {
          if (item && typeof item === 'object') {
            records.push(item as Record<string, unknown>);
          }
        }
      }
    } catch {
      // fall through to line parser
    }
  } else if (trimmed.startsWith('{')) {
    try {
      const single = JSON.parse(trimmed);
      if (single && typeof single === 'object') {
        if (Array.isArray((single as { events?: unknown[] }).events)) {
          for (const item of (single as { events: unknown[] }).events) {
            if (item && typeof item === 'object') records.push(item as Record<string, unknown>);
          }
        } else {
          records.push(single as Record<string, unknown>);
        }
      }
    } catch {
      // NDJSON
      for (const line of lines) {
        try {
          const obj = JSON.parse(line);
          if (obj && typeof obj === 'object') records.push(obj as Record<string, unknown>);
        } catch {
          // ignore malformed line
        }
      }
    }
  }

  // CSV parser
  if (records.length === 0 && lines.length >= 2 && lines[0].includes(',')) {
    const headers = parseCsvLine(lines[0]).map((h) => h.toLowerCase());
    for (let i = 1; i < lines.length; i += 1) {
      const vals = parseCsvLine(lines[i]);
      const obj: Record<string, unknown> = {};
      headers.forEach((h, idx) => {
        obj[h] = vals[idx] ?? '';
      });
      records.push(obj);
    }
  }

  // EML / Plain Email Dump parser
  if (records.length === 0 && (filename.toLowerCase().endsWith('.eml') || /From:\s/i.test(trimmed))) {
    const fromMatch = trimmed.match(/^From:\s*(.+)$/im);
    const toMatch = trimmed.match(/^To:\s*(.+)$/im);
    const subjectMatch = trimmed.match(/^Subject:\s*(.+)$/im);
    const dateMatch = trimmed.match(/^Date:\s*(.+)$/im);
    const bodyParts = trimmed.split(/\r?\n\r?\n/);
    const body = bodyParts.slice(1).join(' ').trim();
    const senderRaw = fromMatch?.[1]?.trim() || 'unknown@dundermifflin.local';
    const actorMatch = senderRaw.match(/([a-z]+\.[a-z]+)/i);
    records.push({
      timestamp: dateMatch ? new Date(dateMatch[1]).toISOString() : new Date().toISOString(),
      actor_user: actorMatch ? actorMatch[1].toLowerCase() : senderRaw,
      actor_ip: '10.24.8.19',
      source_type: 'email',
      target_resource: toMatch?.[1]?.trim() || 'external-recipient',
      action: 'EMAIL_SENT',
      sender: senderRaw,
      recipient: toMatch?.[1]?.trim() || '',
      subject: subjectMatch?.[1]?.trim() || '(No Subject)',
      summary: body.slice(0, 260) || subjectMatch?.[1]?.trim() || 'Email message',
    });
  }

  // Generic syslog / text line fallback
  if (records.length === 0) {
    lines.forEach((line) => {
      const isoMatch = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[^\s]*/);
      const ipMatch = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
      const userMatch = line.match(/\b([a-z]\.[a-z]{2,})\b/i);
      records.push({
        timestamp: isoMatch?.[0] || new Date().toISOString(),
        actor_user: userMatch?.[1]?.toLowerCase() || 'unknown.user',
        actor_ip: ipMatch?.[0] || '10.20.0.99',
        source_type: defaultSource,
        target_resource: filename,
        action: 'RAW_LOG_EVENT',
        summary: line.slice(0, 240),
      });
    });
  }

  const events = records.map((rec, idx) => normalizeRecord(rec, artifact_id, idx, defaultSource));

  const artifact: EvidenceArtifact = {
    artifact_id,
    filename,
    source_type: sourceHint || defaultSource,
    size_bytes: Buffer.byteLength(content, 'utf8'),
    raw_line_count: lines.length,
    normalized_event_count: events.length,
    sha256,
    verified: true,
    ingested_at: new Date().toISOString(),
    read_only_path,
    raw_content_preview: lines.slice(0, 8).join('\n'),
  };

  return { artifact, events };
}
