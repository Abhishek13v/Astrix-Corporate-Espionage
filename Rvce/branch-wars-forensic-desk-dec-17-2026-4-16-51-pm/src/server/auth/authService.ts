import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { NextFunction, Request, Response } from 'express';
import type { AuthStatusResponse, AuthUser, UserRole } from '../../types/forensics.ts';

interface StoredUserRecord {
  username: string;
  displayName: string;
  role: UserRole;
  passwordHash: string;
  salt: string;
  active: boolean;
  createdAt: string;
  lastLoginAt?: string;
}

interface AuthStoreData {
  adminPasswordHash?: string;
  adminSalt?: string;
  adminClaimedAt?: string;
  users: StoredUserRecord[];
}

const USERS_FILE = path.resolve(process.cwd(), '.forensic-store', 'users.json');
const ALPHANUMERIC_USERNAME_REGEX = /^[a-zA-Z0-9]{4,24}$/;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;

// Signed session key: reads process.env.SESSION_SECRET with an in-memory randomBytes(32) fallback
const RUNTIME_SESSION_KEY = process.env.SESSION_SECRET?.trim()
  ? Buffer.from(process.env.SESSION_SECRET.trim(), 'utf8')
  : crypto.randomBytes(32);

export interface AuthenticatedRequest extends Request {
  authUser?: AuthUser;
}

function readAuthStore(): AuthStoreData {
  try {
    if (fs.existsSync(USERS_FILE)) {
      const parsed = JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')) as AuthStoreData;
      return {
        adminPasswordHash: parsed.adminPasswordHash,
        adminSalt: parsed.adminSalt,
        adminClaimedAt: parsed.adminClaimedAt,
        users: Array.isArray(parsed.users) ? parsed.users : [],
      };
    }
  } catch {
    // fallback to clean store if unreadable
  }
  return { users: [] };
}

function writeAuthStore(data: AuthStoreData): void {
  fs.mkdirSync(path.dirname(USERS_FILE), { recursive: true });
  fs.writeFileSync(USERS_FILE, JSON.stringify(data, null, 2), 'utf8');
}

function hashPassword(password: string, saltHex?: string): { hashHex: string; saltHex: string } {
  const salt = saltHex ?? crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64);
  return { hashHex: derived.toString('hex'), saltHex: salt };
}

function verifyPassword(password: string, expectedHashHex: string, saltHex: string): boolean {
  const derived = crypto.scryptSync(password, saltHex, 64);
  const expected = Buffer.from(expectedHashHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function safeCompareSecret(provided: string, configured: string): boolean {
  const a = crypto.createHash('sha256').update(provided).digest();
  const b = crypto.createHash('sha256').update(configured).digest();
  return crypto.timingSafeEqual(a, b);
}

export function isEnvAdminConfigured(): boolean {
  return Boolean(process.env.ADMIN_PASSCODE && process.env.ADMIN_PASSCODE.trim().length > 0);
}

export function getAuthStatus(): AuthStatusResponse {
  const store = readAuthStore();
  const envConfigured = isEnvAdminConfigured();
  const claimedConfigured = Boolean(store.adminPasswordHash && store.adminSalt);
  return {
    admin_configured: envConfigured || claimedConfigured,
    admin_source: envConfigured ? 'env' : claimedConfigured ? 'claimed' : 'unclaimed',
    registered_user_count: store.users.length,
  };
}

export function signSessionToken(user: AuthUser): string {
  const payload = {
    username: user.username,
    displayName: user.displayName,
    role: user.role,
    exp: Date.now() + SESSION_TTL_MS,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', RUNTIME_SESSION_KEY).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifySessionToken(token: string): AuthUser | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', RUNTIME_SESSION_KEY).update(encoded).digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as {
      username: string;
      displayName: string;
      role: UserRole;
      exp: number;
    };
    if (!parsed.username || !parsed.role || Date.now() > parsed.exp) {
      return null;
    }
    if (parsed.role === 'user') {
      const store = readAuthStore();
      const rec = store.users.find((u) => u.username.toLowerCase() === parsed.username.toLowerCase());
      if (!rec || !rec.active) return null;
      return {
        username: rec.username,
        displayName: rec.displayName,
        role: rec.role,
        createdAt: rec.createdAt,
      };
    }
    return {
      username: parsed.username,
      displayName: parsed.displayName,
      role: parsed.role,
      createdAt: new Date().toISOString(),
    };
  } catch {
    return null;
  }
}

export function claimInitialAdminPassword(password: string): { token: string; user: AuthUser } {
  if (isEnvAdminConfigured()) {
    throw new Error('Admin passcode is already managed by server configuration.');
  }
  if (typeof password !== 'string' || password.length < 8) {
    throw new Error('Admin password must be at least 8 characters long.');
  }
  const store = readAuthStore();
  if (store.adminPasswordHash && store.adminSalt) {
    throw new Error('Admin credentials have already been claimed. Please sign in.');
  }
  const { hashHex, saltHex } = hashPassword(password);
  store.adminPasswordHash = hashHex;
  store.adminSalt = saltHex;
  store.adminClaimedAt = new Date().toISOString();
  writeAuthStore(store);

  const user: AuthUser = {
    username: 'admin',
    displayName: 'Lead SOC Administrator',
    role: 'admin',
    createdAt: store.adminClaimedAt,
  };
  return { token: signSessionToken(user), user };
}

export function loginAdmin(password: string): { token: string; user: AuthUser } {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('Admin password is required.');
  }
  const envPasscode = process.env.ADMIN_PASSCODE?.trim();
  const store = readAuthStore();

  let valid = false;
  if (envPasscode && envPasscode.length > 0) {
    valid = safeCompareSecret(password, envPasscode);
  } else if (store.adminPasswordHash && store.adminSalt) {
    valid = verifyPassword(password, store.adminPasswordHash, store.adminSalt);
  } else {
    throw new Error('Admin credentials are not set up yet. Complete first-run setup first.');
  }

  if (!valid) {
    throw new Error('Invalid administrator credentials.');
  }

  const user: AuthUser = {
    username: 'admin',
    displayName: 'Lead SOC Administrator',
    role: 'admin',
    createdAt: store.adminClaimedAt ?? new Date().toISOString(),
  };
  return { token: signSessionToken(user), user };
}

export function registerAlphanumericUser(params: {
  username: string;
  password: string;
  displayName?: string;
}): { token: string; user: AuthUser } {
  const username = params.username?.trim() ?? '';
  const password = params.password ?? '';
  const displayName = (params.displayName?.trim() || username).slice(0, 48);

  if (!ALPHANUMERIC_USERNAME_REGEX.test(username)) {
    throw new Error('Username must be 4–24 alphanumeric characters only (letters and numbers, no spaces or symbols).');
  }
  if (username.toLowerCase() === 'admin' || username.toLowerCase() === 'administrator') {
    throw new Error('That username is reserved. Choose a different alphanumeric username.');
  }
  if (typeof password !== 'string' || password.length < 8) {
    throw new Error('Password must be at least 8 characters long.');
  }

  const store = readAuthStore();
  if (store.users.some((u) => u.username.toLowerCase() === username.toLowerCase())) {
    throw new Error(`Username "${username}" is already registered.`);
  }

  const { hashHex, saltHex } = hashPassword(password);
  const now = new Date().toISOString();
  const record: StoredUserRecord = {
    username,
    displayName,
    role: 'user',
    passwordHash: hashHex,
    salt: saltHex,
    active: true,
    createdAt: now,
    lastLoginAt: now,
  };
  store.users.push(record);
  writeAuthStore(store);

  const user: AuthUser = {
    username: record.username,
    displayName: record.displayName,
    role: record.role,
    createdAt: record.createdAt,
  };
  return { token: signSessionToken(user), user };
}

export function loginAlphanumericUser(params: {
  username: string;
  password: string;
}): { token: string; user: AuthUser } {
  const username = params.username?.trim() ?? '';
  const password = params.password ?? '';

  if (!ALPHANUMERIC_USERNAME_REGEX.test(username)) {
    throw new Error('Enter a valid 4–24 character alphanumeric username.');
  }
  if (!password) {
    throw new Error('Password is required.');
  }

  const store = readAuthStore();
  const rec = store.users.find((u) => u.username.toLowerCase() === username.toLowerCase());
  if (!rec || !verifyPassword(password, rec.passwordHash, rec.salt)) {
    throw new Error('Invalid username or password.');
  }
  if (!rec.active) {
    throw new Error('This investigator account has been suspended by an administrator.');
  }

  rec.lastLoginAt = new Date().toISOString();
  writeAuthStore(store);

  const user: AuthUser = {
    username: rec.username,
    displayName: rec.displayName,
    role: rec.role,
    createdAt: rec.createdAt,
  };
  return { token: signSessionToken(user), user };
}

export function listInvestigatorUsers(): Array<Omit<StoredUserRecord, 'passwordHash' | 'salt'>> {
  const store = readAuthStore();
  return store.users.map(({ passwordHash: _ph, salt: _s, ...rest }) => rest);
}

export function setInvestigatorUserActive(
  username: string,
  active: boolean
): Array<Omit<StoredUserRecord, 'passwordHash' | 'salt'>> {
  const store = readAuthStore();
  const target = store.users.find((u) => u.username.toLowerCase() === username.toLowerCase());
  if (!target) {
    throw new Error(`User "${username}" not found.`);
  }
  target.active = active;
  writeAuthStore(store);
  return listInvestigatorUsers();
}

export function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Authentication required. Sign in to access forensic workspaces.' });
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  const user = verifySessionToken(token);
  if (!user) {
    res.status(401).json({ error: 'Session expired or invalid. Please sign in again.' });
    return;
  }
  req.authUser = user;
  next();
}

export function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  if (!req.authUser || req.authUser.role !== 'admin') {
    res.status(403).json({ error: 'Administrator role required for this action.' });
    return;
  }
  next();
}
