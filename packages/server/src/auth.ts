import { createHash, randomBytes } from 'node:crypto';
import { ROLES, type Role } from '@depcheck/sdk/client';
import { and, eq, gt, isNull, lt, or, sql } from 'drizzle-orm';
import type { Database } from './database.js';
import { HttpError } from './errors.js';
import { organizations, sessions, tokens } from './schema.js';

export const SESSION_COOKIE = 'depcheck_session';
export const SESSION_DAYS = 7;

export interface Principal {
  organizationId: string;
  organizationName: string;
  tokenId: string;
  tokenName: string;
  role: Role;
}

/** Tokens are 256 random bits, so a plain hash is enough to protect them. */
export const hashSecret = (secret: string): string =>
  createHash('sha256').update(secret).digest('hex');
export const newToken = (): string => `dck_${randomBytes(32).toString('base64url')}`;

export function requireRole(principal: Principal, role: Role): void {
  if (ROLES.indexOf(principal.role) < ROLES.indexOf(role)) {
    throw new HttpError(403, 'FORBIDDEN', `This needs a token with the ${role} role`);
  }
}

const columns = {
  organizationId: organizations.id,
  organizationName: organizations.name,
  tokenId: tokens.id,
  tokenName: tokens.name,
  role: tokens.role,
};
const unexpired = () => or(isNull(tokens.expiresAt), gt(tokens.expiresAt, sql`now()`));

export async function authenticateToken(db: Database, token: string): Promise<Principal | null> {
  const [found] = await db
    .select(columns)
    .from(tokens)
    .innerJoin(organizations, eq(organizations.id, tokens.organizationId))
    .where(and(eq(tokens.hash, hashSecret(token)), unexpired()));
  if (!found) return null;
  // At most one write per minute and token.
  await db
    .update(tokens)
    .set({ lastUsedAt: sql`now()` })
    .where(
      and(
        eq(tokens.id, found.tokenId),
        or(isNull(tokens.lastUsedAt), lt(tokens.lastUsedAt, sql`now() - interval '1 minute'`)),
      ),
    );
  return found;
}

export async function authenticateSession(db: Database, id: string): Promise<Principal | null> {
  const [found] = await db
    .select(columns)
    .from(sessions)
    .innerJoin(tokens, eq(tokens.id, sessions.tokenId))
    .innerJoin(organizations, eq(organizations.id, tokens.organizationId))
    .where(and(eq(sessions.hash, hashSecret(id)), gt(sessions.expiresAt, sql`now()`), unexpired()));
  return found ?? null;
}

export async function createSession(db: Database, principal: Principal): Promise<string> {
  const id = randomBytes(32).toString('base64url');
  await db.delete(sessions).where(lt(sessions.expiresAt, sql`now()`));
  await db.insert(sessions).values({
    hash: hashSecret(id),
    tokenId: principal.tokenId,
    expiresAt: new Date(Date.now() + SESSION_DAYS * 86_400_000),
  });
  return id;
}

/**
 * Creates an organisation with an admin token. Returns the token, which
 * cannot be recovered later.
 */
export async function createOrganization(
  db: Database,
  name: string,
  token = newToken(),
): Promise<{ organizationId: string; token: string }> {
  return db.transaction(async (tx) => {
    const [organization] = await tx.insert(organizations).values({ name }).returning();
    await tx.insert(tokens).values({
      organizationId: organization!.id,
      name: 'Initial admin token',
      hash: hashSecret(token),
      role: 'admin',
    });
    return { organizationId: organization!.id, token };
  });
}

/** Sets up the first organisation of a new installation. */
export async function bootstrap(
  db: Database,
  name: string,
  token: string | undefined,
): Promise<string | null> {
  const created = await db.transaction(async (tx) => {
    await tx.execute(sql`select pg_advisory_xact_lock(727402)`);
    const [existing] = await tx.select({ id: organizations.id }).from(organizations).limit(1);
    return existing ? null : createOrganization(tx as unknown as Database, name, token);
  });
  return created && !token ? created.token : null;
}
