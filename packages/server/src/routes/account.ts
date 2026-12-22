import { randomBytes } from 'node:crypto';
import {
  CreatedTokenSchema,
  CreatedWebhookSchema,
  CreateTokenSchema,
  CreateWebhookSchema,
  DeliverySchema,
  type Identity,
  IdentitySchema,
  TokenSchema,
  WebhookSchema,
} from '@depcheck/sdk/client';
import { and, desc, eq } from 'drizzle-orm';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';
import type { RouteContext } from '../app.js';
import {
  authenticateToken,
  createSession,
  hashSecret,
  newToken,
  type Principal,
  requireRole,
  SESSION_COOKIE,
  SESSION_DAYS,
} from '../auth.js';
import { HttpError, notFound } from '../errors.js';
import { deliveries, sessions, tokens, webhooks } from '../schema.js';

export const IdParams = z.object({ id: z.uuid() });

const describe = (p: Principal): Identity => ({
  organization: { id: p.organizationId, name: p.organizationName },
  role: p.role,
  token: { id: p.tokenId, name: p.tokenName },
});
const iso = (date: Date | null): string | null => date?.toISOString() ?? null;
const toToken = (t: typeof tokens.$inferSelect) => ({
  id: t.id,
  name: t.name,
  role: t.role,
  createdAt: t.createdAt.toISOString(),
  lastUsedAt: iso(t.lastUsedAt),
  expiresAt: iso(t.expiresAt),
});
const toWebhook = (w: typeof webhooks.$inferSelect) => ({
  id: w.id,
  url: w.url,
  events: w.events,
  active: w.active,
  createdAt: w.createdAt.toISOString(),
});

export function registerAccountRoutes(
  app: FastifyInstance,
  { store, settings }: RouteContext,
): void {
  const api = app.withTypeProvider<ZodTypeProvider>();
  const { db } = store;
  const cookie = {
    path: '/',
    httpOnly: true,
    sameSite: 'strict',
    secure: !settings.DEPCHECK_INSECURE_COOKIES,
  } as const;

  api.get(
    '/me',
    { schema: { tags: ['Account'], summary: 'Who am I?', response: { 200: IdentitySchema } } },
    async (request) => describe(request.principal),
  );

  api.post(
    '/session',
    {
      bodyLimit: 4096,
      config: { public: true, rateLimit: { max: 10, timeWindow: 60_000 } },
      schema: {
        tags: ['Account'],
        summary: 'Exchange a token for a browser session',
        security: [],
        body: z.object({ token: z.string().min(1).max(500) }),
        response: { 200: IdentitySchema },
      },
    },
    async (request, reply) => {
      const principal = await authenticateToken(db, request.body.token);
      if (!principal) {
        throw new HttpError(401, 'UNAUTHORIZED', 'The token is invalid or has expired');
      }
      const session = await createSession(db, principal);
      reply.setCookie(SESSION_COOKIE, session, { ...cookie, maxAge: SESSION_DAYS * 86_400 });
      return describe(principal);
    },
  );
  api.delete(
    '/session',
    {
      schema: {
        tags: ['Account'],
        summary: 'End the browser session',
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      const session = request.cookies[SESSION_COOKIE];
      if (session) await db.delete(sessions).where(eq(sessions.hash, hashSecret(session)));
      return reply.clearCookie(SESSION_COOKIE, cookie).status(204).send(null);
    },
  );

  api.get(
    '/tokens',
    {
      schema: {
        tags: ['Account'],
        summary: 'List API tokens',
        response: { 200: z.object({ items: z.array(TokenSchema) }) },
      },
    },
    async (request) => {
      requireRole(request.principal, 'admin');
      const rows = await db
        .select()
        .from(tokens)
        .where(eq(tokens.organizationId, request.principal.organizationId))
        .orderBy(desc(tokens.createdAt));
      return { items: rows.map(toToken) };
    },
  );
  api.post(
    '/tokens',
    {
      schema: {
        tags: ['Account'],
        summary: 'Create an API token; it is only shown once',
        body: CreateTokenSchema,
        response: { 201: CreatedTokenSchema },
      },
    },
    async (request, reply) => {
      requireRole(request.principal, 'admin');
      const token = newToken();
      const { name, role, expiresAt } = request.body;
      const [row] = await db
        .insert(tokens)
        .values({
          organizationId: request.principal.organizationId,
          name,
          role,
          hash: hashSecret(token),
          expiresAt: expiresAt ? new Date(expiresAt) : null,
        })
        .returning();
      return reply.status(201).send({ ...toToken(row!), token });
    },
  );
  api.delete(
    '/tokens/:id',
    {
      schema: {
        tags: ['Account'],
        summary: 'Revoke a token and its sessions',
        params: IdParams,
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      requireRole(request.principal, 'admin');
      if (request.params.id === request.principal.tokenId) {
        throw new HttpError(409, 'CONFLICT', 'A token cannot revoke itself');
      }
      const removed = await db
        .delete(tokens)
        .where(
          and(
            eq(tokens.id, request.params.id),
            eq(tokens.organizationId, request.principal.organizationId),
          ),
        )
        .returning({ id: tokens.id });
      if (removed.length === 0) throw notFound('Token');
      return reply.status(204).send(null);
    },
  );

  const ownWebhook = (organizationId: string, id: string) =>
    and(eq(webhooks.id, id), eq(webhooks.organizationId, organizationId));
  api.get(
    '/webhooks',
    {
      schema: {
        tags: ['Webhooks'],
        summary: 'List webhooks',
        response: { 200: z.object({ items: z.array(WebhookSchema) }) },
      },
    },
    async (request) => {
      requireRole(request.principal, 'admin');
      const rows = await db
        .select()
        .from(webhooks)
        .where(eq(webhooks.organizationId, request.principal.organizationId))
        .orderBy(desc(webhooks.createdAt));
      return { items: rows.map(toWebhook) };
    },
  );
  api.post(
    '/webhooks',
    {
      schema: {
        tags: ['Webhooks'],
        summary: 'Create a webhook; the signing secret is only shown once',
        body: CreateWebhookSchema,
        response: { 201: CreatedWebhookSchema },
      },
    },
    async (request, reply) => {
      requireRole(request.principal, 'admin');
      const secret = `whsec_${randomBytes(32).toString('base64url')}`;
      const [row] = await db
        .insert(webhooks)
        .values({ organizationId: request.principal.organizationId, ...request.body, secret })
        .returning();
      return reply.status(201).send({ ...toWebhook(row!), secret });
    },
  );
  api.delete(
    '/webhooks/:id',
    {
      schema: {
        tags: ['Webhooks'],
        summary: 'Delete a webhook',
        params: IdParams,
        response: { 204: z.null() },
      },
    },
    async (request, reply) => {
      requireRole(request.principal, 'admin');
      const removed = await db
        .delete(webhooks)
        .where(ownWebhook(request.principal.organizationId, request.params.id))
        .returning({ id: webhooks.id });
      if (removed.length === 0) throw notFound('Webhook');
      return reply.status(204).send(null);
    },
  );
  api.get(
    '/webhooks/:id/deliveries',
    {
      schema: {
        tags: ['Webhooks'],
        summary: 'Recent deliveries, newest first',
        params: IdParams,
        response: { 200: z.object({ items: z.array(DeliverySchema) }) },
      },
    },
    async (request) => {
      requireRole(request.principal, 'admin');
      const [webhook] = await db
        .select({ id: webhooks.id })
        .from(webhooks)
        .where(ownWebhook(request.principal.organizationId, request.params.id));
      if (!webhook) throw notFound('Webhook');
      const rows = await db
        .select()
        .from(deliveries)
        .where(eq(deliveries.webhookId, webhook.id))
        .orderBy(desc(deliveries.createdAt))
        .limit(50);
      return {
        items: rows.map(({ id, event, status, attempts, responseStatus, error, createdAt }) => ({
          id,
          event,
          status,
          attempts,
          responseStatus,
          error,
          createdAt: createdAt.toISOString(),
        })),
      };
    },
  );
}
