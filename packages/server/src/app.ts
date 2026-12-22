import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createGunzip } from 'node:zlib';
import { DepCheckError, errorMessage } from '@depcheck/core';
import { VERSION } from '@depcheck/engine';
import cookie from '@fastify/cookie';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import files from '@fastify/static';
import swagger from '@fastify/swagger';
import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';
import {
  hasZodFastifySchemaValidationErrors,
  isResponseSerializationError,
  jsonSchemaTransform,
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import type { Redis } from 'ioredis';
import { authenticateSession, authenticateToken, type Principal, SESSION_COOKIE } from './auth.js';
import { HttpError } from './errors.js';
import { Graphs } from './graphs.js';
import type { Jobs } from './jobs.js';
import { registerAccountRoutes } from './routes/account.js';
import { registerOrganizationRoutes } from './routes/organization.js';
import { registerProjectRoutes } from './routes/projects.js';
import { registerScanRoutes } from './routes/scans.js';
import type { Settings } from './settings.js';
import type { Store } from './store.js';

declare module 'fastify' {
  interface FastifyRequest {
    principal: Principal;
  }
  interface FastifyContextConfig {
    /** Reachable without credentials. */
    public?: boolean;
  }
}

export interface AppDependencies {
  store: Store;
  jobs: Jobs;
  redis: Redis;
  settings: Pick<
    Settings,
    'LOG_LEVEL' | 'DEPCHECK_INSECURE_COOKIES' | 'DEPCHECK_TRUSTED_PROXIES' | 'DEPCHECK_MAX_BODY_MB'
  >;
  /** Requests per minute and token. */
  requestLimit?: number;
}
export type RouteContext = AppDependencies & { graphs: Graphs };

export async function createApp(dependencies: AppDependencies): Promise<FastifyInstance> {
  const { store, redis, settings } = dependencies;
  const app = Fastify({
    logger:
      settings.LOG_LEVEL === 'silent'
        ? false
        : {
            level: settings.LOG_LEVEL,
            redact: ['req.headers.authorization', 'req.headers.cookie'],
          },
    bodyLimit: settings.DEPCHECK_MAX_BODY_MB * 1024 * 1024,
    // Believe forwarding headers from the given number of hops, not more.
    trustProxy: (_address, hop) => hop < settings.DEPCHECK_TRUSTED_PROXIES,
  });
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);

  app.setErrorHandler((error, request, reply) => {
    const fail = (status: number, code: string, message: string) =>
      reply
        .status(status)
        .type('application/json')
        .serializer(JSON.stringify)
        .send({ error: { code, message } });
    if (error instanceof HttpError) return fail(error.statusCode, error.code, error.message);
    if (hasZodFastifySchemaValidationErrors(error)) {
      const details = error.validation
        .slice(0, 5)
        .map((v) => `${v.instancePath || error.validationContext}: ${v.message}`)
        .join('; ');
      return fail(400, 'INVALID_INPUT', details);
    }
    if (error instanceof DepCheckError) return fail(400, error.code, error.message);
    const status = (error as { statusCode?: number }).statusCode ?? 500;
    if (status < 500 && !isResponseSerializationError(error)) {
      return fail(status, status === 429 ? 'RATE_LIMITED' : 'BAD_REQUEST', errorMessage(error));
    }
    request.log.error(error);
    return fail(500, 'INTERNAL', 'Something went wrong on the server');
  });

  await app.register(helmet, {
    contentSecurityPolicy: {
      useDefaults: false,
      directives: {
        defaultSrc: ["'none'"],
        scriptSrc: ["'self'"],
        // React sets element styles; no external or injected sheets.
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        fontSrc: ["'self'"],
        baseUri: ["'none'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
      },
    },
    // TLS usually ends at a proxy, which should set this for its domain.
    strictTransportSecurity: false,
  });
  await app.register(cookie);
  await app.register(swagger, {
    openapi: {
      info: {
        title: 'DepCheck API',
        version: VERSION,
        description:
          'Send an API token as `Authorization: Bearer dck_…`. Tokens belong to one organisation and have one of three roles: reader, writer or admin.',
        license: { name: 'MIT' },
      },
      components: { securitySchemes: { token: { type: 'http', scheme: 'bearer' } } },
      security: [{ token: [] }],
    },
    transform: jsonSchemaTransform,
  });

  app.decorateRequest('principal');
  const context: RouteContext = { ...dependencies, graphs: new Graphs() };

  await app.register(
    async (api) => {
      api.addHook('onRequest', async (request) => {
        if (request.routeOptions.config.public) return;
        request.principal = await authenticate(store, request);
      });
      // Fastify counts the decompressed bytes against the body limit.
      api.addHook('preParsing', async (request, _reply, payload) => {
        const encoding = request.headers['content-encoding'];
        if (!encoding || encoding === 'identity') return payload;
        if (encoding !== 'gzip') {
          throw new HttpError(415, 'UNSUPPORTED_ENCODING', 'Only gzip is supported');
        }
        const plain = Object.assign(createGunzip(), { receivedEncodedLength: 0 });
        payload.on('data', (chunk: Buffer) => {
          plain.receivedEncodedLength += chunk.length;
        });
        payload.on('error', (error) => plain.destroy(error));
        return payload.pipe(plain);
      });
      // Registered after authentication so that limits count per token.
      await api.register(rateLimit, {
        max: dependencies.requestLimit ?? 600,
        timeWindow: 60_000,
        redis,
        nameSpace: 'depcheck:api:',
        keyGenerator: (request) => request.principal?.tokenId ?? request.ip,
      });
      api.get('/openapi.json', { config: { public: true }, schema: { hide: true } }, async () =>
        app.swagger(),
      );
      registerAccountRoutes(api, context);
      registerProjectRoutes(api, context);
      registerScanRoutes(api, context);
      registerOrganizationRoutes(api, context);
    },
    { prefix: '/api/v1' },
  );

  app.get('/healthz', { schema: { hide: true } }, async () => ({ status: 'ok' }));
  app.get('/readyz', { schema: { hide: true } }, async (_request, reply) => {
    try {
      await Promise.all([store.db.execute('select 1'), redis.ping()]);
      return { status: 'ready' };
    } catch {
      return reply.status(503).send({ status: 'unavailable' });
    }
  });

  const dashboard = fileURLToPath(new URL('../public', import.meta.url));
  if (existsSync(`${dashboard}/index.html`)) {
    await app.register(files, { root: dashboard, wildcard: false, maxAge: '1h' });
    app.setNotFoundHandler((request, reply) => {
      const wantsPage =
        request.method === 'GET' &&
        !request.url.startsWith('/api/') &&
        request.headers.accept?.includes('text/html');
      // The dashboard routes on the client.
      return wantsPage
        ? reply.header('cache-control', 'no-cache').sendFile('index.html', { maxAge: 0 })
        : reply.status(404).send({ error: { code: 'NOT_FOUND', message: 'No such route' } });
    });
  } else {
    app.setNotFoundHandler((_request, reply) =>
      reply.status(404).send({ error: { code: 'NOT_FOUND', message: 'No such route' } }),
    );
  }
  return app;
}

async function authenticate(store: Store, request: FastifyRequest): Promise<Principal> {
  const { authorization } = request.headers;
  if (authorization) {
    const token = /^Bearer (\S+)$/i.exec(authorization)?.[1];
    const principal = token ? await authenticateToken(store.db, token) : null;
    if (principal) return principal;
    throw new HttpError(401, 'UNAUTHORIZED', 'The token is invalid or has expired');
  }
  const session = request.cookies[SESSION_COOKIE];
  if (session) {
    // SameSite=Strict is the main defence; a custom header adds a second one,
    // because browsers do not send it across origins without a preflight.
    if (request.method !== 'GET' && !request.headers['x-depcheck-client']) {
      throw new HttpError(403, 'FORBIDDEN', 'The x-depcheck-client header is missing');
    }
    const principal = await authenticateSession(store.db, session);
    if (principal) return principal;
  }
  throw new HttpError(401, 'UNAUTHORIZED', 'Authentication is required');
}
