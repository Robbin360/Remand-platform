import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import { policyRouter } from './routes/policy.js';
import { policiesRouter } from './routes/policies.js';
import { purchasesRouter } from './routes/purchases.js';
import { telegramWebhookRouter } from './routes/telegram-webhook.js';
import { auditRouter } from './routes/audit.js';
import { budgetRouter } from './routes/budget.js';
import { mcpRouter } from './routes/mcp.js';
import { orgsRouter } from './routes/orgs.js';
import { hookInstallationsRouter } from './routes/hook-installations.js';
import { keysEqual } from './lib/keys.js';
import { resolveTenantKey } from './lib/auth.js';
import { APP_VERSION } from './lib/version.js';

export function createApp() {
  const app = express();

  app.use(cors());
  app.use(express.json());

  // Auth middleware: admin global, demo read-only, or tenant key (agent | approver role).
  const API_KEY = process.env.REINS_API_KEY;
  const DEMO_KEY = process.env.REINS_DEMO_KEY;

  app.use(async (req: Request, res: Response, next: NextFunction) => {
    // Public endpoints (includes Glama's ownership claim, unauthenticated GET)
    if (req.path.startsWith('/webhook/telegram') || req.path === '/health' || (req.method === 'GET' && req.path === '/mcp/.well-known/glama.json')) {
      return next();
    }

    // Dev mode: no keys configured, open only outside production
    if (!API_KEY && !DEMO_KEY) {
      if (process.env.NODE_ENV === 'production') {
        return res.status(503).json({ error: 'API authentication is not configured' });
      }
      (req as any).role = 'admin';
      return next();
    }

    const auth = req.headers.authorization;
    const token = auth && auth.startsWith('Bearer ') ? auth.slice(7) : undefined;

    // Global admin (env key): sees everything, no org
    if (keysEqual(token, API_KEY)) {
      (req as any).isAdmin = true;
      (req as any).role = 'admin';
      (req as any).orgId = null;
      return next();
    }

    // Demo: dry-run, global defaults only, never touches tenant data.
    // Scoped to a nil org UUID so get_audit_trail returns nothing and cross-tenant ids miss.
    if (keysEqual(token, DEMO_KEY)) {
      const allowed =
        (req.method === 'POST' && req.path === '/v1/policy/evaluate') ||
        (req.method === 'POST' && req.path === '/v1/purchases/request') ||
        (req.method === 'POST' && req.path === '/mcp');
      if (allowed) {
        (req as any).isDemo = true;
        (req as any).role = 'demo';
        (req as any).orgId = '00000000-0000-0000-0000-000000000000';
        return next();
      }
      return res.status(403).json({
        error: 'Demo key is read-only. Allowed: POST /v1/policy/evaluate, POST /v1/purchases/request (dry-run), POST /mcp (dry-run)',
      });
    }

    // Tenant: key hash -> organization + role (multi-tenant isolation)
    if (token) {
      const caller = await resolveTenantKey(token);
      if (caller) {
        (req as any).isTenant = true;
        (req as any).role = caller.role;
        (req as any).orgId = caller.orgId;
        (req as any).keyId = caller.keyId;
        return next();
      }
    }

    return res.status(401).json({ error: 'Unauthorized' });
  });

  app.get('/health', (_req: Request, res: Response) => {
    res.json({ status: 'ok', timestamp: new Date().toISOString(), version: APP_VERSION });
  });

  app.use('/v1/policy', policyRouter);
  app.use('/v1/policies', policiesRouter);
  app.use('/v1/purchases', purchasesRouter);
  app.use('/v1/audit', auditRouter);
  app.use('/v1/budget', budgetRouter);
  app.use('/v1/orgs', orgsRouter);
  app.use('/v1/hook-installations', hookInstallationsRouter);
  app.use('/webhook/telegram', telegramWebhookRouter);
  app.use('/mcp', mcpRouter);

  return app;
}
