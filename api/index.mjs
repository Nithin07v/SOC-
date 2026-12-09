// Vercel Serverless Function entrypoint with safe lazy app initialization.
// Keeps zero third-party top-level imports so any cold-start module/runtime failure
// is caught, logged in structured JSON, and surfaced safely without opaque FUNCTION_INVOCATION_FAILED.

let appPromise = null;

function sanitizeBootDetail(raw) {
  if (typeof raw !== 'string') return 'Unknown initialization error';
  return raw
    .replace(/postgres(?:ql)?:\/\/[^\s'"]+/gi, 'postgresql://***REDACTED***')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED_KEY]')
    .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer ***REDACTED***')
    .slice(0, 300);
}

async function loadExpressApp() {
  if (!appPromise) {
    appPromise = import('./_app.mjs')
      .then((mod) => {
        const app = mod?.default;
        if (typeof app !== 'function') {
          throw new Error('Bundled api/_app.mjs did not export an Express handler function.');
        }
        return app;
      })
      .catch((err) => {
        appPromise = null;
        throw err;
      });
  }
  return appPromise;
}

export default async function handler(req, res) {
  let app;
  try {
    app = await loadExpressApp();
  } catch (err) {
    const errorCode =
      err && typeof err === 'object' && 'code' in err && err.code ? String(err.code) : undefined;
    const errorName = err instanceof Error ? err.name : 'Error';
    const detail = sanitizeBootDetail(err instanceof Error ? err.message : String(err));

    console.error(
      JSON.stringify({
        level: 'error',
        component: 'vercel-entry',
        code: 'SERVER_BOOT_ERROR',
        errorName,
        ...(errorCode ? { errorCode } : {}),
        detail,
        nodeVersion: process.version,
        timestamp: new Date().toISOString(),
      })
    );

    if (!res.headersSent) {
      res.statusCode = 500;
      res.setHeader('Content-Type', 'application/json; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.end(
        JSON.stringify({
          error: `Serverless API failed to initialize (${errorCode || errorName}: ${detail}).`,
          code: 'SERVER_BOOT_ERROR',
          errorCode: errorCode || errorName,
          nodeVersion: process.version,
        })
      );
    }
    return;
  }

  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = () => {
      if (!settled) {
        settled = true;
        resolve();
      }
    };

    res.once('finish', finish);
    res.once('close', finish);
    res.once('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });

    app(req, res, (err) => {
      if (err) {
        console.error(
          JSON.stringify({
            level: 'error',
            component: 'vercel-entry',
            code: 'UNHANDLED_EXPRESS_ERROR',
            errorName: err instanceof Error ? err.name : 'Error',
            detail: sanitizeBootDetail(err instanceof Error ? err.message : String(err)),
            timestamp: new Date().toISOString(),
          })
        );
        if (!res.headersSent) {
          res.statusCode = 500;
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.end(JSON.stringify({ error: 'Internal server error.', code: 'INTERNAL_SERVER_ERROR' }));
        }
        finish();
      }
    });
  });
}
