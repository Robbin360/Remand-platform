import 'dotenv/config';
import { createApp } from './app.js';
import { APP_VERSION } from './lib/version.js';

if (process.env.NODE_ENV === 'production' && !process.env.REINS_API_KEY) {
  console.error('FATAL: REINS_API_KEY required in production');
  process.exit(1);
}

const port = parseInt(process.env.PORT || '3001', 10);
createApp().listen(port, () => {
  console.log(`🚀 Reins API v${APP_VERSION} listening on http://localhost:${port}`);
});
