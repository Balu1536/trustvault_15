import { createApp } from './app.js';
import { config } from './config.js';
import { runMigrations } from './db/migrate.js';
import { StorageManager } from './storage/StorageManager.js';

async function main() {
  await StorageManager.init();
  await runMigrations();

  const app = createApp();
  app.listen(config.port, () => {
    console.log(`TrustVault backend listening on http://localhost:${config.port}`);
  });
}

main().catch((err) => {
  console.error('Failed to start TrustVault backend:', err);
  process.exit(1);
});
