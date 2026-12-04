import { loadEnvFile } from './env.js';
import { createApp } from './app.js';

loadEnvFile();

const port = Number(process.env.PORT || 4000);
const app = createApp();

app.listen(port, () => {
  console.log(`Srijon Sondhani server listening on http://localhost:${port}`);
});
