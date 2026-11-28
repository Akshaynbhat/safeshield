// Checks a running API. It saves one synthetic replay case in that server's history.
const baseUrl = (process.env.VITE_API_BASE_URL || 'http://localhost:8010').replace(/\/$/, '');

async function check(path, options) {
  const response = await fetch(`${baseUrl}${path}`, options);
  if (!response.ok) throw new Error(`${path} returned ${response.status}`);
  return response.json();
}

const health = await check('/health');
const { scenarios } = await check('/api/replay/scenarios');
const report = await check(`/api/replay/${scenarios[0].id}/start`, { method: 'POST' });
const explanation = await check(`/api/cases/${report.case_id}/explanation`);
const overview = await check('/api/overview');

if (!report.is_replay) throw new Error('The replay case must be labelled as synthetic.');
if (!Array.isArray(explanation.checks) || !explanation.checks.length) throw new Error('The explanation has no checks.');
if (!health.status || !overview.risk_distribution) throw new Error('A required API response shape is missing.');

console.log(JSON.stringify({ api: health.status, level: report.overall_risk, explanation_checks: explanation.checks.length }, null, 2));
