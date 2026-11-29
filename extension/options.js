const DEFAULTS = { api: 'http://localhost:8010', dashboard: 'http://localhost:5183', auto: true, openLinks: false };
const $ = id => document.getElementById(id);
chrome.storage.sync.get(DEFAULTS).then(values => {
  $('api').value = values.api;
  $('dashboard').value = values.dashboard;
  $('auto').checked = values.auto;
  $('openLinks').checked = values.openLinks;
});
$('save').addEventListener('click', async () => {
  const clean = value => value.trim().replace(/\/$/, '');
  await chrome.storage.sync.set({ api: clean($('api').value) || DEFAULTS.api, dashboard: clean($('dashboard').value) || DEFAULTS.dashboard, auto: $('auto').checked, openLinks: $('openLinks').checked });
  $('saved').hidden = false;
});
