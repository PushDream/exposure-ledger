const feedback = document.querySelector('#feedback');
const error = document.querySelector('#error');
const controls = document.querySelectorAll('button, input');
const sbom = document.querySelector('#sbom');
const removeSbom = document.querySelector('#remove-sbom');
function updateAuditMode() {
  const hasFile = sbom.files.length > 0;
  removeSbom.hidden = !hasFile;
  document.querySelector('#run').textContent = hasFile ? 'Run dependency and endpoint checks' : 'Run check';
  sbom.setCustomValidity(hasFile && sbom.files[0].size > 16 * 1024 * 1024 ? 'Choose a file of 16 MiB or less.' : '');
}
sbom.addEventListener('change', updateAuditMode);
removeSbom.addEventListener('click', () => {
  sbom.value = '';
  updateAuditMode();
  sbom.focus();
});
function busy(state) {
  controls.forEach(control => { control.disabled = state; });
}
window.addEventListener('pageshow', () => {
  busy(false);
  feedback.textContent = '';
  document.querySelector('#file').value = '';
  updateAuditMode();
});
async function submit(action, data, message, headers = {}) {
  busy(true);
  error.textContent = '';
  feedback.textContent = message;
  try {
    const response = await fetch(action, {
      method: 'POST', headers: {'Content-Type': 'application/json', ...headers},
      body: data instanceof File ? data : JSON.stringify(data)
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Unable to complete this request.');
    if (action === 'quit') {
      feedback.textContent = 'Exposure Ledger has stopped. You can close this tab.';
    } else {
      location.assign(result.page);
    }
  } catch (err) {
    feedback.textContent = '';
    error.textContent = err instanceof TypeError ? 'Could not reach Exposure Ledger. Reopen the launcher and try again.' : err.message;
    busy(false);
  }
}
document.querySelector('#audit').addEventListener('submit', event => {
  event.preventDefault();
  const url = document.querySelector('#endpoint').value.trim();
  if (sbom.files.length) {
    submit('app-audit', sbom.files[0], 'Looking up package advisories and checking the service…',
           {'X-Ledger-Service': encodeURIComponent(url)});
  } else {
    submit('audit', {url}, 'Checking the service…');
  }
});
document.querySelector('#demo').addEventListener('click', () => submit('demo', {}, 'Preparing the sample report…'));
document.querySelector('#quit').addEventListener('click', () => submit('quit', {}, 'Stopping Exposure Ledger…'));
document.querySelector('#file').addEventListener('change', async event => {
  const file = event.target.files[0];
  if (!file) return;
  try {
    if (file.size > 16 * 1024 * 1024) throw new Error('Choose a JSON report smaller than 16 MiB. Larger reports can be opened with the show command.');
    const report = JSON.parse(await file.text());
    await submit('import', report, 'Opening your report…');
  } catch (err) {
    error.textContent = err instanceof SyntaxError ? 'This file is not valid JSON. Choose a saved Exposure Ledger report.' : err.message;
  } finally {
    event.target.value = '';
  }
});
