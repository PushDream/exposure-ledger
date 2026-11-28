const feedback = document.querySelector('#feedback');
const error = document.querySelector('#error');
const controls = document.querySelectorAll('button, input');
function busy(state) {
  controls.forEach(control => { control.disabled = state; });
}
window.addEventListener('pageshow', () => {
  busy(false);
  feedback.textContent = '';
  document.querySelector('#file').value = '';
});
async function submit(action, data, message) {
  busy(true);
  error.textContent = '';
  feedback.textContent = message;
  try {
    const response = await fetch(action, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data)});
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
  submit('audit', {url: document.querySelector('#endpoint').value.trim()}, 'Checking the service…');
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
