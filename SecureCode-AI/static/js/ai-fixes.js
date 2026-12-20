document.addEventListener('click', async (event) => {
  const button = event.target.closest('[data-copy-target]');
  if (!button) return;

  const codeElement = document.getElementById(button.dataset.copyTarget);
  const status = button.parentElement.querySelector('.copy-status');
  if (!codeElement) {
    if (status) status.textContent = 'Suggestion not found.';
    return;
  }

  try {
    await navigator.clipboard.writeText(codeElement.textContent);
    if (status) status.textContent = 'Copied.';
  } catch (_error) {
    if (status) status.textContent = 'Clipboard access is unavailable in this browser.';
  }
});
