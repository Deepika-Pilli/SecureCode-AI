(() => {
  const body = document.body;
  const toggle = document.querySelector('[data-sidebar-toggle]');
  const scrim = document.querySelector('[data-sidebar-close]');
  const mobile = () => window.matchMedia('(max-width: 760px)').matches;

  const setSidebar = (open) => {
    body.classList.toggle('sidebar-open', open && mobile());
    body.classList.toggle('sidebar-collapsed', !open && !mobile());
    if (toggle) toggle.setAttribute('aria-expanded', String(open));
  };

  if (toggle) {
    toggle.addEventListener('click', () => {
      const open = mobile() ? !body.classList.contains('sidebar-open') : body.classList.contains('sidebar-collapsed');
      setSidebar(open);
    });
  }
  if (scrim) scrim.addEventListener('click', () => setSidebar(false));
  window.addEventListener('resize', () => {
    if (!mobile()) body.classList.remove('sidebar-open');
  });

  document.querySelectorAll('[data-file-input]').forEach((input) => {
    input.addEventListener('change', () => {
      const output = document.querySelector(input.dataset.fileInput);
      if (output && input.files && input.files.length) output.textContent = input.files[0].name;
    });
  });

  const scanForm = document.getElementById('scanForm');
  if (scanForm) {
    scanForm.addEventListener('submit', () => {
      const button = scanForm.querySelector('button[type="submit"]');
      const status = document.getElementById('scanSubmitStatus');
      if (button) {
        button.disabled = true;
        button.classList.add('is-loading');
        button.setAttribute('aria-busy', 'true');
      }
      if (status) status.textContent = 'Submitting source for static analysis…';
    });
  }
})();
