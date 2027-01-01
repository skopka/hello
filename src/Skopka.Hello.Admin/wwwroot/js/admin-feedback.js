import {createFeedback, guardForm} from '../../Skopka.Abstraction.Feedback.Web/feedback.js';

const root = document.getElementById('admin-feedback');
const labels = {dismissLabel: root.dataset.close, workingLabel: root.dataset.saving};
const presenter = createFeedback(root, labels);

for (const form of document.forms) {
  if (form.method !== 'post') continue;
  guardForm(form, {presenter, loading: root.dataset.saving});
  form.setAttribute('data-feedback-guard', '');
}

// Enhance only one-time confirmations. Never copy a client secret, validation
// detail or a persistent action outcome into the floating message area.
for (const message of document.querySelectorAll('[data-admin-success]')) {
  const result = message.textContent.trim();
  if (!result) continue;
  const dialog = message.closest('.modal');
  if (dialog) {
    const host = document.createElement('div');
    const inline = createFeedback(host, {...labels, position: 'inline', duration: 0});
    inline.show(result, 'success');
    host.querySelector('.sk-feedback--success').classList.add('alert-success');
    message.replaceWith(host);
  } else {
    presenter.show(result, 'success');
    message.remove();
  }
}
if (document.querySelector('.admin-validation.validation-summary-errors')) {
  presenter.show(root.dataset.failed, 'error');
}
