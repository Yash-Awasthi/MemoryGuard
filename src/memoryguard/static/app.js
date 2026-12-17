document.addEventListener("change", function (event) {
  const select = event.target;
  if (!(select instanceof HTMLSelectElement)) return;
  if (select.hasAttribute("data-autosubmit") && select.form) {
    select.form.submit();
  }
});

document.addEventListener("submit", function (event) {
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) return;
  const submitter = event.submitter instanceof HTMLButtonElement ? event.submitter : null;
  const message = (submitter && submitter.getAttribute("data-confirm")) || form.getAttribute("data-confirm");
  if (message && !window.confirm(message)) {
    event.preventDefault();
    return;
  }
  if (form.dataset.submitted === "1") {
    event.preventDefault();
    return;
  }
  form.dataset.submitted = "1";
  const button = form.querySelector("button[type=submit]");
  if (button) {
    window.setTimeout(function () {
      button.disabled = true;
      button.textContent = button.dataset.busy || "Working…";
    }, 0);
  }
});
