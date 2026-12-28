// Copy buttons for setup steps: copies the raw text of the target element, exactly as shown.
// Labels come from the page (data-copied, data-failed), so they are translated there.
document.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-copy]");
  if (!button) return;
  const target = document.getElementById(button.dataset.copy);
  if (!target || !navigator.clipboard) return;
  const label = button.textContent;
  navigator.clipboard.writeText(target.textContent).then(
    () => { button.textContent = button.dataset.copied; setTimeout(() => { button.textContent = label; }, 1500); },
    () => { button.textContent = button.dataset.failed; }
  );
});
