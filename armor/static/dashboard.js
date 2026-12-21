const filter = document.querySelector("select");
filter?.addEventListener("change", () => {
  let visible = 0;
  for (const row of document.querySelectorAll("article")) {
    row.hidden = filter.value !== "All" && !row.classList.contains(filter.value);
    if (!row.hidden) visible++;
  }
  document.querySelector("#empty").hidden = visible > 0;
});
document.querySelectorAll("form").forEach(form => form.addEventListener("submit", event => {
  const button = event.currentTarget.querySelector("button");
  button.disabled = true;
  button.textContent = "Assessing…";
}));
window.addEventListener("pageshow", event => {
  if (event.persisted) location.reload();
});
