const emptyState = document.querySelector("#empty-state");
const sampleState = document.querySelector("#sample-state");

function setEmailSelected(emailSelected) {
  const button = document.querySelector("#scan-button");
  const hint = document.querySelector(".button-hint");
  if (!button) return;

  button.disabled = !emailSelected;
  button.classList.toggle("active", emailSelected);
  button.classList.toggle("inactive", !emailSelected);
  const label = button.querySelector(".text");
  if (label) label.textContent = emailSelected ? "Scan This Email" : "Select an Email";
  if (hint) hint.textContent = emailSelected
    ? "Email selected · ready to scan"
    : "Open a message in Gmail to enable Ollie.";
}

if (globalThis.chrome?.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener((message) => {
    if (message?.type === "OLLIE_EMAIL_STATE") setEmailSelected(Boolean(message.emailOpen));
  });

  chrome.tabs.query({ active: true, lastFocusedWindow: true }).then(([tab]) => {
    if (!tab?.id) return;
    return chrome.tabs.sendMessage(tab.id, { type: "OLLIE_GET_EMAIL_STATE" })
      .then((response) => setEmailSelected(Boolean(response?.emailOpen)))
      .catch(() => setEmailSelected(false));
  }).catch(() => setEmailSelected(false));
}

document.addEventListener("click", (event) => {
  if (event.target.closest("#scan-button") && !event.target.closest("#scan-button").disabled) {
    const notice = document.querySelector("#scan-click-notice");
    if (notice) {
      notice.textContent = "The scanner service will be connected next.";
      notice.hidden = false;
    }
  }
});

document.querySelector("#preview-button").addEventListener("click", () => {
  emptyState.hidden = true;
  sampleState.hidden = false;
});

document.querySelector("#clear-button").addEventListener("click", () => {
  sampleState.hidden = true;
  emptyState.hidden = false;
});
