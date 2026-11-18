function selectedMessageId() {
  const messageBodies = document.querySelectorAll('[role="main"] .a3s');
  const visibleBodies = [...messageBodies].filter((element) => {
    const style = getComputedStyle(element);
    const rect = element.getBoundingClientRect();
    return style.display !== "none"
      && style.visibility !== "hidden"
      && rect.width > 0
      && rect.height > 0;
  });
  // An expanded conversation can contain multiple messages. Require one
  // unambiguous choice rather than sending a different message to the API.
  if (visibleBodies.length !== 1) return null;
  const id = visibleBodies[0].closest("[data-legacy-message-id]")?.dataset.legacyMessageId;
  return /^[a-f0-9]+$/i.test(id ?? "") ? id : null;
}

let lastReportedState;
let reportTimer;

function reportEmailState() {
  const emailOpen = Boolean(selectedMessageId());
  if (emailOpen === lastReportedState) return;
  lastReportedState = emailOpen;
  chrome.runtime.sendMessage({ type: "OLLIE_EMAIL_STATE", emailOpen }).catch(() => {});
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "OLLIE_GET_EMAIL_STATE") {
    sendResponse({ emailOpen: Boolean(selectedMessageId()) });
  } else if (message?.type === "OLLIE_GET_MESSAGE_ID") {
    sendResponse({ messageId: selectedMessageId() });
  }
});

function scheduleStateCheck() {
  clearTimeout(reportTimer);
  reportTimer = setTimeout(reportEmailState, 200);
}

new MutationObserver(scheduleStateCheck).observe(document.body, {
  subtree: true,
  childList: true,
  attributes: true,
  attributeFilter: ["class", "style", "aria-hidden"],
});

window.addEventListener("hashchange", scheduleStateCheck);
reportEmailState();
