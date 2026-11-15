function hasOpenGmailMessage() {
  const messageBodies = document.querySelectorAll('[role="main"] .a3s');
  return [...messageBodies].some((element) => {
    const style = getComputedStyle(element);
    const rect = element.getBoundingClientRect();
    return style.display !== "none"
      && style.visibility !== "hidden"
      && rect.width > 0
      && rect.height > 0;
  });
}

let lastReportedState;
let reportTimer;

function reportEmailState() {
  const emailOpen = hasOpenGmailMessage();
  if (emailOpen === lastReportedState) return;
  lastReportedState = emailOpen;
  chrome.runtime.sendMessage({ type: "OLLIE_EMAIL_STATE", emailOpen }).catch(() => {});
}

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "OLLIE_GET_EMAIL_STATE") {
    sendResponse({ emailOpen: hasOpenGmailMessage() });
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
