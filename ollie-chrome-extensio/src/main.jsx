import React, { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { createRoot } from "react-dom/client";
import Button from "./button.jsx";
import { getGoogleAccessToken } from "./oauth.js";
import { scanMessage } from "./scan.js";

async function activeTabId() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab?.id;
}

function ScanButton() {
  const [emailSelected, setEmailSelected] = useState(false);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [report, setReport] = useState(null);
  const [showSample, setShowSample] = useState(false);
  const scanInProgress = useRef(false);

  useEffect(() => {
    if (!globalThis.chrome?.tabs?.onActivated) return undefined;
    let revision = 0;

    async function refreshSelection() {
      const request = ++revision;
      let emailOpen = false;
      try {
        const tabId = await activeTabId();
        if (tabId !== undefined) {
          const response = await chrome.tabs.sendMessage(tabId, { type: "OLLIE_GET_EMAIL_STATE" });
          emailOpen = Boolean(response?.emailOpen);
        }
      } catch {
        // Non-Gmail tabs and tabs awaiting injection have no content script.
      }
      if (request === revision) setEmailSelected(emailOpen);
    }

    function handleMessage(message) {
      if (message?.type === "OLLIE_EMAIL_STATE") void refreshSelection();
    }

    function handleTabUpdate(_tabId, change) {
      if (change.status) void refreshSelection();
    }

    chrome.runtime.onMessage.addListener(handleMessage);
    chrome.tabs.onActivated.addListener(refreshSelection);
    chrome.tabs.onUpdated.addListener(handleTabUpdate);
    void refreshSelection();

    return () => {
      revision += 1;
      chrome.runtime.onMessage.removeListener(handleMessage);
      chrome.tabs.onActivated.removeListener(refreshSelection);
      chrome.tabs.onUpdated.removeListener(handleTabUpdate);
    };
  }, []);

  useEffect(() => {
    const preview = document.getElementById("preview-button");
    const clear = document.getElementById("clear-button");
    if (!preview || !clear) return;
    const openSample = () => setShowSample(true);
    const closeSample = () => setShowSample(false);
    preview.addEventListener("click", openSample);
    clear.addEventListener("click", closeSample);
    return () => {
      preview.removeEventListener("click", openSample);
      clear.removeEventListener("click", closeSample);
    };
  }, []);

  useEffect(() => {
    document.getElementById("empty-state").hidden = showSample || Boolean(report);
    document.getElementById("sample-state").hidden = !showSample;
    document.querySelector(".connection-pill").lastChild.textContent = report ? "Local scan complete" : "Local API";
  }, [report, showSample]);

  async function handleScanClick() {
    if (scanInProgress.current) return;
    scanInProgress.current = true;
    setBusy(true);
    setNotice("Connecting to Gmail and the local Ollie API…");
    setReport(null);
    setShowSample(false);

    try {
      const tabId = await activeTabId();
      const selection = tabId === undefined ? null : await chrome.tabs.sendMessage(tabId, {
        type: "OLLIE_GET_MESSAGE_ID",
      }).catch(() => null);
      if (!selection?.messageId) throw new Error("Expand one message in the active Gmail tab before scanning.");

      setReport(await scanMessage(selection.messageId, tabId));
      setNotice("");
    } catch (error) {
      setNotice(error.message);
    } finally {
      setBusy(false);
      scanInProgress.current = false;
    }
  }

  return (
    <>
      <Button emailSelected={emailSelected} busy={busy} onScan={handleScanClick} />
      {notice && <p className="scan-notice" role="status">{notice}</p>}
      {report && !showSample && createPortal(
        <div className="verdict-card" aria-label="Scan result">
          <h2>{report.verdict.replaceAll("_", " ")}</h2>
          <p>{report.summary}</p>
          <ul>
            {report.reasons.map((reason, index) => <li key={index}>{reason.text}</li>)}
          </ul>
          <p>{report.recommended_action}</p>
        </div>,
        document.getElementById("response"),
      )}
    </>
  );
}

const mountPoint = document.getElementById("scan-button-root");
if (mountPoint) createRoot(mountPoint).render(<ScanButton />);
