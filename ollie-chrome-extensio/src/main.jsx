import React, { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import Button from "./button.jsx";
import { getGoogleAccessToken } from "./oauth.js";

function ScanButton() {
  const [emailSelected, setEmailSelected] = useState(false);
  const [notice, setNotice] = useState("");

  useEffect(() => {
    if (!globalThis.chrome?.runtime?.onMessage) return undefined;

    const handleMessage = (message) => {
      if (message?.type !== "OLLIE_EMAIL_STATE") return;
      setEmailSelected(Boolean(message.emailOpen));
      setNotice("");
    };

    chrome.runtime.onMessage.addListener(handleMessage);

    chrome.tabs.query({ active: true, lastFocusedWindow: true }).then(([tab]) => {
      if (!tab?.id) return;
      return chrome.tabs.sendMessage(tab.id, { type: "OLLIE_GET_EMAIL_STATE" })
        .then((response) => setEmailSelected(Boolean(response?.emailOpen)))
        .catch(() => setEmailSelected(false));
    }).catch(() => setEmailSelected(false));

    return () => chrome.runtime.onMessage.removeListener(handleMessage);
  }, []);

  const handleScanClick = () => {
    setNotice("Gmail message selected. The scanner service will be connected next.");
  };

  return (
    <>
      <Button emailSelected={emailSelected} onScan={handleScanClick} />
      {notice && <p id="scan-click-notice" className="scan-notice" role="status">{notice}</p>}
    </>
  );
}

const mountPoint = document.getElementById("scan-button-root");
if (mountPoint) createRoot(mountPoint).render(<ScanButton />);
