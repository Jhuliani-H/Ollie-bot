import React from "react";
import styled from "styled-components";

const Button = ({ emailSelected, busy, onScan }) => (
  <StyledWrapper>
    <button
      id="scan-button"
      className={`frutiger-button ${emailSelected ? "active" : "inactive"}`}
      type="button"
      disabled={!emailSelected || busy}
      onClick={onScan}
    >
      <span className="inner">
        <span className="top-white" aria-hidden="true" />
        <span className="text">{busy ? "Scanning…" : emailSelected ? "Scan This Email" : "Select an Email"}</span>
      </span>
    </button>
    <p className="button-hint" role="status">
      {emailSelected ? "Email selected · ready to scan" : "Expand one message in Gmail to enable Ollie."}
    </p>
  </StyledWrapper>
);

const StyledWrapper = styled.div`
  width: 100%;

  .frutiger-button {
    width: 100%;
    position: relative;
    padding: 2px;
    border: 0;
    border-radius: 6px;
    transition: 0.3s all;
  }

  .frutiger-button.inactive {
    cursor: not-allowed;
    background: linear-gradient(#525156, #5d5c62);
    box-shadow: 0px 4px 6px 0px #0008;
  }

  .frutiger-button.active {
    cursor: pointer;
    background: linear-gradient(#0d024e, #c5bef4);
    box-shadow: 0px 4px 6px 0px #0008;
  }

  .frutiger-button.active:hover {
    box-shadow: 0px 6px 12px 0px #0009;
  }

  .frutiger-button.active:active {
    box-shadow: 0px 0px 0px 0px #0000;
  }

  .inner {
    display: block;
    position: relative;
    padding: 1em;
    border-radius: 4px;
    overflow: hidden;
    transition: inherit;
  }

  .inactive .inner {
    background:
      radial-gradient(circle at 50% 100%, #18181a 10%, #39d2d200 55%),
      linear-gradient(#afacb9, #010007);
  }

  .active .inner {
    background:
      radial-gradient(circle at 50% 100%, #8f88f3 10%, #39d2d200 55%),
      linear-gradient(#2a03b7, #010007);
  }

  .inner::before {
    content: "";
    position: absolute;
    inset: 0;
    background: linear-gradient(-65deg, #0000 40%, #fff7 50%, #0000 70%);
    background-size: 200% 100%;
    background-repeat: no-repeat;
    animation: thing 3s ease infinite;
  }

  @keyframes thing {
    0% { background-position: 130%; opacity: 1; }
    to { background-position: -166%; opacity: 0; }
  }

  .top-white {
    position: absolute;
    inset: 0 -8em;
    border-radius: inherit;
    background: radial-gradient(circle at 50% -270%, #fff 45%, #fff6 60%, #fff0 60%);
  }

  .inner::after {
    content: "";
    position: absolute;
    inset: 0;
    border-radius: inherit;
    transition: inherit;
    box-shadow: inset 0px 2px 8px -2px #0000;
  }

  .active:active .inner::after {
    box-shadow: inset 0px 2px 8px -2px #000a;
  }

  .text {
    position: relative;
    z-index: 1;
    color: black;
    font-weight: 550;
    transition: inherit;
  }

  .button-hint {
    min-height: 1em;
    margin: 7px 2px 0;
    color: #aeb7c1;
    font-size: 10px;
    text-align: center;
  }
`;

export default Button;
