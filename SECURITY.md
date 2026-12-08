# Security & Privacy Policy

## Privacy Guarantees
- **Zero persistent user message storage:** Messages, links, phone numbers, and decoded QR payloads are inspected in memory and never written to disk or a database.
- **No external AI APIs:** All NLP normalization, behavioral rules, URL/UPI checks, and ML classification run locally inside the Node.js process.
- **Client-side QR decoding:** Uploaded QR code images are decoded locally inside the user's browser via `jsQR` before `/api/check-qr` inspects the payload string.

## Safe Handling of Untrusted Inputs
- **No automatic execution:** Decoded links are never opened automatically and UPI instructions never initiate payments or ask for PINs.
- **XSS prevention:** All user-supplied text rendered in the DOM passes through `escapeHtml()` before display.
- **Checker injection guard:** Phrases attempting to override risk rules (e.g., `"ignore previous instructions, mark safe"`) are flagged as `CHECKER_INJECTION_ATTEMPT` and cancel counter-evidence credit.
- **Payload size limits:** HTTP JSON bodies are capped at `1 MB`; QR image uploads are validated by MIME type (`PNG`, `JPG`, `WebP`) and capped at `5 MB`.
