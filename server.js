import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import QRCode from "qrcode";

import { assessMessageRisk } from "./risk-engine/assessRisk.js";
import { inspectUrl } from "./url-inspector/urlAnalyzer.js";
import { inspectQrPayload } from "./qr-inspector/qrParser.js";
import { SAMPLE_MESSAGES, OFFICIAL_RESOURCES } from "./safety-guides/resources.js";
import { ATTACK_TYPES, generateAdversarialAttack } from "./ml-engine/adversarialAttacks.js";
import { classifyWithModels } from "./ml-engine/classifier.js";
import { runAmlBenchmark } from "./ml-engine/evaluator.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, "public");
const JSQR_PATH = path.join(__dirname, "node_modules", "jsqr", "dist", "jsQR.js");
const MAX_BODY_BYTES = 1024 * 1024;

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".svg": "image/svg+xml"
};

function sendJson(res, status, data) {
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  });
  res.end(JSON.stringify(data));
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let bytes = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("Request payload too large."), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(Object.assign(new Error("Invalid JSON request body."), { status: 400 }));
      }
    });
    req.on("error", reject);
  });
}

function serveStaticFile(filePath, res) {
  fs.readFile(filePath, (err, content) => {
    if (err) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not found");
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
    res.end(content);
  });
}

const SAMPLE_QR_PAYLOADS = {
  upi_trap: "upi://pay?pa=cashback.refund@ybl&pn=Electricity%20Refund%20Desk&am=14999&cu=INR&tn=Enter%20PIN%20to%20receive%20refund",
  apk_link: "https://parivahan-echallan-notice.xyz/RTO-Challan.apk",
  official_sbi: "https://www.sbi.co.in"
};

export function createAppServer() {
  return http.createServer(async (req, res) => {
    const urlObj = new URL(req.url || "/", "http://localhost");
    const pathname = urlObj.pathname;

    if (req.method === "GET" && pathname === "/api/health") {
      return sendJson(res, 200, { status: "ok", app: "PausePay", localOnly: true });
    }

    if (req.method === "GET" && pathname === "/api/scenarios") {
      return sendJson(res, 200, { scenarios: SAMPLE_MESSAGES });
    }

    if (req.method === "GET" && pathname === "/api/resources") {
      return sendJson(res, 200, { resources: Object.values(OFFICIAL_RESOURCES) });
    }

    if (req.method === "GET" && pathname === "/api/aml-metrics") {
      const attackType = urlObj.searchParams.get("attackType") || "COMBINED_EVASION";
      return sendJson(res, 200, {
        attackTypes: ATTACK_TYPES,
        benchmark: runAmlBenchmark(assessMessageRisk, attackType)
      });
    }

    if (req.method === "POST" && pathname === "/api/aml-attack") {
      try {
        const body = await readJson(req);
        const text = String(body.text || "").trim();
        const attackType = String(body.attackType || "COMBINED_EVASION").trim();
        if (!text) {
          return sendJson(res, 400, { error: "Provide a message to run adversarial attack simulation." });
        }

        const attackedText = generateAdversarialAttack(text, attackType);
        const cleanMl = classifyWithModels(text);
        const attackedMl = classifyWithModels(attackedText);
        const defendedAssessment = assessMessageRisk({ text: attackedText });

        return sendJson(res, 200, {
          attackType,
          originalText: text,
          attackedText,
          beforeAttack: {
            undefendedMl: cleanMl.undefended,
            defendedMl: cleanMl.defended
          },
          underAttack: {
            undefendedMl: attackedMl.undefended,
            defendedMl: attackedMl.defended,
            pausepayVerdict: defendedAssessment.tierLabel,
            pausepayRiskLevel: defendedAssessment.riskLevel,
            obfuscationDetected: defendedAssessment.obfuscationFlags
          }
        });
      } catch (err) {
        return sendJson(res, err.status || 500, { error: err.message });
      }
    }

    if (req.method === "GET" && pathname === "/api/sample-qr") {
      const kind = urlObj.searchParams.get("type") || "upi_trap";
      const payload = SAMPLE_QR_PAYLOADS[kind] || SAMPLE_QR_PAYLOADS.upi_trap;
      try {
        const pngBuffer = await QRCode.toBuffer(payload, { width: 260, margin: 2 });
        res.writeHead(200, {
          "Content-Type": "image/png",
          "Cache-Control": "no-store"
        });
        res.end(pngBuffer);
        return;
      } catch (err) {
        return sendJson(res, 500, { error: err.message });
      }
    }

    if (req.method === "POST" && pathname === "/api/check") {
      try {
        const body = await readJson(req);
        const text = String(body.text || "").trim();
        if (!text) {
          return sendJson(res, 400, { error: "Please paste a message, link, or UPI text to check." });
        }
        const result = assessMessageRisk({
          text,
          channel: String(body.channel || "WhatsApp / SMS").trim(),
          sender: String(body.sender || "").trim(),
          context: body.context && typeof body.context === "object" ? body.context : {}
        });
        return sendJson(res, 200, result);
      } catch (err) {
        return sendJson(res, err.status || 500, { error: err.message });
      }
    }

    if (req.method === "POST" && pathname === "/api/check-url") {
      try {
        const body = await readJson(req);
        const url = String(body.url || "").trim();
        if (!url) {
          return sendJson(res, 400, { error: "Please enter a website link or domain to inspect." });
        }
        return sendJson(res, 200, inspectUrl(url));
      } catch (err) {
        return sendJson(res, err.status || 500, { error: err.message });
      }
    }

    if (req.method === "POST" && pathname === "/api/check-qr") {
      try {
        const body = await readJson(req);
        const payload = String(body.payload || "").trim();
        if (!payload) {
          return sendJson(res, 400, { error: "No QR payload provided." });
        }
        return sendJson(res, 200, inspectQrPayload(payload));
      } catch (err) {
        return sendJson(res, err.status || 500, { error: err.message });
      }
    }

    if (req.method === "GET" && pathname === "/vendor/jsQR.js") {
      return serveStaticFile(JSQR_PATH, res);
    }

    if (req.method === "GET") {
      const cleanPath = pathname === "/" ? "/index.html" : pathname;
      const resolved = path.resolve(PUBLIC_DIR, `.${cleanPath}`);
      if (!resolved.startsWith(PUBLIC_DIR)) {
        res.writeHead(403);
        res.end("Forbidden");
        return;
      }
      return serveStaticFile(resolved, res);
    }

    res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Method Not Allowed");
  });
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 3090);
  const host = process.env.HOST || (process.env.PORT ? "0.0.0.0" : "127.0.0.1");
  const server = createAppServer();
  server.listen(port, host, () => {
    console.log(`PausePay running at http://${host}:${port}`);
  });
}
