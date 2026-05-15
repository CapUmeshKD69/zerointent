// ============================================================
// index.ts
// ZeroIntent Bridge Server — Express entry point
//
// Connects the Android app to the Starknet registry:
//   POST /attest    → verify sig → build proof → post on-chain
//   GET /check/:hash → query registry → return result
//   GET /api/v1/health → health check
// ============================================================

import dotenv from "dotenv";
dotenv.config();

import express, { Request, Response, NextFunction } from "express";
import cors from "cors";
import rateLimit from "express-rate-limit";
import winston from "winston";
import attestRoute from "./routes/attest";
import checkRoute from "./routes/check";
import { privacyGuard, redactWitnessData, redactErrorMessage } from "./middleware/privacyGuard";

// ─────────────────────────────────────────────────────────────
// Logger (winston)
// ─────────────────────────────────────────────────────────────

export const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || "info",
  format: winston.format.combine(
    winston.format.timestamp({ format: "HH:mm:ss.SSS" }),
    winston.format.colorize(),
    winston.format.printf(({ timestamp, level, message, ...meta }) => {
      const metaStr = Object.keys(meta).length
        ? " " + JSON.stringify(meta)
        : "";
      return `${timestamp} ${level}: ${message}${metaStr}`;
    }),
  ),
  transports: [new winston.transports.Console()],
});

// ─────────────────────────────────────────────────────────────
// Express app
// ─────────────────────────────────────────────────────────────

const app = express();
const PORT = parseInt(process.env.PORT || "3000", 10);

// ── Middleware ────────────────────────────────────────────────

// CORS — allow Android emulator (10.0.2.2) and localhost
app.use(
  cors({
    origin: "*", // restrict in production
    methods: ["GET", "POST"],
    allowedHeaders: ["Content-Type"],
  }),
);

// Parse JSON bodies (max 1MB — payloads are small)
app.use(express.json({ limit: "1mb" }));

// Privacy guard — ephemeral witness handling
// Ensures private witness data (device_key_hash, bounds_hash) is:
//   - Never cached by HTTP proxies/CDNs
//   - Never persisted to disk
//   - Only processed in-memory, then garbage-collected
app.use(privacyGuard);

// Request logging (with witness data redaction)
app.use((req: Request, _res: Response, next: NextFunction) => {
  const safeBody =
    req.method === "POST" && req.body
      ? redactWitnessData(req.body)
      : undefined;
  logger.debug(`${req.method} ${req.path}`, {
    ip: req.ip,
    contentLength: req.headers["content-length"],
    body: safeBody,
  });
  next();
});

// ── Routes ───────────────────────────────────────────────────────

// Rate limiting — prevents DoS and gas-drain attacks
// POST /attest triggers circuit execution + Starknet tx (expensive)
// so it’s tightly limited. GET endpoints are more permissive.
const attestLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute
  max: 10,             // max 10 attestations per minute per IP
  standardHeaders: true,
  legacyHeaders: false,
  message: {
    success: false,
    commitment: null,
    nullifier: null,
    transaction_hash: null,
    error: "Rate limit exceeded — max 10 attestations per minute",
  },
});

const checkLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,             // 60 queries per minute per IP
  standardHeaders: true,
  legacyHeaders: false,
});

// POST /attest — submit attestation for on-chain posting
app.use("/attest", attestLimiter, attestRoute);

// GET /check/:hash — check if attestation exists on-chain
app.use("/check", checkLimiter, checkRoute);

// GET /api/v1/health — simple health check
app.get("/api/v1/health", (_req: Request, res: Response) => {
  res.json({ status: "ok", timestamp: Date.now() });
});

// ── Global error handler ─────────────────────────────────────

app.use((err: Error, _req: Request, res: Response, _next: NextFunction) => {
  // Redact any witness data from error messages before logging
  const safeMessage = redactErrorMessage(err.message);
  logger.error("Unhandled error", {
    error: safeMessage,
    // Stack traces may contain witness data — redact those too
    stack: err.stack ? redactErrorMessage(err.stack) : undefined,
  });
  res.status(500).json({
    success: false,
    commitment: null,
    nullifier: null,
    transaction_hash: null,
    error: "Internal server error",
  });
});

// ── Start ────────────────────────────────────────────────────

app.listen(PORT, "0.0.0.0", () => {
  logger.info(`ZeroIntent Bridge Server running on port ${PORT}`);
  logger.info(`  POST /attest     — submit attestation`);
  logger.info(`  GET  /check/:hash — check attestation`);
  logger.info(`  GET  /api/v1/health — health check`);
  logger.info(`Starknet RPC: ${process.env.STARKNET_RPC_URL || "default"}`);
  logger.info(
    `Registry: ${process.env.REGISTRY_CONTRACT_ADDRESS?.substring(0, 18) || "NOT SET"}...`,
  );
});

export default app;
