import crypto from "crypto";
import { pool } from "../db.js";

export const ADMIN_COOKIE_NAME = "haidy_admin_session";

export function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export async function requireAdminSession(req, res, next) {
  try {
    const rawCookie = req.cookies?.[ADMIN_COOKIE_NAME];
    if (!rawCookie) {
      return res.status(401).json({ error: "Unauthorized" });
    }

    const tokenHash = hashToken(rawCookie);
    const { rows } = await pool.query(
      `SELECT token_hash, username, role, csrf_token, expires_at
       FROM admin_sessions
       WHERE token_hash = $1 AND expires_at > NOW()`,
      [tokenHash]
    );

    const session = rows[0];
    if (!session) {
      return res.status(401).json({ error: "Session expired" });
    }

    if (["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) {
      const csrfHeader = req.get("x-csrf-token") || "";
      if (!safeEqual(csrfHeader, session.csrf_token)) {
        return res.status(403).json({ error: "Invalid CSRF token" });
      }
    }

    if (!["admin", "owner", "ops"].includes(session.role)) {
      return res.status(403).json({ error: "Forbidden" });
    }

    req.admin = session;
    return next();
  } catch (err) {
    return next(err);
  }
}
