import express from "express";
import helmet from "helmet";
import cors from "cors";
import cookieParser from "cookie-parser";
import dotenv from "dotenv";
import storeRoutes from "./routes/store.js";
import adminRoutes from "./routes/admin.js";

dotenv.config();

const app = express();
const port = Number(process.env.PORT || 4000);

// Required behind Nginx / Cloudflare / Render / Railway for accurate req.ip and rate limiting
app.set("trust proxy", 1);

const allowedOrigins = (process.env.CORS_ORIGINS || "https://haidy.com,https://www.haidy.com")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
app.use(
  cors({
    origin(origin, cb) {
      if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
      return cb(new Error("Not allowed by CORS"));
    },
    credentials: true,
  })
);
app.use(express.json({ limit: "1mb" }));
app.use(cookieParser());

app.get("/health", (_req, res) => res.json({ ok: true }));
app.use("/", storeRoutes);
app.use("/admin", adminRoutes);

app.use((err, _req, res, _next) => {
  console.error("[API_ERROR]", err?.message || err);

  if (err?.code === "LIMIT_FILE_SIZE") {
    return res.status(413).json({ error: "Receipt file exceeds 5MB limit." });
  }
  if (err?.message?.includes("format") || err?.message?.includes("CORS")) {
    return res.status(400).json({ error: err.message });
  }

  const isProd = process.env.NODE_ENV === "production";
  return res.status(500).json({
    error: isProd ? "Internal server error" : err?.message || "Internal server error",
  });
});

app.listen(port, () => {
  console.log(`HAIDY API running on port ${port}`);
});
