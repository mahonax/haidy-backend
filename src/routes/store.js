import express from "express";
import crypto from "crypto";
import multer from "multer";
import path from "path";
import fs from "fs";
import { pool } from "../db.js";
import { createRateLimiter } from "../middleware/rateLimit.js";

const router = express.Router();

const SHIPPING_FEE = 100;
const MAX_QTY = 10;
const ALLOWED_MIMES = new Set(["image/jpeg", "image/png", "image/webp"]);
const RECEIPT_DIR = path.resolve(process.env.RECEIPT_STORAGE_DIR || "./private_receipts");
fs.mkdirSync(RECEIPT_DIR, { recursive: true });

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (_req, file, cb) => {
    if (!ALLOWED_MIMES.has(file.mimetype)) {
      return cb(new Error("Unsupported receipt format"));
    }
    cb(null, true);
  },
});

function detectImageTypeFromBytes(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 12) return null;
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return { mime: "image/jpeg", ext: "jpg" };
  }
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return { mime: "image/png", ext: "png" };
  }
  if (
    buf.subarray(0, 4).toString("ascii") === "RIFF" &&
    buf.subarray(8, 12).toString("ascii") === "WEBP"
  ) {
    return { mime: "image/webp", ext: "webp" };
  }
  return null;
}

function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function normalizeEgyptPhone(raw) {
  const digits = String(raw || "").replace(/\D/g, "");
  if (digits.startsWith("20") && digits.length === 12) return `0${digits.slice(2)}`;
  return digits;
}

function isValidEgyptPhone(phone) {
  return /^01[0125]\d{8}$/.test(phone);
}

function toPublicOrder(row) {
  const items = Array.isArray(row.items_json) ? row.items_json : [];
  return {
    id: row.id,
    createdAt: new Date(row.created_at).toISOString().slice(0, 16).replace("T", " "),
    customerName: row.customer_name,
    phoneLast4: row.phone_last4,
    city: row.city,
    address: row.address,
    paymentMethod: row.payment_method,
    paymentChannel: row.payment_channel,
    paymentReference: row.payment_reference,
    paymentVerified: row.payment_verified,
    status: row.status,
    shippingFee: row.shipping_fee,
    promoCode: row.promo_code,
    discountAmount: row.discount_amount,
    items,
    total: row.total,
    hasReceipt: Boolean(row.receipt_key),
  };
}

async function computeOrderPricing(itemsInput, promoCodeInput) {
  if (!Array.isArray(itemsInput) || itemsInput.length === 0) {
    return { error: "Cart is empty" };
  }

  const normalizedItems = [];
  let subtotal = 0;

  for (const item of itemsInput) {
    const qty = Math.min(MAX_QTY, Math.max(1, Number(item?.qty || 0)));
    if (!item?.productId || !Number.isFinite(qty)) {
      return { error: "Invalid cart item" };
    }

    const { rows } = await pool.query(
      `SELECT id, name_ar, name_en, price, variants_json FROM products WHERE id = $1`,
      [String(item.productId)]
    );
    const prod = rows[0];
    if (!prod) {
      return { error: `Product not found: ${item.productId}` };
    }

    const variants = Array.isArray(prod.variants_json) ? prod.variants_json : [];
    const variant = variants.find((v) => v.id === item.variantId) || variants[0] || {};

    const unitPrice = Number(prod.price);
    subtotal += unitPrice * qty;

    normalizedItems.push({
      productId: prod.id,
      variantId: variant.id || "default",
      nameAr: prod.name_ar,
      nameEn: prod.name_en,
      size: String(item.size || "M").slice(0, 8),
      colorNameAr: variant.colorNameAr || "",
      colorNameEn: variant.colorNameEn || "",
      colorHex: variant.colorHex || "#6E1535",
      qty,
      price: unitPrice,
      image: variant.image || "",
    });
  }

  let discountAmount = 0;
  let appliedCode = "";

  const cleanCode = String(promoCodeInput || "").trim().toUpperCase();
  if (cleanCode) {
    const { rows } = await pool.query(
      `SELECT code, type, value, active FROM promo_codes WHERE code = $1 AND active = TRUE`,
      [cleanCode]
    );
    const promo = rows[0];
    if (promo) {
      appliedCode = promo.code;
      discountAmount =
        promo.type === "percent"
          ? Math.min(subtotal, Math.round((subtotal * Number(promo.value)) / 100))
          : Math.min(subtotal, Number(promo.value));
    }
  }

  const total = Math.max(0, subtotal - discountAmount) + SHIPPING_FEE;
  return { normalizedItems, subtotal, discountAmount, appliedCode, shippingFee: SHIPPING_FEE, total };
}

router.get("/catalog", async (_req, res, next) => {
  try {
    const [cats, prods] = await Promise.all([
      pool.query(`SELECT id, name_ar AS "nameAr", name_en AS "nameEn" FROM categories ORDER BY id`),
      pool.query(`SELECT * FROM products ORDER BY created_at DESC`),
    ]);

    const products = prods.rows.map((p) => ({
      id: p.id,
      category: p.category_id,
      nameAr: p.name_ar,
      nameEn: p.name_en,
      price: p.price,
      oldPrice: p.old_price,
      sizes: p.sizes_json,
      variants: p.variants_json,
      stock: p.stock_json || {},
      badgeAr: p.badge_ar,
      badgeEn: p.badge_en,
      descriptionAr: p.description_ar,
      descriptionEn: p.description_en,
    }));

    res.json({ categories: cats.rows, products });
  } catch (err) {
    next(err);
  }
});

router.post("/promos/validate", createRateLimiter({ keyPrefix: "promo", max: 40 }), async (req, res, next) => {
  try {
    const pricing = await computeOrderPricing(req.body?.items, req.body?.code);
    if (pricing.error) {
      return res.status(400).json({ valid: false, error: pricing.error });
    }
    if (!pricing.appliedCode) {
      return res.status(404).json({ valid: false, error: "Invalid or inactive promo code." });
    }
    return res.json({
      valid: true,
      code: pricing.appliedCode,
      subtotal: pricing.subtotal,
      discountAmount: pricing.discountAmount,
      shippingFee: pricing.shippingFee,
      total: pricing.total,
    });
  } catch (err) {
    next(err);
  }
});

router.post("/orders", createRateLimiter({ keyPrefix: "orders", max: 20 }), async (req, res, next) => {
  try {
    const customerName = String(req.body?.customerName || "").trim();
    const phone = normalizeEgyptPhone(req.body?.phone);
    const city = String(req.body?.city || "القاهرة").trim();
    const address = String(req.body?.address || "").trim();
    const paymentMethod = req.body?.paymentMethod === "COD" ? "COD" : "MANUAL_TRANSFER";
    const paymentReference = String(req.body?.paymentReference || "").trim().slice(0, 100);

    if (customerName.length < 2 || !isValidEgyptPhone(phone) || address.length < 8) {
      return res.status(400).json({ error: "Invalid customer or address details." });
    }

    const pricing = await computeOrderPricing(req.body?.items, req.body?.promoCode);
    if (pricing.error) {
      return res.status(400).json({ error: pricing.error });
    }

    const orderId = `HD-${crypto.randomInt(10000, 99999)}`;
    const receiptUploadToken = paymentMethod === "MANUAL_TRANSFER" ? crypto.randomBytes(24).toString("hex") : null;
    const status = paymentMethod === "MANUAL_TRANSFER" ? "Pending Payment Verification" : "Order Confirmed";
    const paymentChannel = paymentMethod === "MANUAL_TRANSFER" ? "InstaPay" : "COD";
    const phoneLast4 = phone.slice(-4);

    const client = await pool.connect();
    let row;
    try {
      await client.query("BEGIN");

      // Check and decrement stock for each item
      for (const item of pricing.normalizedItems) {
        const prodRes = await client.query(
          `SELECT stock_json FROM products WHERE id = $1 FOR UPDATE`,
          [item.productId]
        );
        const stock = prodRes.rows[0]?.stock_json || {};
        if (Object.keys(stock).length > 0 && stock[item.size] !== undefined) {
          const available = Number(stock[item.size]);
          if (available < item.qty) {
            await client.query("ROLLBACK");
            return res.status(409).json({
              error: `الكمية غير متوفرة حالياً للمقاس ${item.size} من "${item.nameAr}"`,
            });
          }
          stock[item.size] = available - item.qty;
          await client.query(
            `UPDATE products SET stock_json = $1::jsonb WHERE id = $2`,
            [JSON.stringify(stock), item.productId]
          );
        }
      }

      if (paymentMethod === "COD" && pricing.appliedCode) {
        await client.query(
          `UPDATE promo_codes SET usage_count = usage_count + 1 WHERE code = $1`,
          [pricing.appliedCode]
        );
      }

      const insertRes = await client.query(
        `INSERT INTO orders (
          id, customer_name, phone, phone_last4, city, address,
          payment_method, payment_channel, payment_reference, payment_verified,
          status, shipping_fee, promo_code, discount_amount, items_json, total, receipt_token
        ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,FALSE,$10,$11,$12,$13,$14::jsonb,$15,$16)
        RETURNING *`,
        [
          orderId,
          customerName,
          phone,
          phoneLast4,
          city,
          address,
          paymentMethod,
          paymentChannel,
          paymentReference,
          status,
          pricing.shippingFee,
          pricing.appliedCode,
          pricing.discountAmount,
          JSON.stringify(pricing.normalizedItems),
          pricing.total,
          receiptUploadToken,
        ]
      );
      row = insertRes.rows[0];
      await client.query("COMMIT");
    } catch (e) {
      await client.query("ROLLBACK");
      throw e;
    } finally {
      client.release();
    }

    return res.status(201).json({
      order: toPublicOrder(row),
      receiptUploadToken,
    });
  } catch (err) {
    next(err);
  }
});

router.post(
  "/orders/:id/receipt",
  createRateLimiter({ keyPrefix: "receipt", max: 15 }),
  upload.single("receipt"),
  async (req, res, next) => {
    try {
      const orderId = String(req.params.id || "").trim();
      const token = String(req.get("x-receipt-token") || "").trim();
      if (!req.file || !token) {
        return res.status(400).json({ error: "Receipt file and upload token are required." });
      }

      const detected = detectImageTypeFromBytes(req.file.buffer);
      if (!detected || !ALLOWED_MIMES.has(detected.mime)) {
        return res.status(400).json({ error: "Invalid image signature. Upload JPG, PNG, or WEBP." });
      }

      const { rows } = await pool.query(
        `SELECT id, receipt_token, promo_code FROM orders WHERE id = $1`,
        [orderId]
      );
      const order = rows[0];
      if (!order || !order.receipt_token || !safeEqual(order.receipt_token, token)) {
        return res.status(403).json({ error: "Invalid or already-used receipt upload token." });
      }

      const fileKey = `${orderId}-${crypto.randomBytes(8).toString("hex")}.${detected.ext}`;
      const fullPath = path.join(RECEIPT_DIR, fileKey);
      if (!fullPath.startsWith(RECEIPT_DIR + path.sep)) {
        return res.status(400).json({ error: "Invalid storage path." });
      }
      await fs.promises.writeFile(fullPath, req.file.buffer);

      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await client.query(
          `UPDATE orders
           SET receipt_key = $1, receipt_mime = $2, receipt_size = $3, receipt_token = NULL
           WHERE id = $4`,
          [fileKey, detected.mime, req.file.size, orderId]
        );
        if (order.promo_code) {
          await client.query(
            `UPDATE promo_codes SET usage_count = usage_count + 1 WHERE code = $1`,
            [order.promo_code]
          );
        }
        await client.query("COMMIT");
      } catch (e) {
        await client.query("ROLLBACK");
        throw e;
      } finally {
        client.release();
      }

      return res.json({ uploaded: true, orderId });
    } catch (err) {
      next(err);
    }
  }
);

router.post("/orders/track", createRateLimiter({ keyPrefix: "track", max: 25, windowMs: 60_000 }), async (req, res, next) => {
  try {
    const orderId = String(req.body?.orderId || "").trim().toUpperCase();
    const phoneLast4 = String(req.body?.phoneLast4 || "").replace(/\D/g, "").slice(-4);

    if (!orderId || phoneLast4.length !== 4) {
      return res.status(400).json({ error: "Order ID and last 4 phone digits are required." });
    }

    const { rows } = await pool.query(
      `SELECT * FROM orders WHERE UPPER(id) = $1 AND phone_last4 = $2`,
      [orderId, phoneLast4]
    );

    if (!rows[0]) {
      return res.status(404).json({ error: "Order not found or phone mismatch." });
    }

    return res.json({ order: toPublicOrder(rows[0]) });
  } catch (err) {
    next(err);
  }
});

export default router;
