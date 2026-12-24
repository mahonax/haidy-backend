import express from "express";
import crypto from "crypto";
import bcrypt from "bcryptjs";
import fs from "fs";
import path from "path";
import { pool } from "../db.js";
import { ADMIN_COOKIE_NAME, hashToken, requireAdminSession } from "../middleware/auth.js";
import { createRateLimiter } from "../middleware/rateLimit.js";

const router = express.Router();
const RECEIPT_DIR = path.resolve(process.env.RECEIPT_STORAGE_DIR || "./private_receipts");

const ALLOWED_STATUSES = new Set([
  "Pending Payment Verification",
  "Payment Verified",
  "Order Confirmed",
  "Shipped",
  "Delivered",
]);

function isSafeImageUrl(rawUrl) {
  const value = String(rawUrl || "").trim();
  if (!value) return false;
  if (value.startsWith("/") && !value.startsWith("//")) return true;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:";
  } catch {
    return false;
  }
}

async function logAdminAction(username, action, detail) {
  try {
    await pool.query(
      `INSERT INTO admin_audit_logs (username, action, detail) VALUES ($1, $2, $3)`,
      [username || "admin", action, String(detail || "").slice(0, 500)]
    );
  } catch (err) {
    console.error("[AUDIT_LOG_ERROR]", err?.message);
  }
}

router.post("/login", createRateLimiter({ keyPrefix: "admin-login", max: 10, windowMs: 60_000 }), async (req, res, next) => {
  try {
    const username = String(req.body?.username || "").trim();
    const password = String(req.body?.password || "");

    const expectedUser = process.env.ADMIN_USERNAME || "admin";
    const passwordHash = process.env.ADMIN_PASSWORD_HASH || "";

    const validUser = username === expectedUser;
    const validPass = passwordHash ? await bcrypt.compare(password, passwordHash) : false;

    if (!validUser || !validPass) {
      return res.status(401).json({ error: "Invalid credentials." });
    }

    const rawSessionToken = crypto.randomBytes(32).toString("hex");
    const csrfToken = crypto.randomBytes(24).toString("hex");
    const expiresAt = new Date(Date.now() + 12 * 60 * 60 * 1000);

    await pool.query("DELETE FROM admin_sessions WHERE expires_at <= NOW()");
    await pool.query(
      `INSERT INTO admin_sessions (token_hash, username, role, csrf_token, expires_at)
       VALUES ($1, $2, 'admin', $3, $4)`,
      [hashToken(rawSessionToken), username, csrfToken, expiresAt]
    );

    res.cookie(ADMIN_COOKIE_NAME, rawSessionToken, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "none",
      expires: expiresAt,
      path: "/",
    });

    await logAdminAction(username, "LOGIN", `تسجيل دخول الأدمن (${username})`);
    return res.json({ authenticated: true, username, csrfToken });
  } catch (err) {
    next(err);
  }
});

router.get("/session", requireAdminSession, (req, res) => {
  return res.json({
    authenticated: true,
    username: req.admin.username,
    role: req.admin.role,
    csrfToken: req.admin.csrf_token,
  });
});

router.post("/logout", requireAdminSession, async (req, res, next) => {
  try {
    await pool.query(`DELETE FROM admin_sessions WHERE token_hash = $1`, [req.admin.token_hash]);
    res.clearCookie(ADMIN_COOKIE_NAME, {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "none",
      path: "/",
    });
    return res.json({ loggedOut: true });
  } catch (err) {
    next(err);
  }
});

router.get("/stats", requireAdminSession, async (_req, res, next) => {
  try {
    const { rows } = await pool.query(`
      SELECT
        COUNT(*)::int AS "totalOrders",
        COUNT(*) FILTER (WHERE status = 'Pending Payment Verification')::int AS "pendingVerification",
        COALESCE(SUM(total) FILTER (WHERE payment_verified = TRUE OR status IN ('Order Confirmed','Shipped','Delivered')), 0)::int AS "confirmedRevenue",
        COUNT(*) FILTER (WHERE created_at >= NOW() - INTERVAL '1 day')::int AS "todayOrders"
      FROM orders
    `);
    res.json({ stats: rows[0] });
  } catch (err) {
    next(err);
  }
});

router.get("/audit-logs", requireAdminSession, async (_req, res, next) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, username, action, detail, created_at AS "createdAt"
       FROM admin_audit_logs ORDER BY id DESC LIMIT 100`
    );
    res.json({ logs: rows });
  } catch (err) {
    next(err);
  }
});

router.get("/orders", requireAdminSession, async (_req, res, next) => {
  try {
    const { rows } = await pool.query(`SELECT * FROM orders ORDER BY created_at DESC LIMIT 200`);
    const orders = rows.map((r) => ({
      id: r.id,
      createdAt: new Date(r.created_at).toISOString().slice(0, 16).replace("T", " "),
      customerName: r.customer_name,
      phoneLast4: r.phone_last4,
      city: r.city,
      address: r.address,
      paymentMethod: r.payment_method,
      paymentChannel: r.payment_channel,
      paymentReference: r.payment_reference,
      paymentVerified: r.payment_verified,
      status: r.status,
      shippingFee: r.shipping_fee,
      promoCode: r.promo_code,
      discountAmount: r.discount_amount,
      items: r.items_json,
      total: r.total,
      hasReceipt: Boolean(r.receipt_key),
      adminNote: r.admin_note || "",
    }));
    res.json({ orders });
  } catch (err) {
    next(err);
  }
});

router.get("/orders/export", requireAdminSession, async (_req, res, next) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, customer_name, phone, city, address, payment_method, status, total, created_at
       FROM orders ORDER BY created_at DESC LIMIT 500`
    );
    const escapeCsv = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const header = ["Order ID", "Customer", "Phone", "City", "Address", "Payment", "Status", "Total (EGP)", "Date"];
    const lines = rows.map((r) =>
      [
        r.id,
        r.customer_name,
        r.phone,
        r.city,
        r.address,
        r.payment_method,
        r.status,
        r.total,
        new Date(r.created_at).toISOString().slice(0, 16).replace("T", " "),
      ].map(escapeCsv).join(",")
    );

    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", 'attachment; filename="haidy-orders.csv"');
    res.send("\uFEFF" + [header.join(","), ...lines].join("\n"));
  } catch (err) {
    next(err);
  }
});

router.get("/orders/:id/receipt", requireAdminSession, async (req, res, next) => {
  try {
    const { rows } = await pool.query(`SELECT receipt_key, receipt_mime FROM orders WHERE id = $1`, [req.params.id]);
    const order = rows[0];
    if (!order?.receipt_key) {
      return res.status(404).json({ error: "Receipt not found" });
    }
    const safeName = path.basename(order.receipt_key);
    const fullPath = path.resolve(RECEIPT_DIR, safeName);
    if (!fullPath.startsWith(RECEIPT_DIR + path.sep) || !fs.existsSync(fullPath)) {
      return res.status(404).json({ error: "File missing" });
    }
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.type(order.receipt_mime || "image/jpeg");
    return res.sendFile(fullPath);
  } catch (err) {
    next(err);
  }
});

router.patch("/orders/:id/status", requireAdminSession, async (req, res, next) => {
  try {
    const status = String(req.body?.status || "");
    if (!ALLOWED_STATUSES.has(status)) {
      return res.status(400).json({ error: "Invalid status" });
    }
    const result = await pool.query(`UPDATE orders SET status = $1 WHERE id = $2`, [status, req.params.id]);
    if (result.rowCount === 0) return res.status(404).json({ error: "Order not found" });
    await logAdminAction(req.admin.username, "ORDER_STATUS", `تحديث #${req.params.id} إلى ${status}`);
    res.json({ ok: true });
  } catch (err) {
    next(err);
  }
});

router.patch("/orders/:id/note", requireAdminSession, async (req, res, next) => {
  try {
    const note = String(req.body?.note || "").trim().slice(0, 500);
    const result = await pool.query(`UPDATE orders SET admin_note = $1 WHERE id = $2`, [note, req.params.id]);
    if (result.rowCount === 0) return res.status(404).json({ error: "Order not found" });
    await logAdminAction(req.admin.username, "ORDER_NOTE", `تحديث ملاحظة الطلب #${req.params.id}`);
    res.json({ ok: true, adminNote: note });
  } catch (err) {
    next(err);
  }
});

router.patch("/orders/:id/verify-payment", requireAdminSession, async (req, res, next) => {
  try {
    const paymentVerified = Boolean(req.body?.paymentVerified);
    const status = paymentVerified ? "Payment Verified" : "Pending Payment Verification";
    const result = await pool.query(
      `UPDATE orders SET payment_verified = $1, status = $2 WHERE id = $3`,
      [paymentVerified, status, req.params.id]
    );
    if (result.rowCount === 0) return res.status(404).json({ error: "Order not found" });
    await logAdminAction(req.admin.username, "VERIFY_PAYMENT", `${paymentVerified ? "تأكيد" : "إلغاء"} دفع #${req.params.id}`);
    res.json({ ok: true, paymentVerified, status });
  } catch (err) {
    next(err);
  }
});

router.post("/orders/:id/notify-confirmed", requireAdminSession, async (req, res, next) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, customer_name, phone, phone_last4, total FROM orders WHERE id = $1`,
      [req.params.id]
    );
    const order = rows[0];
    if (!order) return res.status(404).json({ error: "Order not found" });

    const digits = order.phone.startsWith("0") ? `2${order.phone}` : order.phone;
    await logAdminAction(req.admin.username, "NOTIFY_CONFIRMED", `تجهيز إشعار واتساب للطلب #${order.id}`);
    res.json({
      sent: true,
      orderId: order.id,
      whatsappPhone: digits,
      phone: order.phone,
      phoneLast4: order.phone_last4,
    });
  } catch (err) {
    next(err);
  }
});

router.get("/products", requireAdminSession, async (_req, res, next) => {
  try {
    const { rows } = await pool.query(`SELECT * FROM products ORDER BY created_at DESC`);
    res.json({
      products: rows.map((p) => ({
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
      })),
    });
  } catch (err) {
    next(err);
  }
});

router.post("/products", requireAdminSession, async (req, res, next) => {
  try {
    const b = req.body || {};
    const nameAr = String(b.nameAr || "").trim();
    const price = Number(b.price || 0);
    if (!nameAr || !Number.isFinite(price) || price <= 0) {
      return res.status(400).json({ error: "Invalid product name or price." });
    }
    const variants = Array.isArray(b.variants) ? b.variants : [];
    if (variants.some((v) => !isSafeImageUrl(v?.image))) {
      return res.status(400).json({ error: "Unsafe variant image URL." });
    }

    const id = `prd-${Date.now()}`;
    const defaultStock = { S: 10, M: 10, L: 10, XL: 10 };
    const { rows } = await pool.query(
      `INSERT INTO products (
        id, category_id, name_ar, name_en, price, old_price, sizes_json, variants_json, stock_json,
        badge_ar, badge_en, description_ar, description_en
      ) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8::jsonb,$9::jsonb,$10,$11,$12,$13)
      RETURNING *`,
      [
        id,
        String(b.category || "dresses"),
        nameAr,
        String(b.nameEn || nameAr).trim(),
        price,
        b.oldPrice ? Number(b.oldPrice) : null,
        JSON.stringify(Array.isArray(b.sizes) ? b.sizes : ["S", "M", "L", "XL"]),
        JSON.stringify(variants),
        JSON.stringify(b.stock && typeof b.stock === "object" ? b.stock : defaultStock),
        String(b.badgeAr || "جديد"),
        String(b.badgeEn || "New"),
        String(b.descriptionAr || ""),
        String(b.descriptionEn || ""),
      ]
    );
    const p = rows[0];
    await logAdminAction(req.admin.username, "PRODUCT_ADD", `إضافة منتج: ${p.name_ar}`);
    res.status(201).json({
      product: {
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
      },
    });
  } catch (err) {
    next(err);
  }
});

router.patch("/products/:id", requireAdminSession, async (req, res, next) => {
  try {
    const b = req.body || {};
    const price = b.price !== undefined ? Number(b.price) : null;
    if (price !== null && (!Number.isFinite(price) || price <= 0)) {
      return res.status(400).json({ error: "Invalid price" });
    }
    const { rows } = await pool.query(
      `UPDATE products
       SET
         name_ar = COALESCE($1, name_ar),
         name_en = COALESCE($2, name_en),
         price = COALESCE($3, price),
         old_price = $4,
         category_id = COALESCE($5, category_id),
         stock_json = COALESCE($6::jsonb, stock_json)
       WHERE id = $7
       RETURNING *`,
      [
        b.nameAr ? String(b.nameAr).trim() : null,
        b.nameEn ? String(b.nameEn).trim() : null,
        price,
        b.oldPrice !== undefined ? (b.oldPrice ? Number(b.oldPrice) : null) : null,
        b.category ? String(b.category) : null,
        b.stock ? JSON.stringify(b.stock) : null,
        req.params.id,
      ]
    );
    if (!rows[0]) return res.status(404).json({ error: "Product not found" });
    const p = rows[0];
    await logAdminAction(req.admin.username, "PRODUCT_UPDATE", `تعديل منتج: ${p.name_ar}`);
    res.json({
      product: {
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
      },
    });
  } catch (err) {
    next(err);
  }
});

router.delete("/products/:id", requireAdminSession, async (req, res, next) => {
  try {
    const result = await pool.query(`DELETE FROM products WHERE id = $1`, [req.params.id]);
    if (result.rowCount === 0) return res.status(404).json({ error: "Product not found" });
    await logAdminAction(req.admin.username, "PRODUCT_DELETE", `حذف منتج: ${req.params.id}`);
    res.json({ deleted: true });
  } catch (err) {
    next(err);
  }
});

router.get("/categories", requireAdminSession, async (_req, res, next) => {
  try {
    const { rows } = await pool.query(`SELECT id, name_ar AS "nameAr", name_en AS "nameEn" FROM categories ORDER BY id`);
    res.json({ categories: rows });
  } catch (err) {
    next(err);
  }
});

router.post("/categories", requireAdminSession, async (req, res, next) => {
  try {
    const id = `cat-${Date.now()}`;
    const nameAr = String(req.body?.nameAr || "").trim();
    const nameEn = String(req.body?.nameEn || nameAr).trim();
    if (!nameAr) return res.status(400).json({ error: "Arabic category name is required" });
    const { rows } = await pool.query(
      `INSERT INTO categories (id, name_ar, name_en) VALUES ($1, $2, $3) RETURNING id, name_ar AS "nameAr", name_en AS "nameEn"`,
      [id, nameAr, nameEn]
    );
    await logAdminAction(req.admin.username, "CATEGORY_ADD", `إضافة قسم: ${nameAr}`);
    res.status(201).json({ category: rows[0] });
  } catch (err) {
    next(err);
  }
});

router.delete("/categories/:id", requireAdminSession, async (req, res, next) => {
  try {
    const result = await pool.query(`DELETE FROM categories WHERE id = $1 AND id <> 'all'`, [req.params.id]);
    if (result.rowCount === 0) return res.status(404).json({ error: "Category not found" });
    await logAdminAction(req.admin.username, "CATEGORY_DELETE", `حذف قسم: ${req.params.id}`);
    res.json({ deleted: true });
  } catch (err) {
    next(err);
  }
});

router.get("/promos", requireAdminSession, async (_req, res, next) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, code, creator, type, value, active, usage_count AS "usageCount" FROM promo_codes ORDER BY created_at DESC`
    );
    res.json({ promos: rows });
  } catch (err) {
    next(err);
  }
});

router.post("/promos", requireAdminSession, async (req, res, next) => {
  try {
    const id = `promo-${Date.now()}`;
    const code = String(req.body?.code || "").trim().toUpperCase();
    const creator = String(req.body?.creator || "").trim();
    const type = req.body?.type === "fixed" ? "fixed" : "percent";
    const value = Number(req.body?.value || 0);
    if (!code || !Number.isFinite(value) || value <= 0) {
      return res.status(400).json({ error: "Invalid promo code or value" });
    }
    const { rows } = await pool.query(
      `INSERT INTO promo_codes (id, code, creator, type, value, active)
       VALUES ($1,$2,$3,$4,$5,TRUE)
       RETURNING id, code, creator, type, value, active, usage_count AS "usageCount"`,
      [id, code, creator, type, value]
    );
    await logAdminAction(req.admin.username, "PROMO_ADD", `إنشاء كود: ${code}`);
    res.status(201).json({ promo: rows[0] });
  } catch (err) {
    next(err);
  }
});

router.patch("/promos/:id/toggle", requireAdminSession, async (req, res, next) => {
  try {
    const { rows } = await pool.query(
      `UPDATE promo_codes SET active = NOT active WHERE id = $1
       RETURNING id, code, creator, type, value, active, usage_count AS "usageCount"`,
      [req.params.id]
    );
    if (!rows[0]) return res.status(404).json({ error: "Promo not found" });
    await logAdminAction(req.admin.username, "PROMO_TOGGLE", `${rows[0].active ? "تفعيل" : "إيقاف"} كود: ${rows[0].code}`);
    res.json({ promo: rows[0] });
  } catch (err) {
    next(err);
  }
});

router.delete("/promos/:id", requireAdminSession, async (req, res, next) => {
  try {
    const result = await pool.query(`DELETE FROM promo_codes WHERE id = $1`, [req.params.id]);
    if (result.rowCount === 0) return res.status(404).json({ error: "Promo not found" });
    await logAdminAction(req.admin.username, "PROMO_DELETE", `حذف كود: ${req.params.id}`);
    res.json({ deleted: true });
  } catch (err) {
    next(err);
  }
});

export default router;
