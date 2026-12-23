CREATE TABLE IF NOT EXISTS categories (
  id TEXT PRIMARY KEY,
  name_ar TEXT NOT NULL,
  name_en TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS products (
  id TEXT PRIMARY KEY,
  category_id TEXT NOT NULL REFERENCES categories(id),
  name_ar TEXT NOT NULL,
  name_en TEXT NOT NULL,
  price INTEGER NOT NULL CHECK (price > 0),
  old_price INTEGER,
  sizes_json JSONB NOT NULL DEFAULT '["S","M","L","XL"]'::jsonb,
  variants_json JSONB NOT NULL DEFAULT '[]'::jsonb,
  stock_json JSONB NOT NULL DEFAULT '{"S":10,"M":10,"L":10,"XL":10}'::jsonb,
  badge_ar TEXT DEFAULT '',
  badge_en TEXT DEFAULT '',
  description_ar TEXT DEFAULT '',
  description_en TEXT DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS promo_codes (
  id TEXT PRIMARY KEY,
  code TEXT UNIQUE NOT NULL,
  creator TEXT NOT NULL DEFAULT '',
  type TEXT NOT NULL CHECK (type IN ('percent', 'fixed')),
  value INTEGER NOT NULL CHECK (value > 0),
  active BOOLEAN NOT NULL DEFAULT TRUE,
  usage_count INTEGER NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS orders (
  id TEXT PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  customer_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  phone_last4 TEXT NOT NULL,
  city TEXT NOT NULL,
  address TEXT NOT NULL,
  payment_method TEXT NOT NULL CHECK (payment_method IN ('MANUAL_TRANSFER', 'COD')),
  payment_channel TEXT NOT NULL,
  payment_reference TEXT NOT NULL DEFAULT '',
  payment_verified BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL,
  shipping_fee INTEGER NOT NULL DEFAULT 100,
  promo_code TEXT NOT NULL DEFAULT '',
  discount_amount INTEGER NOT NULL DEFAULT 0,
  items_json JSONB NOT NULL,
  total INTEGER NOT NULL,
  receipt_token TEXT,
  receipt_key TEXT,
  receipt_mime TEXT,
  receipt_size INTEGER,
  admin_note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash TEXT PRIMARY KEY,
  username TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'admin',
  csrf_token TEXT NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS admin_audit_logs (
  id BIGSERIAL PRIMARY KEY,
  username TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Safe migrations for existing databases
ALTER TABLE products
  ADD COLUMN IF NOT EXISTS stock_json JSONB NOT NULL DEFAULT '{"S":10,"M":10,"L":10,"XL":10}'::jsonb;

ALTER TABLE orders
  ADD COLUMN IF NOT EXISTS admin_note TEXT NOT NULL DEFAULT '';

INSERT INTO categories (id, name_ar, name_en) VALUES
  ('all', 'الكل', 'All'),
  ('dresses', 'الفساتين', 'Dresses'),
  ('skirts', 'الجيبات', 'Skirts'),
  ('gym', 'ملابس الجيم', 'Gym Wear')
ON CONFLICT (id) DO NOTHING;
