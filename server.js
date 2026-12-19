const crypto = require('crypto');
const express = require('express');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const app = express();
const PORT = process.env.PORT || 3000;
const DEFAULT_MANAGER_PIN = process.env.POS_MANAGER_PIN || '1234';
const SHOP_OFFSET_MINUTES = 7 * 60; // Asia/Phnom_Penh (+07:00)

const ALL_PERMISSIONS = [
  'register',
  'shift',
  'cash_drawer',
  'customer_screen',
  'customer_ad',
  'stock_adjust',
  'catalogue',
  'receipts',
  'reports',
  'fx_rates',
  'business_settings',
  'pin_manager',
  'users_roles'
];

const db = new DatabaseSync('pos.db');
db.exec('PRAGMA foreign_keys = ON;');

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(':')) return false;
  const [salt, originalHex] = storedHash.split(':');
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  const originalBuf = Buffer.from(originalHex, 'hex');
  if (derivedBuf.length !== originalBuf.length) return false;
  return crypto.timingSafeEqual(derivedBuf, originalBuf);
}

function getShopSettingsRow() {
  return db.prepare('SELECT id, business_name, manager_pin FROM shop_settings WHERE id = 1').get();
}

function getCurrentManagerPin() {
  const row = getShopSettingsRow();
  return row && row.manager_pin ? String(row.manager_pin) : DEFAULT_MANAGER_PIN;
}

function getCurrentBusinessName() {
  const row = getShopSettingsRow();
  return row && row.business_name ? String(row.business_name) : "Franco's Grill";
}

function isValidManagerPin(pin) {
  return String(pin || '').trim() === getCurrentManagerPin();
}

function requireManagerPin(req, res, next) {
  const pin = req.body && req.body.manager_pin;
  if (!isValidManagerPin(pin)) {
    return res.status(403).json({ error: 'Manager PIN required (invalid PIN).' });
  }
  next();
}

function getShopDateString(dateObj = new Date()) {
  const shifted = new Date(dateObj.getTime() + SHOP_OFFSET_MINUTES * 60 * 1000);
  return shifted.toISOString().slice(0, 10);
}

function getShopCompactDateString(dateObj = new Date()) {
  return getShopDateString(dateObj).replace(/-/g, '');
}

function runInTransaction(fn) {
  db.exec('BEGIN');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    try {
      db.exec('ROLLBACK');
    } catch (_) {
      // Ignore rollback errors if no transaction is active
    }
    throw err;
  }
}

db.exec(`
  CREATE TABLE IF NOT EXISTS shop_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    business_name TEXT NOT NULL DEFAULT 'Franco''s Grill',
    manager_pin TEXT NOT NULL DEFAULT '1234',
    updated_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  INSERT OR IGNORE INTO shop_settings (id, business_name, manager_pin)
  VALUES (1, 'Franco''s Grill', '${DEFAULT_MANAGER_PIN.replace(/'/g, "''")}');

  CREATE TABLE IF NOT EXISTS currencies (
    code TEXT PRIMARY KEY,
    symbol TEXT NOT NULL,
    decimals INTEGER NOT NULL DEFAULT 2 CHECK (decimals >= 0 AND decimals <= 4),
    rate_per_usd_unit INTEGER NOT NULL CHECK (rate_per_usd_unit > 0),
    cash_rounding_step INTEGER NOT NULL DEFAULT 1 CHECK (cash_rounding_step >= 1)
  );

  INSERT OR IGNORE INTO currencies (code, symbol, decimals, rate_per_usd_unit, cash_rounding_step) VALUES
    ('USD', '$', 2, 100, 1),
    ('KHR', '៛', 0, 4100, 100),
    ('PHP', '₱', 2, 5800, 1);

  CREATE TABLE IF NOT EXISTS categories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE
  );

  CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category_id INTEGER REFERENCES categories(id) ON DELETE SET NULL,
    sku TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    price_usd_cents INTEGER NOT NULL CHECK (price_usd_cents >= 0),
    cost_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (cost_usd_cents >= 0),
    tax_rate_bps INTEGER NOT NULL DEFAULT 0 CHECK (tax_rate_bps >= 0 AND tax_rate_bps <= 10000),
    stock_quantity INTEGER NOT NULL DEFAULT 0 CHECK (stock_quantity >= 0),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS inventory_movements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity_delta INTEGER NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('INITIAL', 'RESTOCK', 'SALE', 'RETURN', 'ADJUSTMENT')),
    reference_sale_id INTEGER,
    note TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    contact_number TEXT NOT NULL DEFAULT '',
    address TEXT NOT NULL DEFAULT '',
    id_number TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL,
    approval_status TEXT NOT NULL DEFAULT 'PENDING' CHECK (approval_status IN ('PENDING', 'APPROVED', 'REJECTED')),
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS sales (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    receipt_number TEXT NOT NULL UNIQUE,
    currency_code TEXT NOT NULL REFERENCES currencies(code),
    total_usd_cents INTEGER NOT NULL CHECK (total_usd_cents >= 0),
    status TEXT NOT NULL DEFAULT 'COMPLETED' CHECK (status IN ('COMPLETED', 'REFUNDED')),
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS sale_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sale_id INTEGER NOT NULL REFERENCES sales(id) ON DELETE CASCADE,
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    unit_price_usd_cents INTEGER NOT NULL CHECK (unit_price_usd_cents >= 0)
  );
`);

// Seed a default OWNER account if no users exist yet
const existingUsers = db.prepare('SELECT COUNT(*) AS count FROM users').get();
if (!existingUsers || existingUsers.count === 0) {
  db.prepare(`
    INSERT INTO users (username, full_name, role, approval_status, password_hash)
    VALUES (?, ?, 'OWNER', 'APPROVED', ?)
  `).run('owner', 'Shop Owner', hashPassword('admin123'));
}

app.use(express.json({ limit: '15mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function getSessionUser(req) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) return null;
  return db.prepare(`
    SELECT u.id, u.username, u.full_name, u.role, u.approval_status
    FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token = ?
  `).get(token);
}

function requireAuth(req, res, next) {
  const user = getSessionUser(req);
  if (!user) return res.status(401).json({ error: 'Authentication required.' });
  if (user.approval_status !== 'APPROVED') {
    return res.status(403).json({ error: 'Account is not approved.' });
  }
  req.user = user;
  next();
}

app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    businessName: getCurrentBusinessName(),
    date: getShopDateString(),
    permissionsCount: ALL_PERMISSIONS.length
  });
});

app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE username = ?').get(String(username || '').trim());
  if (!user || !verifyPassword(String(password || ''), user.password_hash)) {
    return res.status(401).json({ error: 'Invalid username or password.' });
  }
  if (user.approval_status !== 'APPROVED') {
    return res.status(403).json({ error: `Account status is ${user.approval_status}.` });
  }

  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions (token, user_id) VALUES (?, ?)').run(token, user.id);
  res.json({
    token,
    user: {
      id: user.id,
      username: user.username,
      full_name: user.full_name,
      role: user.role
    }
  });
});

app.get('/api/currencies', (req, res) => {
  const rows = db.prepare('SELECT * FROM currencies ORDER BY code').all();
  res.json({ currencies: rows });
});

app.get('/api/products', (req, res) => {
  const rows = db.prepare('SELECT * FROM products WHERE is_active = 1 ORDER BY name').all();
  res.json({ products: rows });
});

app.post('/api/products', requireAuth, requireManagerPin, (req, res) => {
  const { sku, name, price_usd_cents = 0, cost_usd_cents = 0, stock_quantity = 0 } = req.body || {};
  if (!sku || !name) {
    return res.status(400).json({ error: 'sku and name are required.' });
  }

  const created = runInTransaction(() => {
    const info = db.prepare(`
      INSERT INTO products (sku, name, price_usd_cents, cost_usd_cents, stock_quantity)
      VALUES (?, ?, ?, ?, ?)
    `).run(
      String(sku).trim(),
      String(name).trim(),
      Number(price_usd_cents),
      Number(cost_usd_cents),
      Number(stock_quantity)
    );

    const productId = Number(info.lastInsertRowid);
    db.prepare(`
      INSERT INTO inventory_movements (product_id, quantity_delta, reason, note)
      VALUES (?, ?, 'INITIAL', 'Initial stock')
    `).run(productId, Number(stock_quantity));

    return db.prepare('SELECT * FROM products WHERE id = ?').get(productId);
  });

  res.status(201).json({ product: created });
});

app.post('/api/sales', requireAuth, (req, res) => {
  const { currency_code = 'USD', items = [] } = req.body || {};
  if (!Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'At least one item is required.' });
  }

  const result = runInTransaction(() => {
    let totalUsdCents = 0;
    const normalizedItems = [];

    for (const item of items) {
      const product = db.prepare('SELECT * FROM products WHERE id = ? AND is_active = 1').get(item.product_id);
      const qty = Number(item.quantity || 0);
      if (!product || qty <= 0) {
        throw new Error('Invalid product or quantity.');
      }
      if (product.stock_quantity < qty) {
        throw new Error(`Insufficient stock for ${product.name}.`);
      }
      totalUsdCents += product.price_usd_cents * qty;
      normalizedItems.push({ product, qty });
    }

    const receiptNumber = `RCP-${getShopCompactDateString()}-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const saleInfo = db.prepare(`
      INSERT INTO sales (receipt_number, currency_code, total_usd_cents)
      VALUES (?, ?, ?)
    `).run(receiptNumber, String(currency_code).toUpperCase(), totalUsdCents);

    const saleId = Number(saleInfo.lastInsertRowid);
    for (const { product, qty } of normalizedItems) {
      db.prepare(`
        INSERT INTO sale_items (sale_id, product_id, quantity, unit_price_usd_cents)
        VALUES (?, ?, ?, ?)
      `).run(saleId, product.id, qty, product.price_usd_cents);

      db.prepare(`
        UPDATE products SET stock_quantity = stock_quantity - ? WHERE id = ?
      `).run(qty, product.id);

      db.prepare(`
        INSERT INTO inventory_movements (product_id, quantity_delta, reason, reference_sale_id, note)
        VALUES (?, ?, 'SALE', ?, ?)
      `).run(product.id, -qty, saleId, receiptNumber);
    }

    return { id: saleId, receipt_number: receiptNumber, total_usd_cents: totalUsdCents };
  });

  res.status(201).json({ sale: result });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(400).json({ error: err.message || 'Request failed.' });
});

app.listen(PORT, () => {
  console.log(`POS Server running -> Open http://localhost:${PORT}`);
});