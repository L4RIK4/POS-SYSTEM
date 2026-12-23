const crypto = require('crypto');
const express = require('express');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');

const app = express();
const PORT = process.env.PORT || 3000;
const DEFAULT_MANAGER_PIN = process.env.POS_MANAGER_PIN || '1234';
const SHOP_OFFSET_MINUTES = 7 * 60; // Asia/Phnom_Penh (+07:00)

const ALL_PERMISSIONS = [
  'register', 'shift', 'cash_drawer', 'customer_screen', 'customer_ad',
  'stock_adjust', 'catalogue', 'receipts', 'reports', 'fx_rates',
  'business_settings', 'pin_manager', 'users_roles', 'kds', 'inventory'
];

const STAFF_ROLES = ['OWNER', 'MANAGER', 'CASHIER', 'BARISTA'];

const ROLE_PERMISSIONS = {
  OWNER: new Set(ALL_PERMISSIONS),
  MANAGER: new Set([
    'register', 'shift', 'cash_drawer', 'customer_screen', 'customer_ad',
    'stock_adjust', 'catalogue', 'receipts', 'reports', 'fx_rates',
    'users_roles', 'kds', 'inventory'
  ]),
  CASHIER: new Set([
    'register', 'shift', 'cash_drawer', 'customer_screen', 'customer_ad',
    'receipts', 'kds'
  ]),
  BARISTA: new Set([
    'register', 'customer_screen', 'kds', 'inventory'
  ])
};

const VOID_REASON_CODES = [
  'CUSTOMER_CHANGED_MIND', 'WRONG_ORDER_ENTRY', 'BARISTA_REMAKE',
  'OUT_OF_STOCK', 'PAYMENT_ERROR', 'OTHER'
];

const WASTE_REASON_CODES = [
  'SPILL', 'REMAKE', 'EXPIRED', 'DAMAGED', 'OTHER'
];

const PAYMENT_METHODS = [
  'CASH', 'CARD', 'QR_PAY', 'BANK_TRANSFER', 'GIFT_CARD'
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

function getUserPermissions(role) {
  const key = String(role || '').toUpperCase();
  return [...(ROLE_PERMISSIONS[key] || [])];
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
  return row && row.business_name ? String(row.business_name) : "Franco's Grill & Coffee";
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
    try { db.exec('ROLLBACK'); } catch (_) {}
    throw err;
  }
}

function ensureColumn(tableName, columnName, definitionSql) {
  const cols = db.prepare(`PRAGMA table_info(${tableName})`).all();
  if (!cols.some(c => c.name === columnName)) {
    db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${definitionSql}`);
  }
}

function csvEscape(value) {
  const str = value === null || value === undefined ? '' : String(value);
  return /[",\n\r]/.test(str) ? `"${str.replace(/"/g, '""')}"` : str;
}

function toCsv(headers, rows) {
  const lines = [headers.map(csvEscape).join(',')];
  for (const r of rows) {
    lines.push(r.map(csvEscape).join(','));
  }
  return lines.join('\r\n');
}

db.exec(`
  CREATE TABLE IF NOT EXISTS shop_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    business_name TEXT NOT NULL DEFAULT 'Franco''s Grill & Coffee',
    manager_pin TEXT NOT NULL DEFAULT '1234',
    updated_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  INSERT OR IGNORE INTO shop_settings (id, business_name, manager_pin)
  VALUES (1, 'Franco''s Grill & Coffee', '${DEFAULT_MANAGER_PIN.replace(/'/g, "''")}');

  CREATE TABLE IF NOT EXISTS receipt_sequences (
    seq_date TEXT PRIMARY KEY,
    last_number INTEGER NOT NULL DEFAULT 0
  );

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
    name TEXT NOT NULL UNIQUE,
    default_station TEXT NOT NULL DEFAULT 'ESPRESSO' CHECK (default_station IN ('ESPRESSO', 'COLD_BAR', 'BAKERY', 'NONE'))
  );

  INSERT OR IGNORE INTO categories (name, default_station) VALUES
    ('Espresso', 'ESPRESSO'),
    ('Cold Bar', 'COLD_BAR'),
    ('Bakery', 'BAKERY');

  CREATE TABLE IF NOT EXISTS products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category_id INTEGER REFERENCES categories(id) ON DELETE SET NULL,
    sku TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    price_usd_cents INTEGER NOT NULL CHECK (price_usd_cents >= 0),
    cost_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (cost_usd_cents >= 0),
    tax_rate_bps INTEGER NOT NULL DEFAULT 0 CHECK (tax_rate_bps >= 0 AND tax_rate_bps <= 10000),
    stock_quantity INTEGER NOT NULL DEFAULT 0 CHECK (stock_quantity >= 0),
    station TEXT NOT NULL DEFAULT 'ESPRESSO' CHECK (station IN ('ESPRESSO', 'COLD_BAR', 'BAKERY', 'NONE')),
    is_pinned INTEGER NOT NULL DEFAULT 0 CHECK (is_pinned IN (0, 1)),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS ingredients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sku TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    unit TEXT NOT NULL CHECK (unit IN ('ml', 'g', 'unit')),
    location TEXT NOT NULL DEFAULT 'BAR' CHECK (location IN ('BAR', 'BACKROOM')),
    stock_qty REAL NOT NULL DEFAULT 0,
    reorder_level REAL NOT NULL DEFAULT 0,
    unit_cost_usd_cents REAL NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS product_recipes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL REFERENCES products(id) ON DELETE CASCADE,
    ingredient_id INTEGER NOT NULL REFERENCES ingredients(id) ON DELETE CASCADE,
    qty_per_unit REAL NOT NULL CHECK (qty_per_unit > 0),
    UNIQUE (product_id, ingredient_id)
  );

  CREATE TABLE IF NOT EXISTS modifier_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    selection_type TEXT NOT NULL CHECK (selection_type IN ('SINGLE', 'MULTI')),
    is_required INTEGER NOT NULL DEFAULT 0 CHECK (is_required IN (0, 1)),
    sort_order INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS modifier_options (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL REFERENCES modifier_groups(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    price_delta_usd_cents INTEGER NOT NULL DEFAULT 0,
    station TEXT NOT NULL DEFAULT 'NONE' CHECK (station IN ('ESPRESSO', 'COLD_BAR', 'BAKERY', 'NONE')),
    is_default INTEGER NOT NULL DEFAULT 0 CHECK (is_default IN (0, 1)),
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1))
  );

  CREATE TABLE IF NOT EXISTS modifier_recipes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    modifier_option_id INTEGER NOT NULL REFERENCES modifier_options(id) ON DELETE CASCADE,
    ingredient_id INTEGER NOT NULL REFERENCES ingredients(id) ON DELETE CASCADE,
    qty_per_unit REAL NOT NULL CHECK (qty_per_unit > 0),
    UNIQUE (modifier_option_id, ingredient_id)
  );

  CREATE TABLE IF NOT EXISTS prep_batches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    batch_code TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    ingredient_id INTEGER REFERENCES ingredients(id) ON DELETE SET NULL,
    target_qty REAL NOT NULL CHECK (target_qty > 0),
    remaining_qty REAL NOT NULL CHECK (remaining_qty >= 0),
    unit TEXT NOT NULL DEFAULT 'ml' CHECK (unit IN ('ml', 'g', 'unit')),
    status TEXT NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'DEPLETED', 'EXPIRED')),
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS waste_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER REFERENCES products(id) ON DELETE SET NULL,
    ingredient_id INTEGER REFERENCES ingredients(id) ON DELETE SET NULL,
    quantity REAL NOT NULL CHECK (quantity > 0),
    unit TEXT NOT NULL DEFAULT 'unit',
    reason_code TEXT NOT NULL CHECK (reason_code IN ('SPILL', 'REMAKE', 'EXPIRED', 'DAMAGED', 'OTHER')),
    note TEXT NOT NULL DEFAULT '',
    logged_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS upsell_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_type TEXT NOT NULL CHECK (rule_type IN ('PAIRING', 'EXTRA_SHOT', 'REUSABLE_CUP')),
    title TEXT NOT NULL,
    subtitle TEXT NOT NULL DEFAULT '',
    discount_usd_cents INTEGER NOT NULL DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1))
  );

  CREATE TABLE IF NOT EXISTS held_orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    label TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'HOLD' CHECK (kind IN ('HOLD', 'TAB')),
    order_type TEXT NOT NULL DEFAULT 'TAKEAWAY' CHECK (order_type IN ('DINE_IN', 'TAKEAWAY')),
    table_label TEXT NOT NULL DEFAULT '',
    currency_code TEXT NOT NULL DEFAULT 'USD',
    reusable_cup INTEGER NOT NULL DEFAULT 0 CHECK (reusable_cup IN (0, 1)),
    payload_json TEXT NOT NULL,
    created_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours')),
    updated_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS shifts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    shift_code TEXT NOT NULL UNIQUE,
    currency_code TEXT NOT NULL DEFAULT 'USD' REFERENCES currencies(code),
    opened_by INTEGER NOT NULL REFERENCES users(id),
    closed_by INTEGER REFERENCES users(id),
    opening_float_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (opening_float_usd_cents >= 0),
    cash_drops_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (cash_drops_usd_cents >= 0),
    paid_outs_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (paid_outs_usd_cents >= 0),
    expected_cash_usd_cents INTEGER,
    counted_cash_usd_cents INTEGER,
    variance_usd_cents INTEGER,
    variance_note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN', 'CLOSED')),
    opened_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours')),
    closed_at TEXT
  );

  CREATE TABLE IF NOT EXISTS shift_cash_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    shift_id INTEGER NOT NULL REFERENCES shifts(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL CHECK (event_type IN ('DROP', 'PAID_OUT')),
    amount_usd_cents INTEGER NOT NULL CHECK (amount_usd_cents > 0),
    reason TEXT NOT NULL DEFAULT '',
    created_by INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS inventory_movements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity_delta INTEGER NOT NULL,
    reason TEXT NOT NULL CHECK (reason IN ('INITIAL', 'RESTOCK', 'SALE', 'RETURN', 'ADJUSTMENT', 'VOID')),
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
    must_change_password INTEGER NOT NULL DEFAULT 0 CHECK (must_change_password IN (0, 1)),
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
    shift_id INTEGER REFERENCES shifts(id),
    cashier_id INTEGER REFERENCES users(id),
    currency_code TEXT NOT NULL REFERENCES currencies(code),
    order_type TEXT NOT NULL DEFAULT 'TAKEAWAY' CHECK (order_type IN ('DINE_IN', 'TAKEAWAY')),
    table_label TEXT NOT NULL DEFAULT '',
    reusable_cup INTEGER NOT NULL DEFAULT 0 CHECK (reusable_cup IN (0, 1)),
    subtotal_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (subtotal_usd_cents >= 0),
    discount_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (discount_usd_cents >= 0),
    tip_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (tip_usd_cents >= 0),
    total_usd_cents INTEGER NOT NULL CHECK (total_usd_cents >= 0),
    payment_status TEXT NOT NULL DEFAULT 'PAID' CHECK (payment_status IN ('PAID', 'PENDING_VERIFICATION')),
    status TEXT NOT NULL DEFAULT 'COMPLETED' CHECK (status IN ('COMPLETED', 'VOIDED', 'REFUNDED')),
    void_reason_code TEXT,
    void_note TEXT,
    voided_by INTEGER REFERENCES users(id),
    voided_at TEXT,
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS sale_payments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sale_id INTEGER NOT NULL REFERENCES sales(id) ON DELETE CASCADE,
    method TEXT NOT NULL CHECK (method IN ('CASH', 'CARD', 'QR_PAY', 'BANK_TRANSFER', 'GIFT_CARD')),
    amount_usd_cents INTEGER NOT NULL CHECK (amount_usd_cents > 0),
    reference_code TEXT NOT NULL DEFAULT '',
    verified INTEGER NOT NULL DEFAULT 1 CHECK (verified IN (0, 1)),
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS sale_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sale_id INTEGER NOT NULL REFERENCES sales(id) ON DELETE CASCADE,
    product_id INTEGER NOT NULL REFERENCES products(id),
    quantity INTEGER NOT NULL CHECK (quantity > 0),
    unit_price_usd_cents INTEGER NOT NULL CHECK (unit_price_usd_cents >= 0),
    modifiers_price_usd_cents INTEGER NOT NULL DEFAULT 0 CHECK (modifiers_price_usd_cents >= 0),
    station TEXT NOT NULL DEFAULT 'ESPRESSO'
  );

  CREATE TABLE IF NOT EXISTS sale_item_modifiers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sale_item_id INTEGER NOT NULL REFERENCES sale_items(id) ON DELETE CASCADE,
    modifier_option_id INTEGER NOT NULL REFERENCES modifier_options(id),
    modifier_name TEXT NOT NULL,
    price_delta_usd_cents INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS kitchen_tickets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sale_id INTEGER NOT NULL REFERENCES sales(id) ON DELETE CASCADE,
    receipt_number TEXT NOT NULL,
    ticket_number TEXT NOT NULL UNIQUE,
    station TEXT NOT NULL CHECK (station IN ('ESPRESSO', 'COLD_BAR', 'BAKERY')),
    order_type TEXT NOT NULL CHECK (order_type IN ('DINE_IN', 'TAKEAWAY')),
    table_label TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'QUEUED' CHECK (status IN ('QUEUED', 'PREPARING', 'READY', 'SERVED')),
    items_json TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );

  CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    actor_id INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL DEFAULT (datetime('now', '+7 hours'))
  );
`);

ensureColumn('users', 'email', "TEXT NOT NULL DEFAULT ''");
ensureColumn('users', 'contact_number', "TEXT NOT NULL DEFAULT ''");
ensureColumn('users', 'address', "TEXT NOT NULL DEFAULT ''");
ensureColumn('users', 'id_number', "TEXT NOT NULL DEFAULT ''");
ensureColumn('users', 'approval_status', "TEXT NOT NULL DEFAULT 'APPROVED'");
ensureColumn('users', 'must_change_password', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('categories', 'default_station', "TEXT NOT NULL DEFAULT 'ESPRESSO'");
ensureColumn('products', 'station', "TEXT NOT NULL DEFAULT 'ESPRESSO'");
ensureColumn('products', 'is_pinned', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('shifts', 'currency_code', "TEXT NOT NULL DEFAULT 'USD'");
ensureColumn('shifts', 'closed_by', 'INTEGER REFERENCES users(id)');
ensureColumn('shifts', 'opening_float_usd_cents', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('shifts', 'cash_drops_usd_cents', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('shifts', 'paid_outs_usd_cents', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('shifts', 'expected_cash_usd_cents', 'INTEGER');
ensureColumn('shifts', 'counted_cash_usd_cents', 'INTEGER');
ensureColumn('shifts', 'variance_usd_cents', 'INTEGER');
ensureColumn('shifts', 'variance_note', "TEXT NOT NULL DEFAULT ''");
ensureColumn('shifts', 'status', "TEXT NOT NULL DEFAULT 'OPEN'");
ensureColumn('shifts', 'closed_at', 'TEXT');
ensureColumn('sales', 'shift_id', 'INTEGER REFERENCES shifts(id)');
ensureColumn('sales', 'cashier_id', 'INTEGER REFERENCES users(id)');
ensureColumn('sales', 'order_type', "TEXT NOT NULL DEFAULT 'TAKEAWAY'");
ensureColumn('sales', 'table_label', "TEXT NOT NULL DEFAULT ''");
ensureColumn('sales', 'reusable_cup', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('sales', 'subtotal_usd_cents', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('sales', 'discount_usd_cents', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('sales', 'tip_usd_cents', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('sales', 'payment_status', "TEXT NOT NULL DEFAULT 'PAID'");
ensureColumn('sales', 'void_reason_code', 'TEXT');
ensureColumn('sales', 'void_note', 'TEXT');
ensureColumn('sales', 'voided_by', 'INTEGER REFERENCES users(id)');
ensureColumn('sales', 'voided_at', 'TEXT');
ensureColumn('sale_payments', 'method', "TEXT NOT NULL DEFAULT 'CASH'");
ensureColumn('sale_payments', 'amount_usd_cents', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('sale_payments', 'reference_code', "TEXT NOT NULL DEFAULT ''");
ensureColumn('sale_payments', 'verified', 'INTEGER NOT NULL DEFAULT 1');
ensureColumn('sale_items', 'modifiers_price_usd_cents', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('sale_items', 'station', "TEXT NOT NULL DEFAULT 'ESPRESSO'");

function nextSequentialReceiptNumber() {
  const compact = getShopCompactDateString();
  const row = db.prepare('SELECT last_number FROM receipt_sequences WHERE seq_date = ?').get(compact);
  const nextNum = (row ? Number(row.last_number) : 0) + 1;
  db.prepare(`
    INSERT INTO receipt_sequences (seq_date, last_number) VALUES (?, ?)
    ON CONFLICT(seq_date) DO UPDATE SET last_number = excluded.last_number
  `).run(compact, nextNum);
  return `RCP-${compact}-${String(nextNum).padStart(4, '0')}`;
}

function writeAudit(actorId, action, entityType, entityId, detail = '') {
  db.prepare(`
    INSERT INTO audit_logs (action, entity_type, entity_id, detail, actor_id)
    VALUES (?, ?, ?, ?, ?)
  `).run(action, entityType, String(entityId), detail, actorId || null);
}

const existingIngredients = db.prepare('SELECT COUNT(*) AS count FROM ingredients').get();
if (!existingIngredients || existingIngredients.count === 0) {
  const ins = db.prepare(`
    INSERT INTO ingredients (sku, name, unit, location, stock_qty, reorder_level, unit_cost_usd_cents)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  [
    ['ING-BEAN', 'House Espresso Beans', 'g', 'BAR', 5000, 1000, 3],
    ['ING-MILK', 'Whole Milk', 'ml', 'BAR', 12000, 3000, 0.25],
    ['ING-OAT', 'Oat Milk', 'ml', 'BAR', 6000, 1500, 0.45],
    ['ING-SOY', 'Soy Milk', 'ml', 'BAR', 4000, 1000, 0.40],
    ['ING-ALMOND', 'Almond Milk', 'ml', 'BAR', 4000, 1000, 0.45],
    ['ING-CUP', '12oz Cups', 'unit', 'BACKROOM', 250, 60, 12],
    ['ING-LID', 'Sip Lids', 'unit', 'BACKROOM', 250, 60, 4]
  ].forEach(r => ins.run(...r));
}

const seedGroups = [
  ['SIZE', 'Size', 'SINGLE', 1, 1],
  ['TEMP', 'Temperature', 'SINGLE', 1, 2],
  ['MILK', 'Milk Type', 'SINGLE', 0, 3],
  ['SWEETNESS', 'Sweetness', 'SINGLE', 0, 4],
  ['ICE', 'Ice Level', 'SINGLE', 0, 5],
  ['SHOTS', 'Extra Shots', 'MULTI', 0, 6],
  ['SYRUPS', 'Syrups & Add-Ons', 'MULTI', 0, 7]
];
const insertGroup = db.prepare(`
  INSERT OR IGNORE INTO modifier_groups (code, name, selection_type, is_required, sort_order)
  VALUES (?, ?, ?, ?, ?)
`);
for (const g of seedGroups) insertGroup.run(...g);

const groupMap = Object.fromEntries(
  db.prepare('SELECT id, code FROM modifier_groups').all().map(r => [r.code, r.id])
);

const existingOptions = db.prepare('SELECT COUNT(*) AS count FROM modifier_options').get();
if (!existingOptions || existingOptions.count === 0) {
  const insertOpt = db.prepare(`
    INSERT INTO modifier_options (group_id, name, price_delta_usd_cents, station, is_default)
    VALUES (?, ?, ?, ?, ?)
  `);
  const options = [
    [groupMap.SIZE, 'Small (S)', 0, 'NONE', 0],
    [groupMap.SIZE, 'Medium (M)', 50, 'NONE', 1],
    [groupMap.SIZE, 'Large (L)', 100, 'NONE', 0],
    [groupMap.TEMP, 'Hot', 0, 'ESPRESSO', 1],
    [groupMap.TEMP, 'Iced', 0, 'COLD_BAR', 0],
    [groupMap.MILK, 'Whole Milk', 0, 'NONE', 1],
    [groupMap.MILK, 'Oat Milk', 75, 'NONE', 0],
    [groupMap.MILK, 'Soy Milk', 60, 'NONE', 0],
    [groupMap.MILK, 'Almond Milk', 75, 'NONE', 0],
    [groupMap.SWEETNESS, '100% Sweet', 0, 'NONE', 1],
    [groupMap.SWEETNESS, '75% Sweet', 0, 'NONE', 0],
    [groupMap.SWEETNESS, '50% Sweet', 0, 'NONE', 0],
    [groupMap.SWEETNESS, '25% Sweet', 0, 'NONE', 0],
    [groupMap.SWEETNESS, 'Unsweetened', 0, 'NONE', 0],
    [groupMap.ICE, 'Regular Ice', 0, 'COLD_BAR', 1],
    [groupMap.ICE, 'Less Ice', 0, 'COLD_BAR', 0],
    [groupMap.ICE, 'Extra Ice', 0, 'COLD_BAR', 0],
    [groupMap.ICE, 'No Ice', 0, 'NONE', 0],
    [groupMap.SHOTS, '+1 Espresso Shot', 75, 'ESPRESSO', 0],
    [groupMap.SHOTS, '+2 Espresso Shots', 140, 'ESPRESSO', 0],
    [groupMap.SYRUPS, 'Vanilla Syrup', 50, 'NONE', 0],
    [groupMap.SYRUPS, 'Caramel Syrup', 50, 'NONE', 0],
    [groupMap.SYRUPS, 'Hazelnut Syrup', 50, 'NONE', 0],
    [groupMap.SYRUPS, 'Cold Foam', 85, 'COLD_BAR', 0],
    [groupMap.SYRUPS, 'Warm Pastry Finish', 0, 'BAKERY', 0]
  ];
  for (const opt of options) insertOpt.run(...opt);
}

const existingModRecipes = db.prepare('SELECT COUNT(*) AS count FROM modifier_recipes').get();
if (!existingModRecipes || existingModRecipes.count === 0) {
  const ingMap = Object.fromEntries(db.prepare('SELECT id, sku FROM ingredients').all().map(r => [r.sku, r.id]));
  const optMap = Object.fromEntries(db.prepare('SELECT id, name FROM modifier_options').all().map(r => [r.name, r.id]));
  const insModRecipe = db.prepare(`
    INSERT OR IGNORE INTO modifier_recipes (modifier_option_id, ingredient_id, qty_per_unit)
    VALUES (?, ?, ?)
  `);
  const seedLinks = [
    [optMap['+1 Espresso Shot'], ingMap['ING-BEAN'], 18],
    [optMap['+2 Espresso Shots'], ingMap['ING-BEAN'], 36],
    [optMap['Oat Milk'], ingMap['ING-OAT'], 200],
    [optMap['Soy Milk'], ingMap['ING-SOY'], 200],
    [optMap['Almond Milk'], ingMap['ING-ALMOND'], 200]
  ];
  for (const [optId, ingId, qty] of seedLinks) {
    if (optId && ingId) insModRecipe.run(optId, ingId, qty);
  }
}

const existingUpsells = db.prepare('SELECT COUNT(*) AS count FROM upsell_rules').get();
if (!existingUpsells || existingUpsells.count === 0) {
  const insertUpsell = db.prepare(`
    INSERT INTO upsell_rules (rule_type, title, subtitle, discount_usd_cents)
    VALUES (?, ?, ?, ?)
  `);
  insertUpsell.run('EXTRA_SHOT', 'Add +1 Espresso Shot', 'Boost the last drink in cart', 75);
  insertUpsell.run('PAIRING', 'Pastry + Coffee Pairing', 'Add a bakery item to your order', 0);
  insertUpsell.run('REUSABLE_CUP', 'Reusable Cup Discount', 'Bring your own tumbler (-$0.25)', -25);
}

const existingUsers = db.prepare('SELECT COUNT(*) AS count FROM users').get();
if (!existingUsers || existingUsers.count === 0) {
  db.prepare(`
    INSERT INTO users (username, full_name, role, approval_status, must_change_password, password_hash)
    VALUES (?, ?, 'OWNER', 'APPROVED', 0, ?)
  `).run('owner', 'Shop Owner', hashPassword('admin123'));
}

app.use(express.json({ limit: '15mb' }));
app.use(express.static(path.join(__dirname, 'public')));

function getSessionUser(req) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!token) return null;
  return db.prepare(`
    SELECT u.id, u.username, u.full_name, u.role, u.approval_status, u.must_change_password
    FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?
  `).get(token);
}

function requireAuth(req, res, next) {
  const user = getSessionUser(req);
  if (!user) return res.status(401).json({ error: 'Authentication required.' });
  if (user.approval_status !== 'APPROVED') return res.status(403).json({ error: 'Account is not approved.' });
  req.user = user;
  next();
}

function requirePermission(permission) {
  return (req, res, next) => {
    const role = String(req.user?.role || '').toUpperCase();
    const allowed = ROLE_PERMISSIONS[role];
    if (!allowed || !allowed.has(permission)) {
      return res.status(403).json({
        error: `Missing permission: ${permission} (role ${role || 'UNKNOWN'}).`
      });
    }
    next();
  };
}

function getOpenShift() {
  return db.prepare(`
    SELECT s.*, u.full_name AS opened_by_name
    FROM shifts s JOIN users u ON u.id = s.opened_by
    WHERE s.status = 'OPEN' ORDER BY s.id DESC LIMIT 1
  `).get();
}

function computeShiftSummary(shiftId) {
  const shift = db.prepare('SELECT * FROM shifts WHERE id = ?').get(shiftId);
  if (!shift) return null;
  const salesAgg = db.prepare(`
    SELECT COUNT(*) AS completed_count,
      COALESCE(SUM(total_usd_cents), 0) AS completed_sales_usd_cents,
      COALESCE(SUM(tip_usd_cents), 0) AS tips_usd_cents
    FROM sales WHERE shift_id = ? AND status = 'COMPLETED'
  `).get(shiftId);
  const cashAgg = db.prepare(`
    SELECT COALESCE(SUM(sp.amount_usd_cents), 0) AS cash_paid_usd_cents
    FROM sale_payments sp JOIN sales s ON s.id = sp.sale_id
    WHERE s.shift_id = ? AND s.status = 'COMPLETED' AND sp.method = 'CASH'
  `).get(shiftId);
  const voidAgg = db.prepare(`
    SELECT COUNT(*) AS voided_count, COALESCE(SUM(total_usd_cents), 0) AS voided_usd_cents
    FROM sales WHERE shift_id = ? AND status = 'VOIDED'
  `).get(shiftId);
  const expectedCash =
    Number(shift.opening_float_usd_cents || 0) +
    Number(cashAgg.cash_paid_usd_cents || 0) -
    Number(shift.cash_drops_usd_cents || 0) -
    Number(shift.paid_outs_usd_cents || 0);

  return {
    ...shift,
    currency_code: String(shift.currency_code || 'USD').toUpperCase(),
    completed_count: Number(salesAgg.completed_count || 0),
    completed_sales_usd_cents: Number(salesAgg.completed_sales_usd_cents || 0),
    tips_usd_cents: Number(salesAgg.tips_usd_cents || 0),
    cash_paid_usd_cents: Number(cashAgg.cash_paid_usd_cents || 0),
    voided_count: Number(voidAgg.voided_count || 0),
    voided_usd_cents: Number(voidAgg.voided_usd_cents || 0),
    expected_cash_usd_cents: expectedCash
  };
}

app.get('/api/health', (req, res) => {
  const openShift = getOpenShift();
  const lowStockCount = db.prepare('SELECT COUNT(*) AS c FROM ingredients WHERE stock_qty <= reorder_level').get().c;
  res.json({
    ok: true,
    businessName: getCurrentBusinessName(),
    date: getShopDateString(),
    permissionsCount: ALL_PERMISSIONS.length,
    roles: STAFF_ROLES,
    voidReasonCodes: VOID_REASON_CODES,
    wasteReasonCodes: WASTE_REASON_CODES,
    paymentMethods: PAYMENT_METHODS,
    lowStockIngredientsCount: Number(lowStockCount || 0),
    openShift: openShift ? computeShiftSummary(openShift.id) : null
  });
});

app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = db.prepare('SELECT * FROM users WHERE lower(username) = lower(?)').get(String(username || '').trim());
  if (!user || !verifyPassword(String(password || ''), user.password_hash)) return res.status(401).json({ error: 'Invalid username or password.' });
  if (user.approval_status !== 'APPROVED') return res.status(403).json({ error: `Account status is ${user.approval_status}.` });
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions (token, user_id) VALUES (?, ?)').run(token, user.id);
  res.json({
    token,
    user: {
      id: user.id,
      username: user.username,
      full_name: user.full_name,
      role: user.role,
      must_change_password: Boolean(user.must_change_password),
      permissions: getUserPermissions(user.role)
    }
  });
});

// Phase 4: Staff Users, Roles, Admin Password Reset & Settings
app.get('/api/users', requireAuth, requirePermission('users_roles'), (req, res) => {
  const users = db.prepare(`
    SELECT id, username, full_name, email, contact_number, role, approval_status, must_change_password, created_at
    FROM users ORDER BY id ASC
  `).all();
  res.json({ users, roles: STAFF_ROLES });
});

app.post('/api/users', requireAuth, requirePermission('users_roles'), requireManagerPin, (req, res) => {
  const { username, full_name, password, role = 'CASHIER', approval_status = 'APPROVED', email = '', contact_number = '' } = req.body || {};
  const cleanUser = String(username || '').trim().toLowerCase();
  const cleanName = String(full_name || '').trim();
  const cleanRole = STAFF_ROLES.includes(String(role).toUpperCase()) ? String(role).toUpperCase() : 'CASHIER';
  const cleanStatus = ['PENDING', 'APPROVED', 'REJECTED'].includes(String(approval_status).toUpperCase()) ? String(approval_status).toUpperCase() : 'APPROVED';

  if (!cleanUser || !cleanName || String(password || '').length < 4) {
    return res.status(400).json({ error: 'username, full_name, and password (min 4 chars) are required.' });
  }
  if (cleanRole === 'OWNER' && String(req.user.role || '').toUpperCase() !== 'OWNER') {
    return res.status(403).json({ error: 'Only an OWNER can create an OWNER account.' });
  }

  const dup = db.prepare('SELECT id FROM users WHERE lower(username) = ?').get(cleanUser);
  if (dup) {
    return res.status(409).json({ error: `Username @${cleanUser} already exists. Use a different username or reset that user's password.` });
  }

  const info = db.prepare(`
    INSERT INTO users (username, full_name, email, contact_number, role, approval_status, must_change_password, password_hash)
    VALUES (?, ?, ?, ?, ?, ?, 0, ?)
  `).run(cleanUser, cleanName, String(email || '').trim(), String(contact_number || '').trim(), cleanRole, cleanStatus, hashPassword(String(password)));
  const id = Number(info.lastInsertRowid);
  writeAudit(req.user.id, 'USER_CREATE', 'user', id, `${cleanUser} (${cleanRole}, ${cleanStatus})`);
  res.status(201).json({ user: db.prepare('SELECT id, username, full_name, role, approval_status, must_change_password FROM users WHERE id = ?').get(id) });
});

app.patch('/api/users/:id', requireAuth, requirePermission('users_roles'), requireManagerPin, (req, res) => {
  const id = Number(req.params.id);
  const actorRole = String(req.user.role || '').toUpperCase();
  const existing = db.prepare('SELECT * FROM users WHERE id = ?').get(id);
  if (!existing) return res.status(404).json({ error: 'User not found.' });

  const requestedRole = req.body?.role && STAFF_ROLES.includes(String(req.body.role).toUpperCase())
    ? String(req.body.role).toUpperCase()
    : existing.role;
  if ((String(existing.role).toUpperCase() === 'OWNER' || requestedRole === 'OWNER') && actorRole !== 'OWNER') {
    return res.status(403).json({ error: 'Only an OWNER can modify OWNER accounts.' });
  }

  const nextStatus = req.body?.approval_status && ['PENDING', 'APPROVED', 'REJECTED'].includes(String(req.body.approval_status).toUpperCase())
    ? String(req.body.approval_status).toUpperCase()
    : existing.approval_status;
  const nextMustChange = req.body?.clear_must_change_password
    ? 0
    : (req.body?.must_change_password !== undefined ? (req.body.must_change_password ? 1 : 0) : existing.must_change_password);

  db.prepare('UPDATE users SET role = ?, approval_status = ?, must_change_password = ? WHERE id = ?')
    .run(requestedRole, nextStatus, nextMustChange, id);
  writeAudit(req.user.id, 'USER_UPDATE', 'user', id, `role=${requestedRole} status=${nextStatus} mustChange=${nextMustChange}`);
  res.json({ user: db.prepare('SELECT id, username, full_name, role, approval_status, must_change_password FROM users WHERE id = ?').get(id) });
});

app.post('/api/users/:id/reset-password', requireAuth, requirePermission('users_roles'), requireManagerPin, (req, res) => {
  const targetId = Number(req.params.id);
  const actorId = Number(req.user.id);
  const actorRole = String(req.user.role || '').toUpperCase();
  const newPassword = String(req.body?.new_password || '');
  const forceChange = req.body?.must_change_password ? 1 : 0;

  if (targetId === actorId) {
    return res.status(403).json({ error: 'Users cannot change their own password; only an admin can reset another user’s password.' });
  }
  if (newPassword.length < 4) {
    return res.status(400).json({ error: 'New password must be at least 4 characters.' });
  }

  const target = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(targetId);
  if (!target) return res.status(404).json({ error: 'User not found.' });

  if (String(target.role).toUpperCase() === 'OWNER' && actorRole !== 'OWNER') {
    return res.status(403).json({ error: 'Only an OWNER can reset an OWNER password.' });
  }

  runInTransaction(() => {
    db.prepare('UPDATE users SET password_hash = ?, must_change_password = ? WHERE id = ?')
      .run(hashPassword(newPassword), forceChange, targetId);
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(targetId);
    writeAudit(actorId, 'USER_PASSWORD_RESET', 'user', targetId, `admin reset ${target.username} (sessions revoked)`);
  });

  res.json({ ok: true, username: target.username, must_change_password: Boolean(forceChange) });
});

app.post('/api/users/:id/revoke-sessions', requireAuth, requirePermission('users_roles'), requireManagerPin, (req, res) => {
  const targetId = Number(req.params.id);
  const actorRole = String(req.user.role || '').toUpperCase();
  const target = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(targetId);
  if (!target) return res.status(404).json({ error: 'User not found.' });

  if (String(target.role).toUpperCase() === 'OWNER' && actorRole !== 'OWNER') {
    return res.status(403).json({ error: 'Only an OWNER can revoke an OWNER’s sessions.' });
  }

  const info = db.prepare('DELETE FROM sessions WHERE user_id = ?').run(targetId);
  writeAudit(req.user.id, 'USER_SESSIONS_REVOKED', 'user', targetId, `${target.username} (${info.changes} sessions)`);
  res.json({ ok: true, revoked: Number(info.changes || 0) });
});

app.get('/api/settings', requireAuth, requirePermission('business_settings'), (req, res) => {
  const row = getShopSettingsRow();
  res.json({ id: 1, business_name: row?.business_name || getCurrentBusinessName() });
});

app.put('/api/settings', requireAuth, requirePermission('business_settings'), requireManagerPin, (req, res) => {
  const nextName = String(req.body?.business_name || '').trim() || getCurrentBusinessName();
  const hasNewPin = Boolean(req.body?.new_manager_pin && String(req.body.new_manager_pin).trim());
  if (hasNewPin) {
    const role = String(req.user?.role || '').toUpperCase();
    if (!ROLE_PERMISSIONS[role]?.has('pin_manager')) {
      return res.status(403).json({ error: 'Missing permission: pin_manager.' });
    }
  }
  const nextPin = hasNewPin ? String(req.body.new_manager_pin).trim() : getCurrentManagerPin();
  if (nextPin.length < 4) return res.status(400).json({ error: 'New manager PIN must be at least 4 characters.' });
  db.prepare(`
    UPDATE shop_settings SET business_name = ?, manager_pin = ?, updated_at = datetime('now', '+7 hours')
    WHERE id = 1
  `).run(nextName, nextPin);
  writeAudit(req.user.id, 'SETTINGS_UPDATE', 'shop_settings', 1, `business=${nextName}`);
  res.json({ ok: true, business_name: nextName });
});

// Phase 4: Reports & CSV Exports
app.get('/api/reports/summary', requireAuth, requirePermission('reports'), (req, res) => {
  const dateParam = String(req.query.date || getShopDateString()).trim();
  const salesTotals = db.prepare(`
    SELECT
      COUNT(*) AS total_orders,
      COALESCE(SUM(CASE WHEN status = 'COMPLETED' THEN subtotal_usd_cents ELSE 0 END), 0) AS subtotal_usd_cents,
      COALESCE(SUM(CASE WHEN status = 'COMPLETED' THEN discount_usd_cents ELSE 0 END), 0) AS discount_usd_cents,
      COALESCE(SUM(CASE WHEN status = 'COMPLETED' THEN tip_usd_cents ELSE 0 END), 0) AS tip_usd_cents,
      COALESCE(SUM(CASE WHEN status = 'COMPLETED' THEN total_usd_cents ELSE 0 END), 0) AS net_sales_usd_cents,
      COALESCE(SUM(CASE WHEN status = 'VOIDED' THEN total_usd_cents ELSE 0 END), 0) AS voided_usd_cents
    FROM sales WHERE substr(created_at, 1, 10) = ?
  `).get(dateParam);

  const paymentsBreakdown = db.prepare(`
    SELECT sp.method, COUNT(*) AS tx_count, COALESCE(SUM(sp.amount_usd_cents), 0) AS amount_usd_cents
    FROM sale_payments sp JOIN sales s ON s.id = sp.sale_id
    WHERE s.status = 'COMPLETED' AND substr(s.created_at, 1, 10) = ?
    GROUP BY sp.method ORDER BY amount_usd_cents DESC
  `).all(dateParam);

  const topItems = db.prepare(`
    SELECT p.sku, p.name, SUM(si.quantity) AS qty_sold,
      SUM((si.unit_price_usd_cents + si.modifiers_price_usd_cents) * si.quantity) AS gross_usd_cents
    FROM sale_items si
    JOIN sales s ON s.id = si.sale_id
    JOIN products p ON p.id = si.product_id
    WHERE s.status = 'COMPLETED' AND substr(s.created_at, 1, 10) = ?
    GROUP BY p.id ORDER BY qty_sold DESC LIMIT 10
  `).all(dateParam);

  const wasteSummary = db.prepare(`
    SELECT reason_code, COUNT(*) AS entries, COALESCE(SUM(quantity), 0) AS total_qty
    FROM waste_logs WHERE substr(created_at, 1, 10) = ?
    GROUP BY reason_code ORDER BY total_qty DESC
  `).all(dateParam);

  const recentAudit = db.prepare(`
    SELECT a.*, u.full_name AS actor_name
    FROM audit_logs a LEFT JOIN users u ON u.id = a.actor_id
    ORDER BY a.id DESC LIMIT 20
  `).all();

  res.json({ date: dateParam, salesTotals, paymentsBreakdown, topItems, wasteSummary, recentAudit });
});

app.get('/api/reports/export.csv', requireAuth, requirePermission('reports'), (req, res) => {
  const type = String(req.query.type || 'sales').toLowerCase();
  const dateParam = String(req.query.date || getShopDateString()).trim();
  let csv = '';

  if (type === 'inventory') {
    const rows = db.prepare('SELECT sku, name, unit, location, stock_qty, reorder_level, unit_cost_usd_cents, updated_at FROM ingredients ORDER BY location, name').all();
    csv = toCsv(
      ['sku', 'name', 'unit', 'location', 'stock_qty', 'reorder_level', 'unit_cost_usd_cents', 'updated_at'],
      rows.map(r => [r.sku, r.name, r.unit, r.location, r.stock_qty, r.reorder_level, r.unit_cost_usd_cents, r.updated_at])
    );
  } else if (type === 'waste') {
    const rows = db.prepare(`
      SELECT w.id, w.reason_code, w.quantity, w.unit, w.note, w.created_at, i.name AS ingredient_name, p.name AS product_name
      FROM waste_logs w LEFT JOIN ingredients i ON i.id = w.ingredient_id LEFT JOIN products p ON p.id = w.product_id
      WHERE substr(w.created_at, 1, 10) = ? ORDER BY w.id DESC
    `).all(dateParam);
    csv = toCsv(
      ['id', 'reason_code', 'quantity', 'unit', 'ingredient_name', 'product_name', 'note', 'created_at'],
      rows.map(r => [r.id, r.reason_code, r.quantity, r.unit, r.ingredient_name, r.product_name, r.note, r.created_at])
    );
  } else {
    const rows = db.prepare(`
      SELECT receipt_number, currency_code, order_type, table_label, subtotal_usd_cents, discount_usd_cents, tip_usd_cents, total_usd_cents, payment_status, status, void_reason_code, created_at
      FROM sales WHERE substr(created_at, 1, 10) = ? ORDER BY id DESC
    `).all(dateParam);
    csv = toCsv(
      ['receipt_number', 'currency_code', 'order_type', 'table_label', 'subtotal_usd_cents', 'discount_usd_cents', 'tip_usd_cents', 'total_usd_cents', 'payment_status', 'status', 'void_reason_code', 'created_at'],
      rows.map(r => [r.receipt_number, r.currency_code, r.order_type, r.table_label, r.subtotal_usd_cents, r.discount_usd_cents, r.tip_usd_cents, r.total_usd_cents, r.payment_status, r.status, r.void_reason_code, r.created_at])
    );
  }

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="pos-${type}-${dateParam}.csv"`);
  res.send(csv);
});

app.get('/api/currencies', (req, res) => res.json({ currencies: db.prepare('SELECT * FROM currencies ORDER BY code').all() }));

app.put('/api/currencies/:code', requireAuth, requirePermission('fx_rates'), requireManagerPin, (req, res) => {
  const code = String(req.params.code || '').trim().toUpperCase();
  const existing = db.prepare('SELECT * FROM currencies WHERE code = ?').get(code);
  if (!existing) return res.status(404).json({ error: `Currency ${code} not found.` });

  const nextSymbol = String(req.body?.symbol ?? existing.symbol).trim() || existing.symbol;
  const nextDecimals = Math.round(Number(req.body?.decimals ?? existing.decimals));
  const nextRate = Math.round(Number(req.body?.rate_per_usd_unit ?? existing.rate_per_usd_unit));
  const nextStep = Math.round(Number(req.body?.cash_rounding_step ?? existing.cash_rounding_step));

  if (!Number.isFinite(nextDecimals) || nextDecimals < 0 || nextDecimals > 4) {
    return res.status(400).json({ error: 'decimals must be between 0 and 4.' });
  }
  if (!Number.isFinite(nextRate) || nextRate <= 0) {
    return res.status(400).json({ error: 'rate_per_usd_unit must be greater than 0.' });
  }
  if (!Number.isFinite(nextStep) || nextStep < 1) {
    return res.status(400).json({ error: 'cash_rounding_step must be at least 1.' });
  }

  const finalRate = code === 'USD' ? 100 : nextRate;
  const finalDecimals = code === 'USD' ? 2 : nextDecimals;

  db.prepare(`
    UPDATE currencies
    SET symbol = ?, decimals = ?, rate_per_usd_unit = ?, cash_rounding_step = ?
    WHERE code = ?
  `).run(nextSymbol, finalDecimals, finalRate, nextStep, code);

  writeAudit(req.user.id, 'FX_UPDATE', 'currency', code, `rate=${finalRate} step=${nextStep} dec=${finalDecimals}`);
  const updated = db.prepare('SELECT * FROM currencies WHERE code = ?').get(code);
  res.json({ currency: updated });
});

app.get('/api/modifiers', (req, res) => {
  const groups = db.prepare('SELECT * FROM modifier_groups ORDER BY sort_order, id').all();
  const options = db.prepare('SELECT * FROM modifier_options WHERE is_active = 1 ORDER BY id').all();
  const modRecipes = db.prepare(`
    SELECT mr.*, i.name AS ingredient_name, i.unit
    FROM modifier_recipes mr JOIN ingredients i ON i.id = mr.ingredient_id
  `).all();
  const upsells = db.prepare('SELECT * FROM upsell_rules WHERE is_active = 1 ORDER BY id').all();
  res.json({
    groups: groups.map(g => ({
      ...g,
      options: options
        .filter(o => o.group_id === g.id)
        .map(o => ({ ...o, recipe: modRecipes.filter(r => r.modifier_option_id === o.id) }))
    })),
    upsells
  });
});

app.get('/api/products', (req, res) => {
  const products = db.prepare('SELECT * FROM products WHERE is_active = 1 ORDER BY is_pinned DESC, name ASC').all();
  const recipes = db.prepare(`
    SELECT pr.*, i.name AS ingredient_name, i.unit
    FROM product_recipes pr JOIN ingredients i ON i.id = pr.ingredient_id
  `).all();
  res.json({
    products: products.map(p => ({ ...p, recipe: recipes.filter(r => r.product_id === p.id) }))
  });
});

app.post('/api/products', requireAuth, requirePermission('catalogue'), requireManagerPin, (req, res) => {
  const { sku, name, price_usd_cents = 0, cost_usd_cents = 0, stock_quantity = 0, station = 'ESPRESSO', is_pinned = false } = req.body || {};
  if (!sku || !name) return res.status(400).json({ error: 'sku and name are required.' });
  const normalizedStation = ['ESPRESSO', 'COLD_BAR', 'BAKERY', 'NONE'].includes(String(station).toUpperCase()) ? String(station).toUpperCase() : 'ESPRESSO';
  const created = runInTransaction(() => {
    const info = db.prepare(`
      INSERT INTO products (sku, name, price_usd_cents, cost_usd_cents, stock_quantity, station, is_pinned)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(String(sku).trim(), String(name).trim(), Number(price_usd_cents), Number(cost_usd_cents), Number(stock_quantity), normalizedStation, is_pinned ? 1 : 0);
    const productId = Number(info.lastInsertRowid);
    db.prepare(`INSERT INTO inventory_movements (product_id, quantity_delta, reason, note) VALUES (?, ?, 'INITIAL', 'Initial stock')`).run(productId, Number(stock_quantity));
    writeAudit(req.user.id, 'PRODUCT_CREATE', 'product', productId, `${sku} - ${name}`);
    return db.prepare('SELECT * FROM products WHERE id = ?').get(productId);
  });
  res.status(201).json({ product: created });
});

app.patch('/api/products/:id/pin', requireAuth, requirePermission('catalogue'), (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare('SELECT id, is_pinned FROM products WHERE id = ? AND is_active = 1').get(id);
  if (!existing) return res.status(404).json({ error: 'Product not found.' });
  const nextPinned = req.body?.is_pinned !== undefined ? (req.body.is_pinned ? 1 : 0) : (existing.is_pinned ? 0 : 1);
  db.prepare('UPDATE products SET is_pinned = ? WHERE id = ?').run(nextPinned, id);
  res.json({ product: db.prepare('SELECT * FROM products WHERE id = ?').get(id) });
});

// Phase 3: Ingredients, Product + Modifier BOM Recipes, Prep Batches & Waste Logs
app.get('/api/inventory/overview', requireAuth, requirePermission('inventory'), (req, res) => {
  const ingredients = db.prepare('SELECT * FROM ingredients ORDER BY location, name').all();
  const batches = db.prepare(`
    SELECT pb.*, i.name AS ingredient_name
    FROM prep_batches pb LEFT JOIN ingredients i ON i.id = pb.ingredient_id
    ORDER BY pb.id DESC LIMIT 25
  `).all();
  const waste = db.prepare(`
    SELECT w.*, p.name AS product_name, i.name AS ingredient_name, i.unit_cost_usd_cents
    FROM waste_logs w
    LEFT JOIN products p ON p.id = w.product_id
    LEFT JOIN ingredients i ON i.id = w.ingredient_id
    ORDER BY w.id DESC LIMIT 30
  `).all();
  const wasteByReason = db.prepare(`
    SELECT reason_code, COUNT(*) AS entries, COALESCE(SUM(quantity), 0) AS total_qty
    FROM waste_logs GROUP BY reason_code ORDER BY total_qty DESC
  `).all();
  res.json({
    ingredients,
    lowStock: ingredients.filter(i => Number(i.stock_qty) <= Number(i.reorder_level)),
    batches,
    waste,
    wasteByReason,
    wasteReasonCodes: WASTE_REASON_CODES
  });
});

app.post('/api/inventory/ingredients', requireAuth, requirePermission('stock_adjust'), requireManagerPin, (req, res) => {
  const { sku, name, unit = 'ml', location = 'BAR', stock_qty = 0, reorder_level = 0, unit_cost_usd_cents = 0 } = req.body || {};
  if (!sku || !name) return res.status(400).json({ error: 'sku and name are required.' });
  const normUnit = ['ml', 'g', 'unit'].includes(unit) ? unit : 'ml';
  const normLoc = location === 'BACKROOM' ? 'BACKROOM' : 'BAR';
  const info = db.prepare(`
    INSERT INTO ingredients (sku, name, unit, location, stock_qty, reorder_level, unit_cost_usd_cents)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(String(sku).trim(), String(name).trim(), normUnit, normLoc, Number(stock_qty), Number(reorder_level), Number(unit_cost_usd_cents));
  const id = Number(info.lastInsertRowid);
  writeAudit(req.user.id, 'INGREDIENT_CREATE', 'ingredient', id, `${sku} ${name}`);
  res.status(201).json({ ingredient: db.prepare('SELECT * FROM ingredients WHERE id = ?').get(id) });
});

app.post('/api/inventory/ingredients/:id/restock', requireAuth, requirePermission('stock_adjust'), (req, res) => {
  const id = Number(req.params.id);
  const qty = Number(req.body?.qty_delta || 0);
  if (!qty) return res.status(400).json({ error: 'qty_delta must be non-zero.' });
  const ing = db.prepare('SELECT * FROM ingredients WHERE id = ?').get(id);
  if (!ing) return res.status(404).json({ error: 'Ingredient not found.' });
  const nextQty = Math.max(0, Number(ing.stock_qty) + qty);
  db.prepare("UPDATE ingredients SET stock_qty = ?, updated_at = datetime('now', '+7 hours') WHERE id = ?").run(nextQty, id);
  writeAudit(req.user.id, 'INGREDIENT_RESTOCK', 'ingredient', id, `${ing.name} delta=${qty}`);
  res.json({ ingredient: db.prepare('SELECT * FROM ingredients WHERE id = ?').get(id) });
});

app.post('/api/inventory/recipes', requireAuth, requirePermission('stock_adjust'), requireManagerPin, (req, res) => {
  const { product_id, ingredient_id, qty_per_unit } = req.body || {};
  if (!product_id || !ingredient_id || Number(qty_per_unit) <= 0) {
    return res.status(400).json({ error: 'product_id, ingredient_id, and positive qty_per_unit are required.' });
  }
  db.prepare(`
    INSERT INTO product_recipes (product_id, ingredient_id, qty_per_unit)
    VALUES (?, ?, ?)
    ON CONFLICT(product_id, ingredient_id) DO UPDATE SET qty_per_unit = excluded.qty_per_unit
  `).run(Number(product_id), Number(ingredient_id), Number(qty_per_unit));
  writeAudit(req.user.id, 'RECIPE_SET', 'product_recipe', product_id, `ing=${ingredient_id} qty=${qty_per_unit}`);
  res.json({ ok: true });
});

app.post('/api/inventory/modifier-recipes', requireAuth, requirePermission('stock_adjust'), requireManagerPin, (req, res) => {
  const { modifier_option_id, ingredient_id, qty_per_unit } = req.body || {};
  if (!modifier_option_id || !ingredient_id || Number(qty_per_unit) <= 0) {
    return res.status(400).json({ error: 'modifier_option_id, ingredient_id, and positive qty_per_unit are required.' });
  }
  db.prepare(`
    INSERT INTO modifier_recipes (modifier_option_id, ingredient_id, qty_per_unit)
    VALUES (?, ?, ?)
    ON CONFLICT(modifier_option_id, ingredient_id) DO UPDATE SET qty_per_unit = excluded.qty_per_unit
  `).run(Number(modifier_option_id), Number(ingredient_id), Number(qty_per_unit));
  writeAudit(req.user.id, 'MOD_RECIPE_SET', 'modifier_recipe', modifier_option_id, `ing=${ingredient_id} qty=${qty_per_unit}`);
  res.json({ ok: true });
});

app.post('/api/inventory/batches', requireAuth, requirePermission('inventory'), (req, res) => {
  const { name, ingredient_id = null, target_qty, unit = 'ml' } = req.body || {};
  const qty = Number(target_qty || 0);
  if (!name || qty <= 0) return res.status(400).json({ error: 'name and positive target_qty are required.' });
  const code = `BCH-${getShopCompactDateString()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
  const normUnit = ['ml', 'g', 'unit'].includes(unit) ? unit : 'ml';
  const info = db.prepare(`
    INSERT INTO prep_batches (batch_code, name, ingredient_id, target_qty, remaining_qty, unit, created_by)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `).run(code, String(name).trim(), ingredient_id ? Number(ingredient_id) : null, qty, qty, normUnit, req.user.id);
  writeAudit(req.user.id, 'BATCH_CREATE', 'prep_batch', info.lastInsertRowid, `${code} ${name}`);
  res.status(201).json({ batch: db.prepare('SELECT * FROM prep_batches WHERE id = ?').get(info.lastInsertRowid) });
});

app.patch('/api/inventory/batches/:id', requireAuth, requirePermission('inventory'), (req, res) => {
  const id = Number(req.params.id);
  const batch = db.prepare('SELECT * FROM prep_batches WHERE id = ?').get(id);
  if (!batch) return res.status(404).json({ error: 'Batch not found.' });
  const remaining = req.body?.remaining_qty !== undefined ? Math.max(0, Number(req.body.remaining_qty)) : Number(batch.remaining_qty);
  const status = ['ACTIVE', 'DEPLETED', 'EXPIRED'].includes(String(req.body?.status || '').toUpperCase())
    ? String(req.body.status).toUpperCase() : (remaining <= 0 ? 'DEPLETED' : batch.status);
  db.prepare('UPDATE prep_batches SET remaining_qty = ?, status = ? WHERE id = ?').run(remaining, status, id);
  res.json({ batch: db.prepare('SELECT * FROM prep_batches WHERE id = ?').get(id) });
});

app.post('/api/inventory/waste', requireAuth, requirePermission('inventory'), (req, res) => {
  const { product_id = null, ingredient_id = null, quantity, unit = 'unit', reason_code = 'SPILL', note = '' } = req.body || {};
  const qty = Number(quantity || 0);
  const normReason = WASTE_REASON_CODES.includes(String(reason_code).toUpperCase()) ? String(reason_code).toUpperCase() : 'SPILL';
  if (qty <= 0) return res.status(400).json({ error: 'Positive quantity is required.' });

  const created = runInTransaction(() => {
    let resolvedUnit = unit;
    if (ingredient_id) {
      const ing = db.prepare('SELECT * FROM ingredients WHERE id = ?').get(Number(ingredient_id));
      if (ing) {
        resolvedUnit = ing.unit;
        const nextQty = Math.max(0, Number(ing.stock_qty) - qty);
        db.prepare("UPDATE ingredients SET stock_qty = ?, updated_at = datetime('now', '+7 hours') WHERE id = ?").run(nextQty, ing.id);
      }
    }
    const info = db.prepare(`
      INSERT INTO waste_logs (product_id, ingredient_id, quantity, unit, reason_code, note, logged_by)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(product_id ? Number(product_id) : null, ingredient_id ? Number(ingredient_id) : null, qty, resolvedUnit, normReason, String(note || '').trim(), req.user.id);
    writeAudit(req.user.id, 'WASTE_LOG', 'waste_log', info.lastInsertRowid, `${normReason} qty=${qty} ${resolvedUnit}`);
    return db.prepare('SELECT * FROM waste_logs WHERE id = ?').get(info.lastInsertRowid);
  });
  res.status(201).json({ waste: created });
});

// Held orders & tabs
app.get('/api/orders/held', requireAuth, requirePermission('register'), (req, res) => {
  const rows = db.prepare('SELECT * FROM held_orders ORDER BY kind DESC, updated_at DESC, id DESC').all();
  res.json({ orders: rows.map(r => ({ ...r, payload: JSON.parse(r.payload_json) })) });
});

app.post('/api/orders/held', requireAuth, requirePermission('register'), (req, res) => {
  const { id, label, kind = 'HOLD', order_type = 'TAKEAWAY', table_label = '', currency_code = 'USD', reusable_cup = false, items = [] } = req.body || {};
  if (!Array.isArray(items) || items.length === 0) return res.status(400).json({ error: 'Cart is empty.' });
  const normalizedKind = String(kind).toUpperCase() === 'TAB' ? 'TAB' : 'HOLD';
  const normalizedOrderType = String(order_type).toUpperCase() === 'DINE_IN' ? 'DINE_IN' : 'TAKEAWAY';
  const cleanTable = String(table_label || '').trim();
  const cleanLabel = String(label || '').trim() || (cleanTable ? `Table ${cleanTable}` : `Order #${Date.now().toString().slice(-4)}`);
  const payloadJson = JSON.stringify({ items });
  if (id && db.prepare('SELECT id FROM held_orders WHERE id = ?').get(Number(id))) {
    db.prepare(`UPDATE held_orders SET label = ?, kind = ?, order_type = ?, table_label = ?, currency_code = ?, reusable_cup = ?, payload_json = ?, updated_at = datetime('now', '+7 hours') WHERE id = ?`)
      .run(cleanLabel, normalizedKind, normalizedOrderType, cleanTable, String(currency_code).toUpperCase(), reusable_cup ? 1 : 0, payloadJson, Number(id));
    const row = db.prepare('SELECT * FROM held_orders WHERE id = ?').get(Number(id));
    return res.json({ order: { ...row, payload: JSON.parse(row.payload_json) } });
  }
  const info = db.prepare(`INSERT INTO held_orders (label, kind, order_type, table_label, currency_code, reusable_cup, payload_json, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(cleanLabel, normalizedKind, normalizedOrderType, cleanTable, String(currency_code).toUpperCase(), reusable_cup ? 1 : 0, payloadJson, req.user.id);
  const row = db.prepare('SELECT * FROM held_orders WHERE id = ?').get(Number(info.lastInsertRowid));
  res.status(201).json({ order: { ...row, payload: JSON.parse(row.payload_json) } });
});

app.delete('/api/orders/held/:id', requireAuth, requirePermission('register'), (req, res) => {
  db.prepare('DELETE FROM held_orders WHERE id = ?').run(Number(req.params.id));
  res.json({ ok: true });
});

// Shifts
app.get('/api/shifts', requireAuth, requirePermission('shift'), (req, res) => {
  const summaries = db.prepare('SELECT id FROM shifts ORDER BY id DESC LIMIT 25').all().map(r => computeShiftSummary(r.id));
  res.json({ current: summaries.find(s => s.status === 'OPEN') || null, shifts: summaries });
});

app.post('/api/shifts/open', requireAuth, requirePermission('shift'), (req, res) => {
  const existing = getOpenShift();
  if (existing) return res.status(409).json({ error: `Shift ${existing.shift_code} is already open.` });
  const openingFloat = Math.max(0, Math.round(Number(req.body?.opening_float_usd_cents || 0)));
  const requestedCur = String(req.body?.currency_code || 'USD').trim().toUpperCase();
  const validCur = db.prepare('SELECT code FROM currencies WHERE code = ?').get(requestedCur);
  const currencyCode = validCur ? validCur.code : 'USD';
  const shiftCode = `SHF-${getShopCompactDateString()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
  const info = db.prepare('INSERT INTO shifts (shift_code, currency_code, opened_by, opening_float_usd_cents) VALUES (?, ?, ?, ?)').run(shiftCode, currencyCode, req.user.id, openingFloat);
  const shiftId = Number(info.lastInsertRowid);
  writeAudit(req.user.id, 'SHIFT_OPEN', 'shift', shiftId, `${shiftCode} cur=${currencyCode} float=${openingFloat}`);
  res.status(201).json({ shift: computeShiftSummary(shiftId) });
});

app.post('/api/shifts/cash-event', requireAuth, requirePermission('cash_drawer'), (req, res) => {
  const openShift = getOpenShift();
  if (!openShift) return res.status(400).json({ error: 'No open shift.' });
  const eventType = String(req.body?.event_type || '').toUpperCase();
  const amount = Math.round(Number(req.body?.amount_usd_cents || 0));
  const reason = String(req.body?.reason || '').trim();
  if (!['DROP', 'PAID_OUT'].includes(eventType) || amount <= 0) return res.status(400).json({ error: 'Valid event_type and positive amount_usd_cents are required.' });
  runInTransaction(() => {
    db.prepare('INSERT INTO shift_cash_events (shift_id, event_type, amount_usd_cents, reason, created_by) VALUES (?, ?, ?, ?, ?)').run(openShift.id, eventType, amount, reason, req.user.id);
    const col = eventType === 'DROP' ? 'cash_drops_usd_cents' : 'paid_outs_usd_cents';
    db.prepare(`UPDATE shifts SET ${col} = ${col} + ? WHERE id = ?`).run(amount, openShift.id);
    writeAudit(req.user.id, `SHIFT_${eventType}`, 'shift', openShift.id, `${amount} (${reason})`);
  });
  res.json({ shift: computeShiftSummary(openShift.id) });
});

app.post('/api/shifts/close', requireAuth, requirePermission('shift'), requireManagerPin, (req, res) => {
  const openShift = getOpenShift();
  if (!openShift) return res.status(400).json({ error: 'No open shift to close.' });
  const countedCash = Math.max(0, Math.round(Number(req.body?.counted_cash_usd_cents || 0)));
  const varianceNote = String(req.body?.variance_note || '').trim();
  const closed = runInTransaction(() => {
    const summary = computeShiftSummary(openShift.id);
    const variance = countedCash - summary.expected_cash_usd_cents;
    db.prepare(`UPDATE shifts SET status = 'CLOSED', closed_by = ?, expected_cash_usd_cents = ?, counted_cash_usd_cents = ?, variance_usd_cents = ?, variance_note = ?, closed_at = datetime('now', '+7 hours') WHERE id = ?`)
      .run(req.user.id, summary.expected_cash_usd_cents, countedCash, variance, varianceNote, openShift.id);
    writeAudit(req.user.id, 'SHIFT_CLOSE', 'shift', openShift.id, `counted=${countedCash} variance=${variance}`);
    return computeShiftSummary(openShift.id);
  });
  res.json({ shift: closed });
});

// Receipts & Voids (with date, status, and payment_method filters)
app.get('/api/receipts', requireAuth, requirePermission('receipts'), (req, res) => {
  const dateParam = String(req.query.date || '').trim();
  const statusParam = String(req.query.status || '').trim().toUpperCase();
  const methodParam = String(req.query.payment_method || '').trim().toUpperCase();

  const clauses = [];
  const params = [];

  if (dateParam) {
    clauses.push('substr(s.created_at, 1, 10) = ?');
    params.push(dateParam);
  }
  if (statusParam && statusParam !== 'ALL') {
    clauses.push('s.status = ?');
    params.push(statusParam);
  }
  if (methodParam && methodParam !== 'ALL') {
    clauses.push(`EXISTS (
      SELECT 1 FROM sale_payments sp
      WHERE sp.sale_id = s.id AND sp.method = ?
    )`);
    params.push(methodParam);
  }

  const whereSql = clauses.length ? `WHERE ${clauses.join(' AND ')}` : '';
  const rows = db.prepare(`
    SELECT s.*, u.full_name AS cashier_name
    FROM sales s
    LEFT JOIN users u ON u.id = s.cashier_id
    ${whereSql}
    ORDER BY s.id DESC
    LIMIT 100
  `).all(...params);

  res.json({
    receipts: rows,
    voidReasonCodes: VOID_REASON_CODES,
    paymentMethods: PAYMENT_METHODS
  });
});

app.get('/api/receipts/:receiptNumber', (req, res) => {
  const sale = db.prepare(`SELECT s.*, u.full_name AS cashier_name FROM sales s LEFT JOIN users u ON u.id = s.cashier_id WHERE s.receipt_number = ?`).get(req.params.receiptNumber);
  if (!sale) return res.status(404).json({ error: 'Receipt not found.' });
  const items = db.prepare(`SELECT si.*, p.name AS product_name, p.sku FROM sale_items si JOIN products p ON p.id = si.product_id WHERE si.sale_id = ?`).all(sale.id);
  const mods = db.prepare(`SELECT sim.sale_item_id, sim.modifier_name, sim.price_delta_usd_cents FROM sale_item_modifiers sim JOIN sale_items si ON si.id = sim.sale_item_id WHERE si.sale_id = ?`).all(sale.id);
  const payments = db.prepare('SELECT * FROM sale_payments WHERE sale_id = ? ORDER BY id').all(sale.id);
  res.json({ businessName: getCurrentBusinessName(), sale, payments, items: items.map(it => ({ ...it, modifiers: mods.filter(m => m.sale_item_id === it.id) })) });
});

app.patch('/api/sales/:id/verify-payment', requireAuth, requirePermission('receipts'), (req, res) => {
  const saleId = Number(req.params.id);
  db.prepare('UPDATE sale_payments SET verified = 1 WHERE sale_id = ?').run(saleId);
  db.prepare("UPDATE sales SET payment_status = 'PAID' WHERE id = ?").run(saleId);
  writeAudit(req.user.id, 'PAYMENT_VERIFIED', 'sale', saleId, 'QR/Bank verified');
  res.json({ ok: true });
});

app.post('/api/sales/:id/void', requireAuth, requirePermission('receipts'), requireManagerPin, (req, res) => {
  const saleId = Number(req.params.id);
  const reasonCode = String(req.body?.reason_code || '').toUpperCase();
  const note = String(req.body?.note || '').trim();
  if (!VOID_REASON_CODES.includes(reasonCode)) return res.status(400).json({ error: 'Valid void reason_code is required.' });
  const getRecipe = db.prepare('SELECT ingredient_id, qty_per_unit FROM product_recipes WHERE product_id = ?');
  const getItemMods = db.prepare('SELECT modifier_option_id FROM sale_item_modifiers WHERE sale_item_id = ?');
  const getModRecipe = db.prepare('SELECT ingredient_id, qty_per_unit FROM modifier_recipes WHERE modifier_option_id = ?');

  const updated = runInTransaction(() => {
    const sale = db.prepare('SELECT * FROM sales WHERE id = ?').get(saleId);
    if (!sale) throw new Error('Sale not found.');
    if (sale.status !== 'COMPLETED') throw new Error(`Sale is already ${sale.status}.`);
    const items = db.prepare('SELECT * FROM sale_items WHERE sale_id = ?').all(saleId);
    for (const item of items) {
      db.prepare('UPDATE products SET stock_quantity = stock_quantity + ? WHERE id = ?').run(item.quantity, item.product_id);
      db.prepare(`INSERT INTO inventory_movements (product_id, quantity_delta, reason, reference_sale_id, note) VALUES (?, ?, 'VOID', ?, ?)`).run(item.product_id, item.quantity, saleId, `${sale.receipt_number} (${reasonCode})`);
      for (const r of getRecipe.all(item.product_id)) {
        db.prepare("UPDATE ingredients SET stock_qty = stock_qty + ?, updated_at = datetime('now', '+7 hours') WHERE id = ?")
          .run(Number(r.qty_per_unit) * item.quantity, r.ingredient_id);
      }
      for (const m of getItemMods.all(item.id)) {
        for (const mr of getModRecipe.all(m.modifier_option_id)) {
          db.prepare("UPDATE ingredients SET stock_qty = stock_qty + ?, updated_at = datetime('now', '+7 hours') WHERE id = ?")
            .run(Number(mr.qty_per_unit) * item.quantity, mr.ingredient_id);
        }
      }
    }
    db.prepare(`UPDATE sales SET status = 'VOIDED', void_reason_code = ?, void_note = ?, voided_by = ?, voided_at = datetime('now', '+7 hours') WHERE id = ?`).run(reasonCode, note, req.user.id, saleId);
    writeAudit(req.user.id, 'SALE_VOID', 'sale', saleId, `${sale.receipt_number} ${reasonCode} ${note}`);
    return db.prepare('SELECT * FROM sales WHERE id = ?').get(saleId);
  });
  res.json({ sale: updated });
});

// Checkout
app.post('/api/sales', requireAuth, requirePermission('register'), (req, res) => {
  const { currency_code = 'USD', order_type = 'TAKEAWAY', table_label = '', reusable_cup = false, tip_usd_cents = 0, payments = [], held_order_id = null, items = [] } = req.body || {};
  const normalizedOrderType = String(order_type).toUpperCase() === 'DINE_IN' ? 'DINE_IN' : 'TAKEAWAY';
  const cleanTableLabel = normalizedOrderType === 'DINE_IN' ? String(table_label || '').trim() : '';
  const hasReusableCup = Boolean(reusable_cup);
  const tipCents = Math.max(0, Math.round(Number(tip_usd_cents || 0)));
  if (!Array.isArray(items) || items.length === 0) return res.status(400).json({ error: 'At least one item is required.' });

  const openShift = getOpenShift();
  const effectiveCurrencyCode = openShift?.currency_code ? String(openShift.currency_code).toUpperCase() : String(currency_code || 'USD').toUpperCase();
  const cupRule = db.prepare("SELECT discount_usd_cents FROM upsell_rules WHERE rule_type = 'REUSABLE_CUP' AND is_active = 1 LIMIT 1").get();
  const cupDiscountCents = hasReusableCup && cupRule ? Math.abs(Number(cupRule.discount_usd_cents || 25)) : 0;
  const findOption = db.prepare('SELECT * FROM modifier_options WHERE id = ? AND is_active = 1');
  const getRecipe = db.prepare('SELECT ingredient_id, qty_per_unit FROM product_recipes WHERE product_id = ?');
  const getModRecipe = db.prepare('SELECT ingredient_id, qty_per_unit FROM modifier_recipes WHERE modifier_option_id = ?');

  const result = runInTransaction(() => {
    let subtotalUsdCents = 0;
    const normalizedItems = [];
    const ticketsByStation = new Map();
    const ingredientDeductions = new Map();

    for (const item of items) {
      const product = db.prepare('SELECT * FROM products WHERE id = ? AND is_active = 1').get(item.product_id);
      const qty = Number(item.quantity || 0);
      if (!product || qty <= 0) throw new Error('Invalid product or quantity.');
      if (product.stock_quantity < qty) throw new Error(`Insufficient stock for ${product.name}.`);

      const modIds = Array.isArray(item.modifier_option_ids) ? item.modifier_option_ids : [];
      const selectedMods = [];
      let modDeltaPerUnit = 0;
      let routedStation = product.station || 'ESPRESSO';

      for (const modId of modIds) {
        const opt = findOption.get(Number(modId));
        if (!opt) continue;
        selectedMods.push(opt);
        modDeltaPerUnit += Number(opt.price_delta_usd_cents || 0);
        if (opt.station === 'COLD_BAR' && routedStation === 'ESPRESSO') routedStation = 'COLD_BAR';
        else if (opt.station === 'BAKERY') routedStation = 'BAKERY';

        for (const mr of getModRecipe.all(opt.id)) {
          const cur = ingredientDeductions.get(mr.ingredient_id) || 0;
          ingredientDeductions.set(mr.ingredient_id, cur + Number(mr.qty_per_unit) * qty);
        }
      }

      subtotalUsdCents += (product.price_usd_cents + modDeltaPerUnit) * qty;
      normalizedItems.push({ product, qty, modDeltaPerUnit, selectedMods, routedStation });

      for (const r of getRecipe.all(product.id)) {
        const cur = ingredientDeductions.get(r.ingredient_id) || 0;
        ingredientDeductions.set(r.ingredient_id, cur + Number(r.qty_per_unit) * qty);
      }

      const ticketStation = routedStation === 'NONE' ? 'ESPRESSO' : routedStation;
      if (!ticketsByStation.has(ticketStation)) ticketsByStation.set(ticketStation, []);
      ticketsByStation.get(ticketStation).push({ name: product.name, quantity: qty, modifiers: selectedMods.map(m => m.name) });
    }

    const discountUsdCents = Math.min(subtotalUsdCents, cupDiscountCents);
    const totalUsdCents = Math.max(0, subtotalUsdCents - discountUsdCents) + tipCents;

    const normalizedPayments = Array.isArray(payments) && payments.length
      ? payments.map(p => ({
          method: PAYMENT_METHODS.includes(String(p.method || '').toUpperCase()) ? String(p.method).toUpperCase() : 'CASH',
          amount_usd_cents: Math.max(1, Math.round(Number(p.amount_usd_cents || 0))),
          reference_code: String(p.reference_code || '').trim(),
          verified: p.verified === false ? 0 : 1
        }))
      : [{ method: 'CASH', amount_usd_cents: Math.max(1, totalUsdCents), reference_code: '', verified: 1 }];

    const paidTotal = normalizedPayments.reduce((s, p) => s + p.amount_usd_cents, 0);
    if (totalUsdCents > 0 && paidTotal < totalUsdCents) {
      throw new Error(`Split tender total ($${(paidTotal / 100).toFixed(2)}) is less than total due ($${(totalUsdCents / 100).toFixed(2)}).`);
    }

    const hasUnverified = normalizedPayments.some(p => (p.method === 'QR_PAY' || p.method === 'BANK_TRANSFER') && !p.verified);
    const paymentStatus = hasUnverified ? 'PENDING_VERIFICATION' : 'PAID';
    const receiptNumber = nextSequentialReceiptNumber();

    const saleInfo = db.prepare(`
      INSERT INTO sales (receipt_number, shift_id, cashier_id, currency_code, order_type, table_label, reusable_cup, subtotal_usd_cents, discount_usd_cents, tip_usd_cents, total_usd_cents, payment_status)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(receiptNumber, openShift ? openShift.id : null, req.user.id, effectiveCurrencyCode, normalizedOrderType, cleanTableLabel, hasReusableCup ? 1 : 0, subtotalUsdCents, discountUsdCents, tipCents, totalUsdCents, paymentStatus);
    const saleId = Number(saleInfo.lastInsertRowid);

    const insertPayment = db.prepare(`INSERT INTO sale_payments (sale_id, method, amount_usd_cents, reference_code, verified) VALUES (?, ?, ?, ?, ?)`);
    for (const p of normalizedPayments) insertPayment.run(saleId, p.method, p.amount_usd_cents, p.reference_code, p.verified);

    const insertSaleItemMod = db.prepare(`INSERT INTO sale_item_modifiers (sale_item_id, modifier_option_id, modifier_name, price_delta_usd_cents) VALUES (?, ?, ?, ?)`);
    for (const entry of normalizedItems) {
      const itemInfo = db.prepare(`INSERT INTO sale_items (sale_id, product_id, quantity, unit_price_usd_cents, modifiers_price_usd_cents, station) VALUES (?, ?, ?, ?, ?, ?)`)
        .run(saleId, entry.product.id, entry.qty, entry.product.price_usd_cents, entry.modDeltaPerUnit, entry.routedStation);
      const saleItemId = Number(itemInfo.lastInsertRowid);
      for (const mod of entry.selectedMods) insertSaleItemMod.run(saleItemId, mod.id, mod.name, mod.price_delta_usd_cents);
      db.prepare('UPDATE products SET stock_quantity = stock_quantity - ? WHERE id = ?').run(entry.qty, entry.product.id);
      db.prepare(`INSERT INTO inventory_movements (product_id, quantity_delta, reason, reference_sale_id, note) VALUES (?, ?, 'SALE', ?, ?)`).run(entry.product.id, -entry.qty, saleId, receiptNumber);
    }

    for (const [ingId, deductQty] of ingredientDeductions.entries()) {
      db.prepare("UPDATE ingredients SET stock_qty = MAX(0, stock_qty - ?), updated_at = datetime('now', '+7 hours') WHERE id = ?").run(deductQty, ingId);
    }

    const tickets = [];
    for (const [station, ticketItems] of ticketsByStation.entries()) {
      const ticketNumber = `KDS-${station.slice(0, 3)}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
      db.prepare(`INSERT INTO kitchen_tickets (sale_id, receipt_number, ticket_number, station, order_type, table_label, items_json) VALUES (?, ?, ?, ?, ?, ?, ?)`)
        .run(saleId, receiptNumber, ticketNumber, station, normalizedOrderType, cleanTableLabel, JSON.stringify(ticketItems));
      tickets.push({ ticket_number: ticketNumber, station, items: ticketItems });
    }

    if (held_order_id) db.prepare('DELETE FROM held_orders WHERE id = ?').run(Number(held_order_id));

    return {
      id: saleId, receipt_number: receiptNumber, shift_id: openShift ? openShift.id : null,
      currency_code: effectiveCurrencyCode, order_type: normalizedOrderType, table_label: cleanTableLabel,
      subtotal_usd_cents: subtotalUsdCents, discount_usd_cents: discountUsdCents,
      tip_usd_cents: tipCents, total_usd_cents: totalUsdCents, payment_status: paymentStatus,
      change_usd_cents: Math.max(0, paidTotal - totalUsdCents), tickets
    };
  });

  res.status(201).json({ sale: result });
});

app.get('/api/kds/tickets', requireAuth, requirePermission('kds'), (req, res) => {
  const station = String(req.query.station || '').toUpperCase();
  const valid = ['ESPRESSO', 'COLD_BAR', 'BAKERY'];
  const rows = valid.includes(station)
    ? db.prepare("SELECT * FROM kitchen_tickets WHERE station = ? AND status != 'SERVED' ORDER BY id ASC").all(station)
    : db.prepare("SELECT * FROM kitchen_tickets WHERE status != 'SERVED' ORDER BY id ASC").all();
  res.json({ tickets: rows.map(r => ({ ...r, items: JSON.parse(r.items_json) })) });
});

app.patch('/api/kds/tickets/:id/status', requireAuth, requirePermission('kds'), (req, res) => {
  const status = String(req.body?.status || '').toUpperCase();
  if (!['QUEUED', 'PREPARING', 'READY', 'SERVED'].includes(status)) return res.status(400).json({ error: 'Invalid ticket status.' });
  const id = Number(req.params.id);
  db.prepare('UPDATE kitchen_tickets SET status = ? WHERE id = ?').run(status, id);
  const ticket = db.prepare('SELECT * FROM kitchen_tickets WHERE id = ?').get(id);
  if (!ticket) return res.status(404).json({ error: 'Ticket not found.' });
  res.json({ ticket: { ...ticket, items: JSON.parse(ticket.items_json) } });
});

app.use((err, req, res, next) => {
  console.error(err);
  if (err && err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
    return res.status(409).json({ error: 'Duplicate record already exists.' });
  }
  res.status(400).json({ error: err.message || 'Request failed.' });
});

app.listen(PORT, () => {
  console.log(`POS Server running -> Open http://localhost:${PORT}`);
});