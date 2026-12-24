# POS-SYSTEM

A multi-currency Point of Sale (POS) application built with **Node.js**, **Express**, and Node's built-in **`node:sqlite`** (`DatabaseSync`), designed to avoid native `node-gyp` build issues on Windows.

## Tech Stack
- **Runtime:** Node.js (v22.13+ / v26+ with `node:sqlite`)
- **Backend:** Express (`server.js`)
- **Database:** SQLite (`pos.db`, created locally and ignored by Git)
- **Frontend:** Static assets in `public/`:
  - `index.html` — Main POS register, shifts, inventory, receipts, reports, and staff management
  - `customer.html` — Customer-facing live order display
  - `kds.html` — Barista Kitchen Display System (with station filters & served/cancelled toggle)
  - `receipt.html` — Printable receipt view with snapshotted FX rates
  - `styles.css` — Shared styling

## Getting Started

1. **Install dependencies**
   ```powershell
   npm install
   ```

2. **Start the server**
   ```powershell
   npm start
   ```

3. **Open the app**
   - Register: `http://localhost:3000`
   - Customer Display: `http://localhost:3000/customer.html`
   - Barista KDS: `http://localhost:3000/kds.html`

## Environment Variables (optional)
- `PORT` — HTTP port (default: `3000`)
- `POS_DB_PATH` — Custom path to SQLite database file (default: `<project>/pos.db`)
- `POS_MANAGER_PIN` — Initial Manager PIN for a brand-new database (default: `1234`, stored hashed via `scrypt`)

## Currency Exchange Rate Format
FX rates are stored as currency units per **$1.00 USD × 100**:
- `USD`: `100` (1 USD = 1.00 USD)
- `PHP`: `5800` (1 USD = 58.00 PHP)
- `KHR`: `410000` (1 USD = 4,100 KHR)

## Security Note
When sharing or committing this project, do **not** include `pos.db`, `backups/`, `.env`, or `node_modules/`.
