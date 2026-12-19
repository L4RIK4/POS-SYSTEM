# POS-SYSTEM

A multi-currency Point of Sale (POS) application built with **Node.js**, **Express**, and Node's built-in **`node:sqlite`** (`DatabaseSync`), designed to avoid native `node-gyp` build issues on Windows.

## Tech Stack
- **Runtime:** Node.js (v26+ with `node:sqlite`)
- **Backend:** Express
- **Database:** SQLite (`pos.db`, created locally and ignored by Git)
- **Frontend:** Static assets in `public/` (`index.html`, `customer.html`, `styles.css`)

## Getting Started

1. **Install dependencies**
   ```powershell
   npm install
