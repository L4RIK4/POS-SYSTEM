"""Small Business POS System — v1 Revised Reference Implementation."""
from __future__ import annotations
import csv, json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional, Tuple

class Role(str, Enum):
    OWNER = "owner"
    CASHIER = "cashier"

class PriceTier(str, Enum):
    STANDARD = "standard"
    VIP = "vip"
    WHOLESALE = "wholesale"

class TenderType(str, Enum):
    CASH = "cash"
    CARD = "card"
    QR = "qr"
    BANK_TRANSFER = "bank_transfer"

class PermissionErrorPOS(Exception):
    pass

@dataclass
class User:
    user_id: str
    name: str
    role: Role
    pin: str

@dataclass
class Customer:
    customer_id: str
    name: str
    phone: str = ""
    address: str = ""
    tax_id: Optional[str] = None
    price_tier: PriceTier = PriceTier.STANDARD
    credit_balance: float = 0.0
    credit_due_date: Optional[str] = None

@dataclass
class Item:
    sku: str
    name: str
    barcode: str
    cost_price: float
    prices: Dict[PriceTier, float]
    store_qty: float = 0.0
    backroom_qty: float = 0.0
    reorder_threshold: float = 5.0
    pack_size: Optional[float] = None
    tax_exempt: bool = False

@dataclass
class CartLine:
    sku: str
    qty: float
    unit_price: float
    unit_cost: float
    discount_amount: float = 0.0
    use_pack: bool = False
    tax_exempt: bool = False
    @property
    def line_subtotal(self) -> float:
        return max(0.0, (self.qty * self.unit_price) - self.discount_amount)

@dataclass
class PaymentSplit:
    tender: TenderType
    amount: float

@dataclass
class Receipt:
    receipt_number: int
    created_at: str
    cashier_id: str
    customer_id: Optional[str]
    lines: List[CartLine]
    subtotal: float
    tax_amount: float
    total: float
    payments: List[PaymentSplit]
    credit_added: float = 0.0
    status: str = "COMPLETED"
    void_reason: Optional[str] = None
    receipt_delivery: List[str] = field(default_factory=list)

@dataclass
class Shift:
    shift_id: str
    opened_by: str
    opened_at: str
    opening_cash: float
    closed_by: Optional[str] = None
    closed_at: Optional[str] = None
    closing_cash_counted: Optional[float] = None
    expected_cash: Optional[float] = None
    cash_variance: Optional[float] = None

class SmallBusinessPOS:
    def __init__(self, tax_rate: float = 0.0, offline_mode: bool = False):
        self.tax_rate = tax_rate
        self.offline_mode = offline_mode
        self.users: Dict[str, User] = {}
        self.customers: Dict[str, Customer] = {}
        self.items: Dict[str, Item] = {}
        self.parked_orders: Dict[str, Tuple[Optional[str], List[CartLine]]] = {}
        self.receipts: List[Receipt] = []
        self.offline_queue: List[Dict] = []
        self.activity_log: List[Dict] = []
        self.active_shift: Optional[Shift] = None
        self.shifts: List[Shift] = []
        self._receipt_seq = 0

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def _log(self, user_id: str, action: str, details: Dict) -> None:
        self.activity_log.append({"timestamp": self._now(), "user_id": user_id, "action": action, "details": details})

    def _require_role(self, user: User, allowed: Tuple[Role, ...], action: str) -> None:
        if user.role not in allowed:
            self._log(user.user_id, "PERMISSION_DENIED", {"action": action})
            raise PermissionErrorPOS(f"Role {user.role.value} cannot perform {action}.")

    def register_user(self, user: User) -> None:
        self.users[user.user_id] = user

    def open_shift(self, user: User, shift_id: str, opening_cash: float) -> Shift:
        if self.active_shift is not None:
            raise RuntimeError("A shift is already open.")
        shift = Shift(shift_id, user.user_id, self._now(), opening_cash)
        self.active_shift = shift
        self._log(user.user_id, "SHIFT_OPEN", {"shift_id": shift_id, "opening_cash": opening_cash})
        return shift

    def close_shift(self, user: User, counted_cash: float) -> Shift:
        if self.active_shift is None:
            raise RuntimeError("No active shift to close.")
        cash_sales = sum(p.amount for r in self.receipts if r.status == 'COMPLETED' and r.created_at >= self.active_shift.opened_at for p in r.payments if p.tender == TenderType.CASH)
        expected = self.active_shift.opening_cash + cash_sales
        shift = self.active_shift
        shift.closed_by = user.user_id
        shift.closed_at = self._now()
        shift.closing_cash_counted = counted_cash
        shift.expected_cash = round(expected, 2)
        shift.cash_variance = round(counted_cash - expected, 2)
        self.shifts.append(shift)
        self.active_shift = None
        self._log(user.user_id, "SHIFT_CLOSE", {"shift_id": shift.shift_id, "variance": shift.cash_variance})
        return shift

    def add_customer(self, customer: Customer) -> None:
        self.customers[customer.customer_id] = customer

    def add_item(self, item: Item) -> None:
        self.items[item.sku] = item

    def search_item(self, query: str) -> List[Item]:
        q = query.strip().lower()
        return [it for it in self.items.values() if q == it.barcode.lower() or q in it.sku.lower() or q in it.name.lower()]

    def restock_item(self, user: User, sku: str, qty: float, location: str = 'store', new_cost: Optional[float] = None) -> None:
        item = self.items[sku]
        if location == 'backroom': item.backroom_qty += qty
        else: item.store_qty += qty
        if new_cost is not None:
            self._require_role(user, (Role.OWNER,), "edit_cost_price")
            item.cost_price = new_cost
        self._log(user.user_id, "RESTOCK", {"sku": sku, "qty": qty, "location": location})

    def low_stock_alerts(self) -> List[Item]:
        return [it for it in self.items.values() if (it.store_qty + it.backroom_qty) <= it.reorder_threshold]

    def build_line(self, user: User, sku: str, qty: float, customer_id: Optional[str] = None, discount_amount: float = 0.0, custom_unit_price: Optional[float] = None, use_pack: bool = False) -> CartLine:
        item = self.items[sku]
        tier = self.customers[customer_id].price_tier if customer_id and customer_id in self.customers else PriceTier.STANDARD
        unit_price = item.prices.get(tier, item.prices[PriceTier.STANDARD])
        if custom_unit_price is not None:
            self._require_role(user, (Role.OWNER,), "price_edit")
            unit_price = custom_unit_price
        eff_qty = qty * (item.pack_size or 1.0) if use_pack else qty
        return CartLine(sku, eff_qty, unit_price, item.cost_price, discount_amount, use_pack, item.tax_exempt)

    def park_order(self, park_id: str, customer_id: Optional[str], lines: List[CartLine]) -> None:
        self.parked_orders[park_id] = (customer_id, list(lines))

    def resume_order(self, park_id: str) -> Tuple[Optional[str], List[CartLine]]:
        return self.parked_orders.pop(park_id)

    def checkout(self, user: User, lines: List[CartLine], payments: List[PaymentSplit], customer_id: Optional[str] = None, credit_due_date: Optional[str] = None, tax_exempt_order: bool = False, delivery_channels: Optional[List[str]] = None) -> Receipt:
        subtotal = round(sum(l.line_subtotal for l in lines), 2)
        taxable = 0.0 if tax_exempt_order else sum(l.line_subtotal for l in lines if not l.tax_exempt)
        tax_amount = round(taxable * self.tax_rate, 2)
        total = round(subtotal + tax_amount, 2)
        paid_total = round(sum(p.amount for p in payments), 2)
        credit_added = max(0.0, round(total - paid_total, 2))
        self._receipt_seq += 1
        receipt = Receipt(self._receipt_seq, self._now(), user.user_id, customer_id, list(lines), subtotal, tax_amount, total, list(payments), credit_added, receipt_delivery=delivery_channels or ['print'])
        if self.offline_mode:
            self.offline_queue.append({"receipt": receipt, "credit_due_date": credit_due_date})
            self._log(user.user_id, "OFFLINE_QUEUED", {"receipt_number": receipt.receipt_number})
            return receipt
        self._apply_receipt(receipt, credit_due_date)
        return receipt

    def sync_offline_queue(self, user: User) -> int:
        count = 0
        while self.offline_queue:
            entry = self.offline_queue.pop(0)
            self._apply_receipt(entry["receipt"], entry["credit_due_date"])
            count += 1
        self._log(user.user_id, "OFFLINE_SYNCED", {"synced_count": count})
        return count

    def _apply_receipt(self, receipt: Receipt, credit_due_date: Optional[str]) -> None:
        for line in receipt.lines:
            item = self.items[line.sku]
            rem = line.qty
            d_store = min(item.store_qty, rem)
            item.store_qty = round(item.store_qty - d_store, 4)
            rem = round(rem - d_store, 4)
            if rem > 0: item.backroom_qty = round(item.backroom_qty - rem, 4)
        if receipt.credit_added > 0 and receipt.customer_id:
            cust = self.customers[receipt.customer_id]
            cust.credit_balance = round(cust.credit_balance + receipt.credit_added, 2)
            if credit_due_date: cust.credit_due_date = credit_due_date
        self.receipts.append(receipt)
        self._log(receipt.cashier_id, "SALE_COMPLETED", {"receipt_number": receipt.receipt_number, "total": receipt.total})

    def void_receipt(self, user: User, receipt_number: int, reason: str) -> Receipt:
        self._require_role(user, (Role.OWNER,), "void_receipt")
        if not reason.strip(): raise ValueError("Void reason required.")
        r = next(x for x in self.receipts if x.receipt_number == receipt_number)
        r.status, r.void_reason = "VOIDED", reason
        for line in r.lines: self.items[line.sku].store_qty = round(self.items[line.sku].store_qty + line.qty, 4)
        self._log(user.user_id, "RECEIPT_VOIDED", {"receipt_number": receipt_number, "reason": reason})
        return r

    def return_items(self, user: User, receipt_number: int, return_skus: List[str]) -> float:
        self._require_role(user, (Role.OWNER,), "refund_return")
        r = next(x for x in self.receipts if x.receipt_number == receipt_number)
        refund = 0.0
        for line in r.lines:
            if line.sku in return_skus:
                self.items[line.sku].store_qty = round(self.items[line.sku].store_qty + line.qty, 4)
                refund += line.line_subtotal
        r.status = "RETURNED"
        self._log(user.user_id, "RETURN_PROCESSED", {"receipt_number": receipt_number, "refund": refund})
        return round(refund, 2)

    def export_sales_csv(self, user: User, filepath: str) -> None:
        self._log(user.user_id, "EXPORT_SALES_CSV", {"filepath": filepath})
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["receipt_number", "created_at", "status", "customer_id", "subtotal", "tax", "total", "credit_added", "void_reason"])
            for r in self.receipts:
                w.writerow([r.receipt_number, r.created_at, r.status, r.customer_id or "", r.subtotal, r.tax_amount, r.total, r.credit_added, r.void_reason or ""])

    def export_stock_csv(self, user: User, filepath: str) -> None:
        self._log(user.user_id, "EXPORT_STOCK_CSV", {"filepath": filepath})
        with open(filepath, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["sku", "barcode", "name", "store_qty", "backroom_qty", "cost_price", "reorder_threshold"])
            for it in self.items.values():
                w.writerow([it.sku, it.barcode, it.name, it.store_qty, it.backroom_qty, it.cost_price, it.reorder_threshold])

    def reports_summary(self) -> Dict:
        completed = [r for r in self.receipts if r.status == 'COMPLETED']
        gross_sales = round(sum(r.total for r in completed), 2)
        cogs = round(sum(l.qty * l.unit_cost for r in completed for l in r.lines), 2)
        gross_profit = round(sum(r.subtotal for r in completed) - cogs, 2)
        payments, items = {}, {}
        for r in completed:
            for p in r.payments: payments[p.tender.value] = round(payments.get(p.tender.value, 0.0) + p.amount, 2)
            for l in r.lines: items[l.sku] = round(items.get(l.sku, 0.0) + l.qty, 2)
        return {
            "completed_receipts": len(completed),
            "gross_sales": gross_sales,
            "cogs": cogs,
            "gross_profit_ex_tax": gross_profit,
            "payment_breakdown": payments,
            "top_selling_items": sorted(items.items(), key=lambda x: x[1], reverse=True)[:5],
            "unpaid_balances": [{"customer_id": c.customer_id, "name": c.name, "balance": c.credit_balance, "due_date": c.credit_due_date} for c in self.customers.values() if c.credit_balance > 0],
        }

if __name__ == "__main__":
    pos = SmallBusinessPOS(tax_rate=0.10)
    owner = User("u1", "Owner", Role.OWNER, "1111")
    cashier = User("u2", "Cashier", Role.CASHIER, "2222")
    pos.register_user(owner); pos.register_user(cashier)
    pos.add_customer(Customer("c1", "Corner Cafe", "555-0101", "12 Main St", tax_id="TAX-99", price_tier=PriceTier.WHOLESALE))
    pos.add_item(Item("SKU-1", "Coffee Beans 1kg", "890123", 8.0, {PriceTier.STANDARD: 15.0, PriceTier.WHOLESALE: 12.0}, store_qty=20, backroom_qty=10, pack_size=6))
    pos.open_shift(cashier, "SH-001", opening_cash=100.0)
    line = pos.build_line(cashier, "SKU-1", qty=2, customer_id="c1", discount_amount=2.0)
    pos.checkout(cashier, [line], [PaymentSplit(TenderType.CASH, 10.0), PaymentSplit(TenderType.QR, 14.0)], customer_id="c1", credit_due_date="2027-01-15")
    pos.close_shift(owner, counted_cash=110.0)
    pos.export_sales_csv(owner, "sales_export.csv")
    pos.export_stock_csv(owner, "stock_export.csv")
    print(json.dumps(pos.reports_summary(), indent=2))