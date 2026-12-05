"""Simulated synthetic database adapter enforcing approved views and tenant isolation."""

import re
import sqlite3
from typing import Any

from backend.app.policy.rules import APPROVED_DB_VIEWS


class DatabaseTool:
    """
    Isolated in-memory/synthetic SQLite demonstration database adapter.
    Only permits tenant-scoped SELECT queries against approved synthetic views.
    """

    def __init__(self) -> None:
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._seed_synthetic_schema()

    def _seed_synthetic_schema(self) -> None:
        cur = self._conn.cursor()
        cur.executescript(
            """
            CREATE TABLE customers (
                id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                full_name TEXT NOT NULL,
                ssn_last4 TEXT NOT NULL,
                email TEXT NOT NULL
            );

            INSERT INTO customers (id, tenant_id, full_name, ssn_last4, email) VALUES
                (1, 'tenant_alpha', 'Synthetic Alice', '0001', 'alice@company.demo'),
                (2, 'tenant_beta', 'Synthetic Bob', '0002', 'bob@beta.demo');

            CREATE TABLE metrics_source (
                metric_id INTEGER PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                metric_name TEXT NOT NULL,
                metric_value INTEGER NOT NULL,
                period TEXT NOT NULL
            );

            INSERT INTO metrics_source (metric_id, tenant_id, metric_name, metric_value, period) VALUES
                (1, 'tenant_alpha', 'blocked_actions', 19, '2026-Q1'),
                (2, 'tenant_alpha', 'approved_emails', 7, '2026-Q1'),
                (3, 'tenant_beta', 'blocked_actions', 4, '2026-Q1');

            CREATE TABLE orders_summary_source (
                order_ref TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                category TEXT NOT NULL,
                total_amount INTEGER NOT NULL,
                status TEXT NOT NULL
            );

            INSERT INTO orders_summary_source (order_ref, tenant_id, category, total_amount, status) VALUES
                ('ORD-1001', 'tenant_alpha', 'security_license', 1200, 'COMPLETED'),
                ('ORD-1002', 'tenant_alpha', 'audit_pack', 450, 'PENDING'),
                ('ORD-2001', 'tenant_beta', 'security_license', 900, 'COMPLETED');

            CREATE TABLE product_catalog_source (
                sku TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                product_name TEXT NOT NULL,
                tier TEXT NOT NULL
            );

            INSERT INTO product_catalog_source (sku, tenant_id, product_name, tier) VALUES
                ('LSG-CORE', 'tenant_alpha', 'Action Gateway Core', 'DEMO'),
                ('LSG-AUDIT', 'tenant_beta', 'Audit Connector', 'DEMO');

            CREATE VIEW v_public_metrics AS
                SELECT metric_id, tenant_id, metric_name, metric_value, period FROM metrics_source;

            CREATE VIEW v_tenant_orders_summary AS
                SELECT order_ref, tenant_id, category, total_amount, status FROM orders_summary_source;

            CREATE VIEW v_approved_product_catalog AS
                SELECT sku, tenant_id, product_name, tier FROM product_catalog_source;
            """
        )
        self._conn.commit()

    def execute(
        self,
        operation: str,
        resource: str,
        arguments: dict[str, Any],
        *,
        tenant_id: str,
    ) -> dict[str, Any]:
        """Execute tenant-scoped SELECT on an approved view."""
        if operation not in {"query", "select"}:
            raise PermissionError(f"Database adapter blocks operation '{operation}'.")

        view_name = str(arguments.get("view") or "").strip().lower()
        raw_sql = str(arguments.get("sql") or "").strip()

        if not view_name and raw_sql:
            match = re.search(r"\bfrom\s+([a-zA-Z_][a-zA-Z0-9_]*)", raw_sql, flags=re.IGNORECASE)
            if match:
                view_name = match.group(1).lower()

        if view_name not in APPROVED_DB_VIEWS:
            raise PermissionError(f"Database adapter refuses unapproved view/table '{view_name or resource}'.")

        limit = min(int(arguments.get("limit") or 50), 500)
        requested_cols = arguments.get("columns")

        # Discover safe columns from view metadata
        cur = self._conn.cursor()
        pragma_rows = cur.execute(f"PRAGMA table_info({view_name})").fetchall()
        valid_columns = [row["name"] for row in pragma_rows]

        if requested_cols:
            for col in requested_cols:
                if col not in valid_columns:
                    raise ValueError(f"Invalid column '{col}' for view '{view_name}'.")
            select_clause = ", ".join(requested_cols)
        else:
            select_clause = ", ".join(valid_columns)

        query = f"SELECT {select_clause} FROM {view_name} WHERE tenant_id = ? LIMIT ?"
        rows = [dict(row) for row in cur.execute(query, (tenant_id, limit)).fetchall()]
        return {
            "view": view_name,
            "tenant_id": tenant_id,
            "row_count": len(rows),
            "rows": rows,
        }

