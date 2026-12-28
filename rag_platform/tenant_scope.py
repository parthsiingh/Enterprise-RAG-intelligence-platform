"""Connection-local SQLite tenant views and mutation guards."""

import sqlite3

TABLES = {"documents": "tenant_documents", "document_sources": "tenant_sources", "document_chunks": "tenant_chunks"}


def scope_connection(db, tenant_id, write):
    if not isinstance(tenant_id, str) or not tenant_id:
        raise ValueError("A tenant identity is required")
    db.create_function("rag_scope", 0, lambda: tenant_id, deterministic=True)
    for table, view in TABLES.items():
        db.execute(f"CREATE TEMP VIEW {view} AS SELECT * FROM main.{table} WHERE tenant_id = rag_scope()")
        if write:
            for operation, condition in (("INSERT", "NEW.tenant_id IS NOT rag_scope()"),
                                         ("UPDATE", "OLD.tenant_id IS NOT rag_scope() OR NEW.tenant_id IS NOT rag_scope()"),
                                         ("DELETE", "OLD.tenant_id IS NOT rag_scope()")):
                db.execute(f"""CREATE TEMP TRIGGER guard_{table}_{operation.lower()}
                    BEFORE {operation} ON main.{table} WHEN {condition}
                    BEGIN SELECT RAISE(ABORT, 'Tenant mutation boundary violation'); END""")
    if not write:
        db.execute("PRAGMA query_only = ON")

        def authorize(action, argument, column, database, source):
            if action == sqlite3.SQLITE_READ and database == "main":
                if argument not in TABLES or source != TABLES[argument]:
                    return sqlite3.SQLITE_DENY
            if action in (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH, sqlite3.SQLITE_PRAGMA):
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        db.set_authorizer(authorize)
