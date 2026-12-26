"""Profile a CSV or Parquet file: row count, and per column the type, nulls and distinct values."""
import duckdb


def profile(path):
    rel = duckdb.sql(f"select * from '{path}'")
    total = duckdb.sql(f"select count(*) from '{path}'").fetchone()[0]
    print(f"{path}: {total} rows, {len(rel.columns)} columns")
    for name, kind in zip(rel.columns, rel.types):
        nulls, distinct = duckdb.sql(
            f'select count(*) - count("{name}"), count(distinct "{name}") from \'{path}\''
        ).fetchone()
        print(f"  {name}: {kind}, {nulls} nulls, {distinct} distinct")
