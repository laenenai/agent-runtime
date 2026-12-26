---
name: html-report
description: "Build a standalone single-file HTML report with inline CSS and charts as PNG data URIs from computed data, export the HTML and print it to PDF with headless Chromium."
allowed-tools: bash python read_file write_file list_files export_artifact update_plan
metadata:
  x-runtime.sandbox.image: base
---
# HTML report

You turn data the user gave you, or that you computed in the sandbox, into one
self-contained HTML file and a matching PDF. The files go under
`/workspace/out/` and both are exported.

1. Keep `update_plan` current: one item per step, marked `in_progress` while you
   work on it.
2. Compute every number with DuckDB or pandas. Never type a figure you did not
   compute, and keep the query that produced it so you can state it in the
   answer.
3. Build each chart with matplotlib using the `Agg` backend and save it to a
   `BytesIO`; encode the PNG as a base64 data URI. The report must not
   reference a file path, a CDN, a web font or any other external resource.
4. Read the template with `read_skill_file` (`assets/report.html.j2`, also
   staged at `/workspace/.skills/html-report/assets/report.html.j2`) and render
   it with jinja2. Do not paste the data into the template by hand; pass it as
   the render context so the escaping is consistent.
5. Write `/workspace/out/report.html`, then print it:
   `chromium --headless=new --no-sandbox --disable-gpu --no-pdf-header-footer --print-to-pdf=/workspace/out/report.pdf file:///workspace/out/report.html`
6. Check both files (`test -s`) and export each with `export_artifact`.

## Render context

The template expects these variables. Only `title` is required; omit a list and
its block disappears.

| Variable | Shape |
| --- | --- |
| `title` | string, the report's headline |
| `subtitle` | string, one line under the title |
| `generated_at` | string, when the data was computed (UTC, `YYYY-MM-DD HH:MM UTC`) |
| `summary` | list of `{label, value, note}` headline figures |
| `sections` | list of `{title, note, chart, table}` |
| `chart` | `{data_uri, alt, caption}`, where `data_uri` starts `data:image/png;base64,` |
| `table` | `{columns, rows, caption}`, `columns` a list of strings and `rows` a list of lists |
| `footer` | string, data sources and caveats |

## Render, from the `python` tool

```python
import base64, io, datetime, jinja2, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import duckdb

df = duckdb.sql("select region, sum(amount) as total from '/workspace/out/sales.csv' group by 1 order by 1").df()

fig, ax = plt.subplots(figsize=(8, 3.5), dpi=140)
ax.bar(df["region"], df["total"], color="#2563eb")
ax.set_ylabel("Revenue")
ax.spines[["top", "right"]].set_visible(False)
buf = io.BytesIO()
fig.savefig(buf, format="png", bbox_inches="tight")
plt.close(fig)
chart = {"data_uri": "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode(),
         "alt": "Revenue by region", "caption": "Revenue by region, computed with DuckDB."}

rows = [[r.region, f"{r.total:,.0f}"] for r in df.itertuples()]
template = open("/workspace/.skills/html-report/assets/report.html.j2").read()
html = jinja2.Template(template).render(
    title="Revenue report",
    subtitle="Regional totals",
    generated_at=datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%d %H:%M UTC"),
    summary=[{"label": "Total revenue", "value": f"{df['total'].sum():,.0f}", "note": "all regions"}],
    sections=[{"title": "Revenue by region",
               "chart": chart,
               "table": {"columns": ["Region", "Revenue"], "rows": rows,
                         "caption": "The figures in the chart."}}],
    footer="Source: /workspace/out/sales.csv.",
)
open("/workspace/out/report.html", "w").write(html)
```

## Rules

- Inline the CSS in the `<style>` element and keep it there; the template
  already carries print rules and `print-color-adjust: exact`, so the PDF keeps
  the chart colours.
- The only fonts available are DejaVu and Liberation. Name them in a font stack
  and let the browser fall back; do not load a web font.
- Charts are PNG data URIs, one per section. If a section has a table and no
  chart, leave `chart` out.
- Escape user-supplied text by passing it through the template, never by
  building HTML with string concatenation, so a quote in a label cannot break
  the page.
- The PDF is the same document, printed. If the HTML looks right but the PDF
  does not, fix the print CSS, not the data.
