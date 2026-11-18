# Build the Project 2 report as .docx

The .docx copies the look of the Project 1 report (Calibri, the same heading colors, gray-grid tables).

1. Convert the Markdown with pandoc (here from the `pypandoc_binary` package):

   ```bash
   cd docs
   uvx --from pypandoc_binary python -c "import pypandoc; pypandoc.convert_file('REPORT-PROJECT2.md', 'docx', format='markdown-implicit_figures', outputfile='report2.docx', extra_args=['--resource-path=.', '--shift-heading-level-by=-1'])"
   ```

2. Apply the styles, then the table format:

   ```bash
   uvx --with python-docx python ../scripts/report_docx/style.py report2.docx
   uvx --with python-docx python ../scripts/report_docx/fix.py report2.docx
   ```

Do not use the Project 1 .docx as a pandoc `--reference-doc`. LibreOffice then shows the tables as empty grids.
