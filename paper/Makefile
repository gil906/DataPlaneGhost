TARGET := DataPlaneGhost_IEEE_TNSM
TEX := $(TARGET).tex
PDF := $(TARGET).pdf
LOG := $(TARGET).log
BLG := $(TARGET).blg
PREVIEW_DIR := preview
MAX_PAGES := 10

PDFLATEX := pdflatex -interaction=nonstopmode -halt-on-error
BIBTEX := bibtex

.PHONY: all pdf check-refs check-pages preview check-cites clean

all: pdf check-refs check-pages preview

pdf: $(TEX) references.bib
	$(PDFLATEX) $(TARGET)
	$(BIBTEX) $(TARGET)
	$(PDFLATEX) $(TARGET)
	$(PDFLATEX) $(TARGET)

check-refs: pdf
	@echo "==> Checking $(LOG) and $(BLG) for undefined references/citations..."
	@if grep -E "(LaTeX Warning:.*(Reference|Citation).*undefined|There were undefined (references|citations)|Package natbib Warning: Citation.*undefined)" $(LOG); then \
		echo "ERROR: Undefined references or citations found in $(LOG)!" >&2; \
		exit 1; \
	fi
	@if [ -f $(BLG) ] && grep -E "^(Warning--I didn't find a database entry|There (was|were) [0-9]+ error message)" $(BLG); then \
		echo "ERROR: BibTeX errors or missing database entries found in $(BLG)!" >&2; \
		exit 1; \
	fi
	@echo "OK: Zero undefined references or citations."

check-pages: pdf
	@echo "==> Checking PDF page count against IEEE TNSM limit (<= $(MAX_PAGES) pages)..."
	@PAGES=$$(pdfinfo $(PDF) | awk '/^Pages:/ {print $$2}'); \
	if [ -z "$$PAGES" ]; then \
		echo "ERROR: Unable to read page count from $(PDF) via pdfinfo." >&2; \
		exit 1; \
	fi; \
	echo "Compiled $(PDF): $$PAGES pages (limit: $(MAX_PAGES))."; \
	if [ "$$PAGES" -gt "$(MAX_PAGES)" ]; then \
		echo "ERROR: Page count ($$PAGES) exceeds IEEE TNSM strict limit of $(MAX_PAGES) pages!" >&2; \
		exit 1; \
	fi

preview: pdf
	@mkdir -p $(PREVIEW_DIR)
	@rm -f $(PREVIEW_DIR)/$(TARGET)-*.png
	pdftoppm -png -r 150 $(PDF) $(PREVIEW_DIR)/$(TARGET)
	@ls -1 $(PREVIEW_DIR)/$(TARGET)-*.png

check-cites:
	@python3 -c 'import re, sys; \
		tex = open("$(TEX)", encoding="utf-8").read(); \
		bib = open("references.bib", encoding="utf-8").read(); \
		cited = {k.strip() for m in re.finditer(r"\\cite[a-zA-Z]*(?:\[[^\]]*\])*\{([^}]*)\}", tex) for k in m.group(1).split(",") if k.strip()}; \
		keys = {m.group(1).strip() for m in re.finditer(r"@\w+\s*\{\s*([^,\s]+)\s*,", bib)}; \
		missing = sorted(cited - keys); \
		print(f"Citations verified: {len(cited)} unique keys in $(TEX), {len(keys)} entries in references.bib, {len(missing)} missing."); \
		sys.exit(1 if missing else 0)'

clean:
	rm -f $(TARGET).aux $(TARGET).bbl $(TARGET).blg $(TARGET).log $(TARGET).out $(TARGET).toc $(TARGET).lof $(TARGET).lot $(TARGET).fls $(TARGET).fdb_latexmk $(TARGET).synctex.gz
	rm -rf $(PREVIEW_DIR)
