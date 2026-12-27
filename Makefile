PYTHON ?= python3

.PHONY: help test validate seed docs catalog check-seed check-docs check-catalog clean

help:
	@echo "Era-Nova/oronix-mirrors targets:"
	@echo "  make test           Run all offline Python unit tests"
	@echo "  make validate       Validate rules/, state/, and all Catalog v1 security invariants"
	@echo "  make seed           Regenerate catalog/v1/mirrors-seed.json (leaves signed index.json untouched)"
	@echo "  make docs           Regenerate docs/MIRRORS.md and docs/MIRRORS_zh.md"
	@echo "  make catalog        Regenerate catalog/v1/index.json and catalog/v1/mirrors-seed.json"
	@echo "  make check-seed     Verify catalog/v1/mirrors-seed.json has no drift"
	@echo "  make check-docs     Verify docs/MIRRORS.md and docs/MIRRORS_zh.md have no drift"
	@echo "  make check-catalog  Verify catalog/v1/ outputs match current rules & state (no drift)"
	@echo "  make clean          Remove temporary caches and build outputs"

test:
	$(PYTHON) -m unittest discover -s tests -p 'test_*.py' -v

validate:
	$(PYTHON) scripts/build_catalog.py --validate-only

seed:
	$(PYTHON) scripts/build_catalog.py --seed-only

docs:
	$(PYTHON) scripts/gen_docs.py

catalog:
	$(PYTHON) scripts/build_catalog.py

check-seed:
	$(PYTHON) scripts/build_catalog.py --check-seed

check-docs:
	$(PYTHON) scripts/gen_docs.py --check

check-catalog:
	$(PYTHON) scripts/build_catalog.py --check

clean:
	rm -rf work dist out tmp __pycache__ scripts/__pycache__ tests/__pycache__
