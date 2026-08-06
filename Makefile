VENV := .venv
PYTHON := $(VENV)/bin/python
PIP := $(VENV)/bin/pip

.PHONY: venv install lab clean

venv:
	python3 -m venv $(VENV)

install: venv
	$(PIP) install -r requirements.txt

lab: install
	$(VENV)/bin/jupyter lab notebooks/ssh_log_analysis.ipynb

clean:
	rm -rf $(VENV)
