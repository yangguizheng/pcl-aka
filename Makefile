.DEFAULT_GOAL := build

CC = gcc
CFLAGS ?= -O2 -Wall -Wextra
CPPFLAGS ?=
LDFLAGS ?=
LDLIBS ?= -lcrypto -lm
PYTHON ?= python3
TAMARIN ?= tamarin-prover
BENCH_RUN ?= taskset -c 0 env OMP_NUM_THREADS=1

.PHONY: build bench figures verify-tamarin check clean

build: pcl_aka_bench

pcl_aka_bench: impl/pcl_aka_bench.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

bench: build
	mkdir -p results/reproduced
	$(BENCH_RUN) ./pcl_aka_bench > results/reproduced/pcl_aka_bench_result.json
	$(PYTHON) -m json.tool results/reproduced/pcl_aka_bench_result.json > /dev/null
	$(PYTHON) -c 'import json; d=json.load(open("results/reproduced/pcl_aka_bench_result.json")); assert all(s["ok"] == s["trials"] and s["enroll_verify_ok"] == 1 and s["negative_tests_passed"] == s["negative_tests_total"] for s in d["handshakes"].values()), "Handshake or negative-test failure"'

figures:
	$(PYTHON) scripts/make_figures.py

verify-tamarin:
	$(TAMARIN) --version
	maude --version
	mkdir -p results/reproduced
	$(TAMARIN) models/l1_baseline.spthy --prove > results/reproduced/l1_baseline_proof.txt 2>&1
	$(TAMARIN) models/l1_fixed.spthy --prove > results/reproduced/l1_full_proof.txt 2>&1

check:
	$(PYTHON) -m json.tool .zenodo.json > /dev/null
	$(PYTHON) -m json.tool CITATION.cff > /dev/null
	$(PYTHON) -m json.tool impl/pcl_aka_bench_result_v2.json > /dev/null
	$(PYTHON) -c 'import runpy, sys; sys.pycache_prefix = None; sys.argv = ["py_compile", "scripts/make_figures.py"]; runpy.run_module("py_compile", run_name="__main__")'
	$(CC) $(CPPFLAGS) $(CFLAGS) -fsyntax-only impl/pcl_aka_bench.c

# Preserve all files, including generated outputs.
clean:
	@echo "Non-destructive clean: all files retained."
	@echo "Generated outputs: pcl_aka_bench, figs/, results/reproduced/, scripts/__pycache__/"
