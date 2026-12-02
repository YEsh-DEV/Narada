.PHONY: verify test-java test-pg-integration test-java-integration verify-compose test-python test-dashboard benchmark test-live-eval perf-bench demo-backend validate-capsules

MVN_REPO ?= $(CURDIR)/.m2/repository
PY ?= $(CURDIR)/apps/intelligence/.venv/bin/python
PYTEST ?= $(CURDIR)/apps/intelligence/.venv/bin/pytest

verify: test-java test-python test-dashboard benchmark

test-java:
	mvn -f apps/core-api/pom.xml -Dmaven.repo.local=$(MVN_REPO) -o test -DexcludedGroups=integration,pg-integration

test-pg-integration:
	mvn -f apps/core-api/pom.xml -Dmaven.repo.local=$(MVN_REPO) -o test -Dgroups=pg-integration

test-java-integration:
	mvn -f apps/core-api/pom.xml -Dmaven.repo.local=$(MVN_REPO) -o test -Dgroups=integration

verify-compose:
	$(PY) -u tools/verify_compose_stack.py

demo-backend:
	$(PY) tools/demo_backend.py

test-python:
	PYTHONPATH=$(CURDIR)/apps/intelligence/src:$(CURDIR)/apps/specialist/src $(PYTEST) -v apps/intelligence/tests
	PYTHONPATH=$(CURDIR)/apps/specialist/src $(PYTEST) -v apps/specialist/tests

test-dashboard:
	npm --prefix apps/dashboard run build
	npm --prefix apps/dashboard test

benchmark:
	PYTHONPATH=$(CURDIR)/apps/intelligence/src $(PY) benchmarks/run_eval.py

test-live-eval:
	PYTHONPATH=$(CURDIR)/apps/intelligence/src:$(CURDIR)/apps/specialist/src $(PY) benchmarks/run_live_eval.py --compare

perf-bench:
	$(PY) tools/perf_bench.py
