# ShakerScan developer targets.
PY ?= python3
UV ?= uv
UVX ?= uvx

.PHONY: e2e e2e-model-intake e2e-model-intake-fixture e2e-ai-gate e2e-dast e2e-hunt e2e-hunt-ssh e2e-platform e2e-scan-parity e2e-wire e2e-api-overlay test \
	regen check release-gates dependency-lock dependency-audit installer-smoke installer-upgrade-smoke installed-stack-smoke upgrade-smoke fleet-acceptance

## Regenerate all derived contracts, inventories, and the installer manifest in one command.
regen:
	PYTHONPATH=api:scanner:. $(PY) scripts/generate_capability_inventory.py
	PYTHONPATH=api:scanner:. $(PY) scripts/generate_scan_contract.py
	PYTHONPATH=api:scanner:. $(PY) scripts/generate_hunt_contract.py
	PYTHONPATH=api:scanner:. $(PY) scripts/generate_public_api_contract.py
	PYTHONPATH=api:scanner:. $(PY) scripts/generate_install_manifest.py

## Run all static contract, hygiene, module-size, documentation, and TypeScript gates locally.
check:
	PYTHONPATH=api:scanner:. $(PY) scripts/generate_capability_inventory.py --check
	PYTHONPATH=api:scanner:. $(PY) scripts/generate_scan_contract.py --check
	PYTHONPATH=api:scanner:. $(PY) scripts/generate_hunt_contract.py --check
	PYTHONPATH=api:scanner:. $(PY) scripts/generate_public_api_contract.py --check
	PYTHONPATH=api:scanner:. $(PY) scripts/generate_install_manifest.py --check
	PYTHONPATH=api:scanner:. $(PY) scripts/check_public_repo_hygiene.py
	PYTHONPATH=api:scanner:. $(PY) scripts/check_module_size.py
	PYTHONPATH=api:scanner:. $(PY) scripts/check_documentation_policy.py
	PYTHONPATH=api:scanner:. $(PY) scripts/check_surface_dispositions.py
	PYTHONPATH=api:scanner:. $(PY) scripts/check_scan_target_transport.py
	cd posture && npx tsc --noEmit
	cd ui && npx tsc --noEmit

## Regenerate the cross-platform Python 3.12 runtime lock consumed by scanner/Dockerfile.
dependency-lock:
	$(UV) pip compile scanner/requirements.txt --python-version 3.12 --universal \
		--generate-hashes --output-file scanner/requirements.lock

## Networked release check: fail on known UI or locked Python dependency vulnerabilities.
## Uses the same --audit-level=high threshold as the release workflow so local == CI.
dependency-audit:
	npm --prefix ui audit --omit=dev --audit-level=high
	$(UVX) pip-audit==2.10.1 --no-deps --disable-pip -r scanner/requirements.lock

## Install from this exact checkout into an empty temporary home without starting services.
installer-smoke:
	scripts/installer_smoke.sh
	scripts/installer_channel_smoke.sh

installer-upgrade-smoke:
	scripts/installer_upgrade_smoke.sh

## Start the exact curl-installed release stack and verify user-visible contracts.
installed-stack-smoke:
	scripts/installed_stack_smoke.sh

## Exercise current migrations twice over clean and duplicate-dirty published schemas.
upgrade-smoke:
	docker build -f scanner/Dockerfile -t shakerscan-scanner:upgrade-smoke .
	docker build --build-arg SCANNER_RUNTIME_IMAGE=shakerscan-scanner:upgrade-smoke \
		-f scanner/Dockerfile.api -t shakerscan-api:upgrade-smoke .
	docker build --build-arg SCANNER_RUNTIME_IMAGE=shakerscan-scanner:upgrade-smoke \
		-f scanner/Dockerfile.model-intake -t shakerscan-model-intake:upgrade-smoke .
	docker build -f ui/Dockerfile -t shakerscan-ui:upgrade-smoke ui
	SCANNER_IMAGE=shakerscan-scanner:upgrade-smoke \
		CANDIDATE_API_IMAGE=shakerscan-api:upgrade-smoke \
		CANDIDATE_UI_IMAGE=shakerscan-ui:upgrade-smoke \
		CANDIDATE_MODEL_INTAKE_IMAGE=shakerscan-model-intake:upgrade-smoke \
		scripts/upgrade_smoke.sh

## Full manual/release end-to-end suite against the live stack + honey targets.
e2e:
	$(PY) tests/e2e/run_e2e.py --area all

e2e-model-intake:
	SHAKERSCAN_E2E_HF=1 $(PY) tests/e2e/run_e2e.py --area model_intake

## Offline/deterministic Model Intake subset for environments without external network access.
e2e-model-intake-fixture:
	$(PY) tests/e2e/run_e2e.py --area model_intake

e2e-ai-gate:
	$(PY) tests/e2e/run_e2e.py --area ai_gate

e2e-dast:
	$(PY) tests/e2e/run_e2e.py --area dast

e2e-hunt:
	$(PY) tests/e2e/run_e2e.py --area hunt

## Real stored-credential SSH through Hunt, on an owned disposable fixture.
e2e-hunt-ssh:
	$(PY) tests/e2e/run_hunt_ssh_acceptance.py

e2e-platform:
	$(PY) tests/e2e/run_e2e.py --area platform

## Real local/outbound-broker/parallel semantic parity. Requires a ready Linux broker node.
e2e-scan-parity:
	$(PY) tests/e2e/run_scan_parity.py $(SCAN_PARITY_ARGS)

## Run every external adapter from the exact worker image against a counting target.
e2e-wire:
	$(PY) tests/e2e/run_external_wire_acceptance.py $(WIRE_ACCEPT_ARGS)

## Prove the API is a thin derivative of the exact scanner runtime image.
e2e-api-overlay:
	bash scripts/docker_api_overlay_smoke.sh

## Physical fleet gate. Example:
## make fleet-acceptance FLEET_ACCEPT_ARGS='--api-url https://scanner.example --public-host scanner.example --target https://lab.example --authorized'
fleet-acceptance:
	$(PY) scripts/fleet_acceptance.py $(FLEET_ACCEPT_ARGS)

## Fast unit tests in the API container with its pinned runtime dependencies.
## The slim image includes pytest's module, but not its console script or pip.
UNIT_TESTS = tests/test_deployment_gate.py tests/test_canonical_dedupe.py \
	tests/test_api_id_validation.py \
	tests/test_evidence_objects.py tests/test_worker_freshness.py \
	tests/test_agent_receipt_verification.py tests/test_application_graph.py \
	tests/test_runtime_hardening.py
FOUNDATION_PACKAGE_TESTS = tests/test_http_archive.py \
	tests/test_hunt_device_traffic.py tests/test_device_and_cors_regressions.py tests/test_same_host_cors.py \
	tests/test_authenticated_assurance.py \
	tests/test_assurance_capability_admission.py tests/test_hunt_semantic_registry.py \
	tests/test_authenticated_assurance_snapshots.py tests/test_scan_health_plan.py tests/test_http_credential_destination.py \
	tests/test_credential_resolver.py tests/test_runtime_receipts.py \
	tests/test_budget_reservation_lifecycle.py tests/test_reservation_recovery.py tests/test_reservation_store.py \
	tests/test_hunt_authority_integrity.py tests/test_hunt_direct_origin.py \
	tests/test_hunt_http_capability.py tests/test_hunt_run_router.py \
	tests/test_hunt_skills.py tests/test_hunt_skill_lifecycle.py \
	tests/test_hunt_knowledge_pages.py tests/test_hunt_prior_knowledge.py \
	tests/test_hunt_verification_admission.py tests/test_hunt_deterministic_findings.py \
	tests/test_hunt_browser_capability.py tests/test_hunt_browser_replay.py \
	tests/test_hunt_browser_credentials.py tests/test_hunt_investigation_score.py \
	tests/test_mcp_hunt_asgi_contract.py tests/test_runtime_credentials.py \
	tests/test_scan_credentials.py tests/test_scan_credential_guard.py tests/test_worker_action_executor.py tests/test_scan_finalizer.py \
	tests/test_scan_identity_interruption.py tests/test_inline_capability_adapters.py \
	tests/test_scan_risk_and_assurance.py
test:
	@docker compose exec -T api sh -lc '\
		set -e; \
		python -c "import pytest" >/dev/null 2>&1 || { echo "pytest is missing; rebuild the API image" >&2; exit 1; }; \
		cd /workspace; \
		PYTHONPATH=/workspace/api:/workspace/scanner:/workspace python -m pytest -q -p no:cacheprovider $(UNIT_TESTS); \
		PYTHONPATH=/workspace:/workspace/api:/workspace/scanner python -m pytest -q -p no:cacheprovider $(FOUNDATION_PACKAGE_TESTS)'

## Run the named roadmap release gates. Use GATES='test:planner-no-shell ...'
## to run a subset.
release-gates:
	$(PY) scripts/release_gates.py $(GATES)
