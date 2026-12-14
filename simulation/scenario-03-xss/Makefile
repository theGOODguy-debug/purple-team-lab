# TEMPORARY Wazuh environment (Scenario 03 - XSS, ctkqiang).
# Location: simulation/scenario-03-xss/
# Manager + indexer + dashboard only. Run `make run` to start, `make clean` to delete.

SIM_DIR := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
COMPOSE_FILE ?= $(SIM_DIR)/docker-compose.wazuh.yml
CERTS_DIR := $(SIM_DIR)/wazuh/config/wazuh_indexer_ssl_certs
ATTACK_SCRIPT := $(abspath $(SIM_DIR)/../../emulation/xss_simple_pentest.rb)
DVWA_TARGET ?= http://localhost:8080/vulnerabilities/xss_r/?name=
ARGS ?=

.PHONY: run attack status shell logs stop clean

# On the first run, TLS certs are generated with the official Wazuh certs helper.
# Colima's virtiofs mount ignores container-side chown, so the cert files are made
# readable by the non-root indexer/dashboard users (uid 1000) from the host side.
run:
	@if colima status >/dev/null 2>&1; then \
		echo "NOTE: Colima is already running; resource flags are ignored until the VM is stopped and started again."; \
	fi
	colima start --cpu 4 --memory 8 --disk 50 --arch aarch64 --vm-type vz --mount-type virtiofs
	@if [ ! -f "$(CERTS_DIR)/root-ca-manager.pem" ]; then \
		echo "Generating Wazuh TLS certificates (first run only)..."; \
		rm -rf "$(CERTS_DIR)"; \
		mkdir -p "$(CERTS_DIR)"; \
		docker compose -f "$(COMPOSE_FILE)" --profile certs run --rm wazuh-certs-generator; \
		docker compose -f "$(COMPOSE_FILE)" --profile certs run --rm wazuh-certs-exporter; \
	fi
	@if [ -d "$(CERTS_DIR)" ]; then \
		find "$(CERTS_DIR)" -type d -exec chmod 755 {} +; \
		find "$(CERTS_DIR)" -type f -exec chmod 644 {} +; \
	fi
	docker compose -f $(COMPOSE_FILE) up -d

attack:
	ruby "$(ATTACK_SCRIPT)" --target "$(DVWA_TARGET)" $(ARGS)

status:
	colima status
	docker compose -f $(COMPOSE_FILE) ps
	@MANAGER=$$(docker ps --format '{{.Names}}' | grep -i manager | head -1); \
	if [ -z "$$MANAGER" ]; then \
		echo "Wazuh manager container is not running. Start it with: make run"; \
		exit 1; \
	fi; \
	docker exec "$$MANAGER" /var/ossec/bin/wazuh-analysisd -t

shell:
	@MANAGER=$$(docker ps --format '{{.Names}}' | grep -i manager | head -1); \
	if [ -z "$$MANAGER" ]; then \
		echo "Wazuh manager container is not running. Start it with: make run"; \
		exit 1; \
	fi; \
	docker exec -it "$$MANAGER" bash

logs:
	@MANAGER=$$(docker ps --format '{{.Names}}' | grep -i manager | head -1); \
	if [ -z "$$MANAGER" ]; then \
		echo "Wazuh manager container is not running. Start it with: make run"; \
		exit 1; \
	fi; \
	docker logs -f "$$MANAGER" --tail 50

stop:
	docker compose -f $(COMPOSE_FILE) down

clean:
	@printf "This will delete all Wazuh containers, volumes and data, then stop and delete the Colima VM.\n"
	@printf "Type YES to continue: "
	@read -r ANSWER; \
	if [ "$$ANSWER" = "YES" ]; then \
		echo "Deleting Wazuh environment..."; \
		docker compose -f $(COMPOSE_FILE) down -v; \
		colima stop; \
		colima delete --force; \
		echo "Wazuh environment and Colima VM deleted."; \
	else \
		echo "Aborted. Nothing was deleted."; \
	fi
