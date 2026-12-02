.PHONY: keys up down reset verify poc experiments analyze selftest own shell-alpha

keys:            ## generate DKIM keys + DNS TXT records
	bash scripts/gen_keys.sh

up: keys         ## build images, start the whole lab, wait until mail servers answer
	docker compose up -d --build
	bash scripts/wait_ready.sh

down:            ## stop the lab (mailboxes are kept)
	docker compose down

reset:           ## stop the lab and delete mailboxes
	docker compose down -v

verify:          ## routing tables, traceroute, DNS MX/A/TXT, ports, STARTTLS -> results/verify.txt
	bash scripts/verify.sh

poc:             ## live POC scenario with packet captures -> results/pcaps/*.pcapng
	bash scripts/poc.sh

experiments:     ## all experiments (RTT 0/50/100 ms x 3 runs) + analysis
	bash scripts/run_all.sh

analyze:         ## re-run only the aggregation/plots
	python3 client/analyze.py results/raw results

selftest:        ## offline test of the SMTP client (no Docker needed)
	python3 client/selftest.py

own:             ## files written by containers are root-owned; take them back
	sudo chown -R $$(id -u):$$(id -g) results
