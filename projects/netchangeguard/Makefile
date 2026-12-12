.PHONY: test validate diff trace api

test:
	python -m pytest

validate:
	python -m netchangeguard.cli validate --configs examples/before --topology examples/topology.json

diff:
	python -m netchangeguard.cli diff --before examples/before --after examples/after

trace:
	python -m netchangeguard.cli trace --configs examples/after --topology examples/topology.json --source-device EDGE1 --source-ip 10.0.12.1 --destination-ip 172.16.10.50 --protocol tcp --destination-port 443

api:
	uvicorn netchangeguard.api:app --host 127.0.0.1 --port 8001
