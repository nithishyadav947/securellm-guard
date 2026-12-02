.PHONY: install run test eval train docker

install:
	pip install -r requirements-dev.txt

run:
	uvicorn app.main:app --reload --port 8000

test:
	pytest -q

train:
	python -m scripts.train_classifier

eval:
	python -m scripts.evaluate --policy default --dataset data/holdout_dataset.jsonl --out reports/holdout_default_report.json --show-errors
	python -m scripts.evaluate --policy hybrid  --dataset data/holdout_dataset.jsonl --out reports/holdout_hybrid_report.json --show-errors

docker:
	docker compose up --build
