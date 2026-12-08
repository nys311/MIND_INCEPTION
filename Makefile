# Shortcuts — every target is a plain command you can also type yourself.
.PHONY: help up rebuild down list replay check serve video

help:            ## show this list
	@grep -E '^[a-z]+:.*##' Makefile | sed 's/:.*##/\t/'

list:            ## the paper's experiments, in paper order
	python3 run_experiment.py list

replay:          ## run every runnable experiment offline from the cache (no key, no network)
	python3 run_experiment.py all --mode replay

serve:           ## web UI on http://localhost:9999 (no Docker)
	python3 app.py

up:              ## web UI in Docker on http://localhost:9990
	docker compose up -d --build

rebuild:         ## rebuild the image from scratch and recreate the container (code is baked into the image!)
	docker compose up -d --build --force-recreate

down:            ## stop the container
	docker compose down

check:           ## no API key may live outside git-ignored files (tree + history)
	python3 scripts/check_secrets.py --history

video:           ## rebuild docs/hang_demo.mp4 + .gif from the running lab (LIVE calls; needs a key in the server, Chrome, Node>=22, ffmpeg)
	python3 scripts/make_demo_video.py --measure
