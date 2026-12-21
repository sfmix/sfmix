IMAGE ?= ceos:4.32.5.1M

host-image:
	docker build -q -t ixlab-host host

build:
	./build.py --image $(IMAGE)

up: host-image build
	cd build && containerlab deploy -t ix.clab.yml --reconfigure
	./wait.sh

# Same topology on FRR and Linux bridges, for testing the lab without an Arista image
up-stand-in: host-image
	./build.py --stand-in
	cd build && containerlab deploy -t ix.clab.yml --reconfigure

down:
	cd build && containerlab destroy -t ix.clab.yml --cleanup

check:
	./check.py

.PHONY: host-image build up up-stand-in down check
