OBJS=cln srv

all: $(OBJS)
.PHONY: all

run: all
	./run.sh

clean:
	rm -f $(OBJS)
.PHONY: clean

.PHONY: selective
selective:
	unshare --pid --fork --mount-proc --net sh -ec 'ip link set lo up; \
		ip -6 addr add fd00::2/128 dev lo nodad; ip -6 addr add fd00::3/128 dev lo nodad; \
		exec python3 selective.py "$(abspath ../../../criu/criu)" "$(abspath ../../../plugins/inet-remap)"'
