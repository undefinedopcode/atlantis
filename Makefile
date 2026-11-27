# Wraps scripts/build.sh, which builds libghostty-vt (once) and links it in.
#
#   make                  bin/atlantis
#   make test             go test -race ./...
#   make install          $(PREFIX)/bin/atlantis (PREFIX: ~/.local)
#   make uninstall
PREFIX ?= $(HOME)/.local
BINDIR ?= $(PREFIX)/bin

.PHONY: all build test install uninstall
all: build

build:
	scripts/build.sh

test:
	eval "$$(scripts/build.sh env)" && go test -race ./...

install: build
	install -d "$(DESTDIR)$(BINDIR)"
	install -m 0755 bin/atlantis "$(DESTDIR)$(BINDIR)/atlantis"
	@echo "installed $(DESTDIR)$(BINDIR)/atlantis"

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/atlantis"
