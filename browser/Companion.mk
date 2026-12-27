.PHONY: check stage
HOST ?= build/open-desktop
QT = $(shell pkg-config --cflags --libs Qt6Core)
CXXFLAGS += -std=c++17 -O2 -fPIC -Wall -Wextra -Werror -fstack-protector-strong -pie -Wl,-z,relro,-z,now
SOURCES = native/open-desktop.cpp ../desktop/qt/browser_request.hpp
$(HOST): $(SOURCES)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) $< $(QT) -o $@


build/companion-host-test: tests/companion-host.cpp $(SOURCES)
	mkdir -p build
	$(CXX) $(CXXFLAGS) $< $(QT) -pthread -o $@

check: $(HOST) build/companion-host-test
	build/companion-host-test $(abspath $(HOST))
	node --check companion/popup.mjs
	node --check companion/worker.mjs
	node --test tests/companion.mjs

stage: $(HOST)
	test -n "$(DESTDIR)" && test "$(DESTDIR)" != /
	install -Dm755 $(HOST) "$(DESTDIR)/usr/lib/mypass/open-desktop"
	for browser in chromium opt/chrome brave; do \
	  install -Dm644 native/dev.itsmesamey.mypass.json "$(DESTDIR)/etc/$$browser/native-messaging-hosts/dev.itsmesamey.mypass.json" || exit; \
	done
	install -d "$(DESTDIR)/usr/share/mypass/companion"
	install -m644 companion/*.mjs companion/popup.html companion/popup.css companion/manifest.json companion/mypass.png "$(DESTDIR)/usr/share/mypass/companion"
