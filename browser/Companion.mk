.PHONY: check stage

check:
	node --check companion/popup.mjs
	node --test tests/companion.mjs
	/usr/bin/python3 -ISB tests/test_open_desktop.py

stage:
	test -n "$(DESTDIR)" && test "$(DESTDIR)" != /
	install -Dm755 native/open-desktop "$(DESTDIR)/usr/lib/mypass/open-desktop"
	for browser in chromium opt/chrome brave; do \
	  install -Dm644 native/dev.itsmesamey.mypass.json "$(DESTDIR)/etc/$$browser/native-messaging-hosts/dev.itsmesamey.mypass.json" || exit; \
	done
	install -d "$(DESTDIR)/usr/share/mypass/companion"
	install -m644 companion/*.mjs companion/popup.html companion/popup.css companion/manifest.json companion/mypass.png "$(DESTDIR)/usr/share/mypass/companion"
