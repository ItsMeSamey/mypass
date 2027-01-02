.PHONY: check stage
# The installed MyPass executable owns native messaging; this target ships
# only the browser resources and Chrome-family manifests.
check:
	test -n "$(HOST)" && test -x "$(HOST)"
	python3 -I -B tests/unified-native-host.py "$(HOST)"
	node --check companion/popup.mjs
	node --check companion/worker.mjs
	node --test tests/companion.mjs tests/passkey-protocol.mjs tests/popup.mjs tests/feature-owner.mjs tests/feature-controller.mjs tests/detector-admission.mjs tests/login-detector.mjs tests/generator-settings.mjs tests/vault-list.mjs
	node --check companion/passkeys-isolated.js
	node --check companion/passkeys-main.js

stage:
	test -n "$(DESTDIR)" && test "$(DESTDIR)" != /
	for browser in chromium opt/chrome brave; do \
	  install -Dm644 native/dev.itsmesamey.mypass.json "$(DESTDIR)/etc/$$browser/native-messaging-hosts/dev.itsmesamey.mypass.json" || exit; \
	done
	install -d "$(DESTDIR)/usr/share/mypass/companion"
	install -m644 companion/*.mjs companion/*.js companion/popup.html companion/popup.css companion/manifest.json companion/mypass-16.png companion/mypass-32.png companion/mypass-48.png companion/mypass-128.png "$(DESTDIR)/usr/share/mypass/companion"
