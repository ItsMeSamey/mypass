.PHONY: test
build/mypass-native: native/main.c native/host.py Makefile
	mkdir -p build
	/usr/bin/python3 -ISB -c "print(','.join(map(str,open('native/host.py','rb').read()))+',')" > build/host.inc
	$(CC) -std=c11 -Wall -Wextra -Werror -O2 -fPIE -pie -Wl,-z,relro,-z,now -Ibuild native/main.c -o $@
test: build/mypass-native
	/usr/bin/python3 -B -m unittest discover -s tests -v
	node --check extension/popup.mjs
	node --test tests/*.mjs

.PHONY: interop
interop: test
	python3 -B -W error -m unittest discover -s interop -v
