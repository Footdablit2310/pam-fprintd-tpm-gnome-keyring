CC ?= gcc
CFLAGS ?= -fPIC -shared -Wall -Wextra -Werror -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2
LDFLAGS ?= -Wl,-z,relro,-z,now -lpam

PKG_NAME = pam-fprintd-tpm-gnome-keyring
MOD_NAME = pam_fprintd_tpm_gnome_keyring
VERSION ?= 0.0.0.1
export VERSION

all: $(MOD_NAME).so

$(MOD_NAME).so: $(MOD_NAME).c
	$(CC) $(CFLAGS) $< -o $@ $(LDFLAGS)

install: $(MOD_NAME).so
	install -d $(DESTDIR)/usr/local/lib/security
	install -d $(DESTDIR)/usr/local/bin
	install -d $(DESTDIR)/usr/src/$(PKG_NAME)
	install -m 0755 $(MOD_NAME).so $(DESTDIR)/usr/local/lib/security/
	install -m 0755 fprintd-tpm-seal $(DESTDIR)/usr/local/bin/
	install -m 0755 fprintd-tpm-unlock $(DESTDIR)/usr/local/bin/
	install -m 0755 pam-fprintd-tpm-gnome-keyring-install $(DESTDIR)/usr/local/bin/
	install -m 0644 fprintd-tpm-verify.c $(DESTDIR)/usr/src/$(PKG_NAME)/

deb:
	rm -rf build-deb
	mkdir -p build-deb/DEBIAN build-deb/usr/src/$(PKG_NAME) build-deb/usr/local/bin
	install -m 0644 $(MOD_NAME).c fprintd-tpm-verify.c build-deb/usr/src/$(PKG_NAME)/
	install -m 0755 fprintd-tpm-seal fprintd-tpm-unlock pam-fprintd-tpm-gnome-keyring-install build-deb/usr/local/bin/
	sed "s/^Version:.*/Version: $(VERSION)/" debian/control > build-deb/DEBIAN/control
	install -m 0755 debian/postinst build-deb/DEBIAN/postinst
	install -m 0755 debian/prerm build-deb/DEBIAN/prerm
	dpkg-deb --build --root-owner-group build-deb $(PKG_NAME)_$(VERSION)_all.deb
	rm -rf build-deb

rpm:
	rm -rf build-rpm
	mkdir -p build-rpm/BUILD build-rpm/RPMS build-rpm/SOURCES build-rpm/SPECS build-rpm/SRPMS
	cp $(MOD_NAME).c fprintd-tpm-verify.c fprintd-tpm-seal fprintd-tpm-unlock pam-fprintd-tpm-gnome-keyring-install build-rpm/SOURCES/
	sed "s/^Version:.*/Version:        $(VERSION)/" rpm/$(PKG_NAME).spec > build-rpm/SPECS/$(PKG_NAME).spec
	rpmbuild --define "_topdir $(CURDIR)/build-rpm" -bb build-rpm/SPECS/$(PKG_NAME).spec
	cp build-rpm/RPMS/noarch/*.rpm .
	rm -rf build-rpm

arch:
	rm -rf build-arch
	mkdir -p build-arch
	cp $(MOD_NAME).c fprintd-tpm-verify.c fprintd-tpm-seal fprintd-tpm-unlock pam-fprintd-tpm-gnome-keyring-install arch/PKGBUILD arch/$(PKG_NAME).install build-arch/
	sed -i "s/^pkgver=.*/pkgver=$(VERSION)/" build-arch/PKGBUILD
	cd build-arch && makepkg -f
	cp build-arch/*.pkg.tar.* .
	rm -rf build-arch

clean:
	rm -f *.so *.deb *.rpm *.pkg.tar.*
	rm -rf build-deb build-rpm build-arch

.PHONY: all install deb rpm arch clean
