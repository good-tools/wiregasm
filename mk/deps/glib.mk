glib_VERSION := 2.88.3
glib_URL     := https://ftp.gnome.org/pub/gnome/sources/glib/$(basename $(glib_VERSION))/glib-$(glib_VERSION).tar.xz
glib_SHA512  := 9e2b4985d5e4e06c6897a33cf8c100b9303528ebd72152c10e4cb734fa62fc011c84b816b20f686a3b2aac9a4a5a46f33e7517b4c4c7f3c25c75ac3ddc11f844
glib_BUILD   := meson
glib_DEPS    := pcre ffi
glib_CONF    := \
	--force-fallback-for=gvdb,zlib -Dselinux=disabled -Dxattr=false -Dlibmount=disabled \
	-Dnls=disabled -Dtests=false -Dglib_assert=false -Dglib_checks=false
