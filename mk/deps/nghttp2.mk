nghttp2_VERSION := 1.71.0
nghttp2_URL     := https://github.com/nghttp2/nghttp2/releases/download/v$(nghttp2_VERSION)/nghttp2-$(nghttp2_VERSION).tar.xz
nghttp2_SHA512  := 3e8702d86ce7fd85e578bf04fcf1283a090d369e9d6530144212726c07c70a5efc53afde16bac877ffc7e8ea7eabc65868e9156e67ce7c424ab5849f4f79cac0
nghttp2_BUILD   := autotools
nghttp2_CONF    := --enable-lib-only
