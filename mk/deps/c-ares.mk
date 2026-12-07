c-ares_VERSION := 1.34.9
c-ares_URL     := https://github.com/c-ares/c-ares/releases/download/v$(c-ares_VERSION)/c-ares-$(c-ares_VERSION).tar.gz
c-ares_SHA512  := f4be5818d14cec48e96cc66d3f7dea3de60e3ae3d990972cf2e055140ad995a3bbf38f2a6ffd5c671f04b5f105f28ef022af721477a2d126be0803355c7c297a
c-ares_BUILD   := autotools
# emscripten declares getrandom() but doesn't implement it; and keep the
# library single-threaded (threads would force pthreads on the whole module)
c-ares_CONF    := --disable-cares-threads --disable-tests ac_cv_have_decl_getrandom=no
