gpg-error_VERSION   := 1.61
gpg-error_URL       := https://www.gnupg.org/ftp/gcrypt/libgpg-error/libgpg-error-$(gpg-error_VERSION).tar.bz2
gpg-error_SHA512    := 3e59eb52d061709fd8dfe56a4b36d2d5b49dd5e0c90c283899669d6a355286cb3a3f851631f8456c78c48b652bb31a4c1f8b081ccdf87e5db64b313d141a7670
gpg-error_BUILD     := autotools
# single-threaded like the rest of the module: configure otherwise derives the
# lock object layout with the host objdump, which can't read wasm objects
gpg-error_CONF      := --disable-threads --disable-nls --disable-languages --disable-tests --disable-doc
gpg-error_MAKE_ARGS := pre_mkheader_cmds=true bin_PROGRAMS=
