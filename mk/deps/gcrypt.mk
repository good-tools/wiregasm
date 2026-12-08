gcrypt_VERSION := 1.12.4
gcrypt_URL     := https://www.gnupg.org/ftp/gcrypt/libgcrypt/libgcrypt-$(gcrypt_VERSION).tar.bz2
gcrypt_SHA512  := 632bac4146ba6b3d5e4672e28b1a8b276fcc8bf17961021240b080c6ea4470e46016968a39ee943d3dcd496bda5c9617bf7704bdec75be55847b738809053d8d
gcrypt_BUILD   := autotools
gcrypt_DEPS    := gpg-error
# sha3: 1.11 references the Keccak code from md.c and kdf.c unconditionally
gcrypt_CONF    := \
	--enable-ciphers=aes,des,rfc2268,arcfour,chacha20 \
	--enable-digests=sha1,md5,rmd160,sha256,sha512,blake2,sha3 \
	--enable-pubkey-ciphers=dsa,rsa,ecc \
	--disable-doc
